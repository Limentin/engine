//! The block `http` and its servers: addresses, names, certificates and what counts for all.

use std::collections::HashSet;
use std::net::SocketAddr;

use crate::access::option;
use crate::import::{Import, Rule};
use crate::locations::{Fits, Location, Site};
use crate::logic::Logic;
use crate::notes::UNUSED;
use crate::out::{Entries, Section, Value, entry, one_or_many, table};
use crate::pools::{OLD_TLS, is_old_tls, oldest_tls};
use crate::read::Directive;
use crate::rewrite::{At, Phase};
use crate::routes::{Route, is_early, join, share, until_end, without_slash};
use crate::scope::Scope;
use crate::words::{as_name, seconds, size, time};

/// What NGINX allows when nobody says anything.
const USUAL_BODY: u64 = 1 << 20;

/// One `listen`.
#[derive(Clone)]
pub struct Listen<'a> {
  pub address: String,
  /// Before it was moved.
  pub port: u16,
  pub tls: bool,
  pub quic: bool,
  pub udp: bool,
  pub is_default: bool,
  pub from: &'a Directive,
}

struct Server<'a> {
  from: &'a Directive,
  listens: Vec<Listen<'a>>,
  hosts: Vec<String>,
  scope: Scope<'a>,
}

/// The addresses of a server where the same names lead to it.
struct Part {
  addresses: Vec<String>,
  hosts: Vec<String>,
  default_on: Vec<String>,
}

/// One of the lists of rules that a route has.
type RulesOf = fn(&mut Route) -> &mut Vec<Rule>;

impl<'a> Import<'a> {
  pub fn http(&mut self, main: &'a [Directive], http: &'a Directive) {
    self.notes.done(http);
    let level = http.inner();
    let scope = Scope {
      chain: vec![main, level],
      ..Scope::default()
    };
    self.find_shared(level);
    self.for_all(&scope);
    let mut servers = Vec::new();
    for from in level.iter().filter(|one| one.name == "server") {
      self.notes.done(from);
      servers.push(self.server(from, &scope));
    }
    let mut taken = HashSet::new();
    for index in 0..servers.len() {
      let parts = self.parts(&servers, index, &mut taken);
      if let Some(server) = servers.get_mut(index) {
        self.virtual_server(server, parts);
      }
    }
    self.listeners_of(&servers);
    self.unused(level);
  }

  /// `upstream`, `map` and all others that have a name.
  pub fn find_shared(&mut self, level: &'a [Directive]) {
    self.upstreams.clear();
    for one in level {
      match one.name.as_str() {
        "upstream" => {
          self.upstreams.insert(one.word(0), one);
        }
        "limit_req_zone" | "limit_conn_zone" => {
          let kind = if one.name == "limit_req_zone" {
            "limit_req_zone"
          } else {
            "limit_conn_zone"
          };
          let zone = option(one, "zone").and_then(|zone| zone.split(':').next());
          self.zones.insert((kind, zone.unwrap_or_default()), one);
        }
        "proxy_cache_path" | "fastcgi_cache_path" => {
          let is_proxy = one.name == "proxy_cache_path";
          let kind = if is_proxy {
            "proxy_cache_path"
          } else {
            "fastcgi_cache_path"
          };
          let zone = option(one, "keys_zone").and_then(|zone| zone.split(':').next());
          self.zones.insert((kind, zone.unwrap_or_default()), one);
        }
        _ => {}
      }
    }
    self.find_sources(level);
  }

  /// Says which ones nothing needs.
  pub fn unused(&mut self, level: &'a [Directive]) {
    for one in level {
      let is_block = ["upstream", "map", "geo", "split_clients"].contains(&one.name.as_str());
      let is_zone = one.name.ends_with("_zone") || one.name.ends_with("_cache_path");
      if (is_block || is_zone) && !self.notes.has(one) {
        self.notes.not_needed(one, UNUSED);
      }
    }
  }

  fn for_all(&mut self, scope: &Scope<'a>) {
    let level = scope.chain.last().copied().unwrap_or_default();
    let most = usual_body(level);
    if most > 0 {
      self.limits.insert("max_request_bytes", most);
    }
    if let Some(one) = scope.last("client_header_timeout") {
      match time(one.word(0)) {
        Ok(time) => {
          self.limits.insert("header_timeout_seconds", seconds(time));
          self.notes.done(one);
        }
        Err(why) => self.notes.missing(one, &why),
      }
    }
    if let Some(one) = scope.last("client_body_timeout") {
      self
        .notes
        .not_needed(one, "limits.idle_timeout_seconds is for silent clients too");
    }
    let mut trusted = Vec::new();
    self.trusted(level, &mut trusted);
    if !trusted.is_empty() {
      self.general.push(entry("trusted_proxies", trusted));
    }
  }

  /// `set_real_ip_from`, wherever it is.
  fn trusted(&mut self, level: &'a [Directive], trusted: &mut Vec<String>) {
    for one in level {
      match one.name.as_str() {
        "set_real_ip_from" => {
          let network = one.word(0).to_owned();
          if limentin_config::Network::parse(&network).is_none() {
            self
              .notes
              .missing(one, "trusted_proxies has only addresses and networks");
          } else {
            self.notes.done(one);
            if !trusted.contains(&network) {
              trusted.push(network);
            }
          }
        }
        "real_ip_header" => match one.word(0).to_ascii_lowercase().as_str() {
          "x-forwarded-for" | "proxy_protocol" => self.notes.done(one),
          _ => self
            .notes
            .different(one, "the address of a client is read from X-Forwarded-For"),
        },
        _ => self.trusted(one.inner(), trusted),
      }
    }
  }

  fn server(&mut self, from: &'a Directive, http: &Scope<'a>) -> Server<'a> {
    let mut scope = http.inside(from.inner());
    let mut names = Vec::new();
    for one in scope.own("server_name").collect::<Vec<_>>() {
      self.notes.done(one);
      names.extend(one.texts().map(|name| (one, name)));
    }
    let first = names.first().map_or("", |(_, name)| *name);
    scope
      .fixed
      .insert("server_name", first.trim_start_matches('.').to_owned());
    let mut hosts: Vec<String> = Vec::new();
    for (one, name) in names {
      let name = name.to_ascii_lowercase();
      let found = if let Some(rest) = name.strip_prefix('.') {
        vec![rest.to_owned(), format!("*.{rest}")]
      } else if name.starts_with('~') {
        self.notes.missing(
          one,
          "a host is a name or *.name here, not a regular expression",
        );
        continue;
      } else if name.ends_with(".*") {
        self.notes.missing(
          one,
          "a * at the end of a host has no counterpart. Name all of them",
        );
        continue;
      } else if name == "_" {
        // No host has this name. It is there because older versions wanted one.
        continue;
      } else {
        vec![name]
      };
      for host in found {
        let is_host = limentin_config::HostPattern::parse(&host).is_some();
        if is_host && !hosts.contains(&host) {
          hosts.push(host);
        }
      }
    }
    let mut listens = self.listens(scope.own("listen").collect(), 80);
    let is_tls = scope.last("ssl").is_some_and(|one| one.word(0) == "on");
    if is_tls {
      self.notes.done_all(scope.last("ssl"));
      listens.iter_mut().for_each(|listen| listen.tls = true);
    }
    if listens.is_empty() && scope.own("listen").next().is_none() {
      listens.push(Listen {
        address: format!("0.0.0.0:{}", self.port(80)),
        port: 80,
        tls: false,
        quic: false,
        udp: false,
        is_default: false,
        from,
      });
    }
    scope.usual_port = listens
      .iter()
      .all(|listen| [80, 443].contains(&listen.port));
    self.fix(&mut scope);
    Server {
      from,
      listens,
      hosts,
      scope,
    }
  }

  /// The addresses of `listen`, with other ports if somebody wants that.
  pub fn listens(&mut self, all: Vec<&'a Directive>, usual: u16) -> Vec<Listen<'a>> {
    let mut listens = Vec::new();
    for one in all {
      let Some((host, port)) = split_listen(one.word(0), usual) else {
        self
          .notes
          .missing(one, "the gateway only listens on addresses with a port");
        continue;
      };
      let has = |word: &str| one.texts().skip(1).any(|other| other == word);
      let moved = self.port(port);
      let mut addresses = vec![format!("{host}:{moved}")];
      if has("ipv6only=off") && host == "[::]" {
        addresses.push(format!("0.0.0.0:{moved}"));
      }
      for address in addresses {
        listens.push(Listen {
          address,
          port,
          tls: has("ssl") || has("quic") || has("http3"),
          quic: has("quic") || has("http3"),
          udp: has("udp"),
          is_default: has("default_server") || has("default"),
          from: one,
        });
      }
      self.notes.done(one);
    }
    listens
  }

  /// Which names lead to a server, for each of its addresses. An address where nothing does is
  /// left out.
  fn parts(
    &mut self,
    servers: &[Server<'a>],
    index: usize,
    taken: &mut HashSet<(String, String)>,
  ) -> Vec<Part> {
    let mut parts: Vec<Part> = Vec::new();
    let Some(server) = servers.get(index) else {
      return parts;
    };
    let mut seen = HashSet::new();
    for listen in &server.listens {
      if !seen.insert(&listen.address) {
        continue;
      }
      let is_default = default_of(servers, &listen.address) == Some(index);
      let is_new = |host: &&String| !taken.contains(&(listen.address.clone(), (*host).clone()));
      let hosts: Vec<String> = server.hosts.iter().filter(is_new).cloned().collect();
      taken.extend(
        hosts
          .iter()
          .map(|host| (listen.address.clone(), host.clone())),
      );
      if hosts.is_empty() && !is_default {
        let why = "no request gets here, because other servers have the same names or none is \
                   written, and another one is the default";
        self.notes.not_needed(listen.from, why);
        continue;
      }
      if hosts.len() < server.hosts.len() {
        self.notes.different(
          server.from,
          "a server before it already has some of its names",
        );
      }
      let default_on = is_default && !hosts.is_empty();
      let part = match parts.iter_mut().find(|part| part.hosts == hosts) {
        Some(part) => part,
        None => {
          parts.push(Part {
            addresses: Vec::new(),
            hosts,
            default_on: Vec::new(),
          });
          let Some(part) = parts.last_mut() else {
            continue;
          };
          part
        }
      };
      part.addresses.push(listen.address.clone());
      if default_on {
        part.default_on.push(listen.address.clone());
      }
    }
    parts
  }

  fn virtual_server(&mut self, server: &mut Server<'a>, parts: Vec<Part>) {
    if parts.is_empty() {
      self.notes.not_needed(server.from, "no request gets here");
      return;
    }
    self.unlogged.clear();
    let mut phase = Phase::default();
    let level = server.from.inner();
    self.phase(
      level,
      &Logic::Always,
      At::Server,
      &mut server.scope,
      &mut phase,
    );
    for (_, one) in &phase.inside {
      self.notes.missing(
        one,
        "in the `if` of a server, only rewrite, return and set count",
      );
    }
    let scope = &server.scope;
    let mut site = Site {
      without_file: phase.without_file,
      ..Site::default()
    };
    let is_end = phase.rules.last().is_some_and(Rule::is_end);
    let mut rules = Vec::new();
    let mut routes = Vec::new();
    let mut own = self.for_clients(scope);
    if is_end {
      let locations = level.iter().filter(|one| one.name == "location");
      for one in locations {
        self
          .notes
          .not_needed(one, "the server answers before any location is asked");
      }
      routes.push(Route {
        head: vec![entry("path", "/")],
        answers: own,
        rules: phase.rules,
        ..Route::default()
      });
    } else {
      site.collect(scope, None, &mut self.notes);
      let is_root = |one: &Location| matches!(&one.fits, Fits::Start(path) if path == "/");
      if !site.locations.iter().any(is_root) {
        let mut scope = scope.inside(&[]);
        scope.is_server = true;
        site.locations.push(Location {
          from: server.from,
          fits: Fits::Start("/".to_owned()),
          scope,
          parent: None,
          is_first: false,
          is_internal: false,
          name: None,
        });
      }
      routes = self.routes(&mut site, scope);
      let errors = self.error_pages(&mut site, usize::MAX, scope, None);
      own.extend(errors.rules);
      let shared = share(&mut routes);
      own.retain(|rule| !shared.contains(rule));
      rules.extend(join(shared));
      if site.has_files_for_servers() {
        let to = "answer.x-accel-redirect";
        rules.push(Rule::new(
          Logic::test(to),
          vec![entry("go_to", format!("${{{to}}}"))],
        ));
      }
      for rule in phase.rules {
        let ends = rule
          .entries
          .iter()
          .any(|(key, _)| ["answer", "redirect"].contains(&&**key));
        if ends {
          // What the server says about answers also counts for its own.
          rules.extend(own.iter().map(|about| {
            Rule::new(
              rule.when.clone().and(about.when.clone()),
              about.entries.clone(),
            )
          }));
        }
        rules.push(rule);
      }
      rules.extend(without_slash(&site));
    }
    let mut entries = Entries::new();
    if routes.iter().any(|route| route.is_compressed) {
      entries.push(entry("compression", table(self.compression(scope))));
      for route in routes.iter_mut().filter(|route| !route.is_compressed) {
        // Only what comes from somewhere can be long.
        let has_content = route
          .ways
          .iter()
          .any(|(key, _)| key == "pool" || key == "files");
        if has_content {
          route.ways.push(entry("compression", false));
        }
      }
    }
    let rules: Vec<Value> = until_end(rules).iter().map(Rule::value).collect();
    if !rules.is_empty() {
      entries.push(entry("rules", rules));
    }
    let policies = self.policies(&mut routes);
    let routes = routes.into_iter().zip(policies);
    let children: Vec<Section> = routes
      .map(|(route, policies)| route.section(policies))
      .collect();
    for part in parts {
      let wish = match part.hosts.first() {
        Some(host) => as_name(host),
        None => "any-other".to_owned(),
      };
      let name = self.names.new_name("virtual-server", &wish);
      let mut head = vec![
        entry("name", name.as_str()),
        entry("listen", one_or_many(part.addresses)),
      ];
      if !part.hosts.is_empty() {
        head.push(entry("hosts", part.hosts));
      }
      if !part.default_on.is_empty() {
        head.push(entry("default_on", one_or_many(part.default_on)));
      }
      head.extend(entries.clone());
      let unlogged = self
        .unlogged
        .iter()
        .cloned()
        .fold(unlogged(&site, scope), Logic::or);
      self.log_places.push((name, server.scope.clone(), unlogged));
      self.servers.push(Section {
        head: "[[virtual_servers]]".to_owned(),
        comments: vec![format!("{} server", server.from.place)],
        entries: head,
        children: children.clone(),
      });
    }
  }

  /// Rules that several routes have get a name, and are written once.
  fn policies(&mut self, routes: &mut [Route]) -> Vec<Vec<String>> {
    let mut policies = vec![Vec::new(); routes.len()];
    let groups: [(&str, RulesOf); 2] = [
      ("answers", |route| &mut route.answers),
      ("for-servers", |route| &mut route.headers),
    ];
    for (wish, group) in groups {
      let all: Vec<Vec<Rule>> = routes
        .iter_mut()
        .map(|route| group(route).clone())
        .collect();
      for ((route, rules), names) in routes.iter_mut().zip(&all).zip(&mut policies) {
        let uses = all.iter().filter(|other| *other == rules).count();
        let is_good = wish == "answers" || rules.iter().all(is_early);
        if uses < 2 || rules.len() < 2 || !is_good {
          continue;
        }
        let key = format!("policy {rules:?}");
        let name = match self.made.get(&key) {
          Some(name) => name.clone(),
          None => {
            let name = self.names.new_name("policy", wish);
            let values: Vec<Value> = join(rules.clone()).iter().map(Rule::value).collect();
            self.policies.push(Section {
              head: "[[policies]]".to_owned(),
              entries: vec![entry("name", name.as_str()), entry("rules", values)],
              ..Section::default()
            });
            self.made.insert(key, name.clone());
            name
          }
        };
        names.push(name);
        group(route).clear();
      }
    }
    policies
  }

  fn compression(&mut self, scope: &Scope<'a>) -> Entries {
    self.notes.done_all(
      ["gzip_types", "gzip_min_length", "brotli_types"]
        .iter()
        .filter_map(|name| scope.last(name)),
    );
    // NGINX packs private answers too. That tells an attacker something over TLS (BREACH).
    let mut entries = vec![entry("private", true)];
    let all = [("zstd", "zstd"), ("brotli", "br"), ("gzip", "gzip")];
    let on = all.iter().filter(|(name, _)| {
      let mut routes = scope.group(&[name]).into_iter();
      routes.any(|one| one.word(0) == "on")
    });
    let mut codings: Vec<&str> = on.map(|(_, coding)| *coding).collect();
    if codings.is_empty() {
      // Only some locations have it.
      codings.push("gzip");
    }
    if codings == ["gzip"] {
      self.hint(
        "Answers are packed with gzip, as in NGINX. Without `codings` in `compression`, clients \
         that know zstd or Brotli get these, which are smaller.",
      );
    }
    let mut levels = Entries::new();
    for (name, coding, allowed) in [
      ("zstd_comp_level", "zstd", 1..=19),
      ("brotli_comp_level", "br", 0..=11),
      ("gzip_comp_level", "gzip", 1..=9),
    ] {
      let Some(one) = scope.last(name).filter(|_| codings.contains(&coding)) else {
        continue;
      };
      self.notes.done_all([one]);
      if let Ok(level) = one.word(0).parse::<u64>() {
        levels.push(entry(coding, level.clamp(*allowed.start(), *allowed.end())));
      }
    }
    entries.push(entry("codings", codings));
    if !levels.is_empty() {
      entries.push(entry("levels", table(levels)));
    }
    let length = scope
      .last("gzip_min_length")
      .and_then(|one| one.word(0).parse::<u64>().ok());
    entries.push(entry("min_bytes", length.unwrap_or(20)));
    if let Some(one) = scope.last("gzip_types") {
      let mut types = vec!["text/html".to_owned()];
      types.extend(
        one
          .texts()
          .filter(|kind| *kind != "text/html")
          .map(str::to_owned),
      );
      if types.iter().any(|kind| kind == "*") {
        self
          .notes
          .different(one, "the usual types of text are packed, and nothing else");
      } else {
        types.retain(|kind| kind.contains('/'));
        // The gateway sends scripts with the name that has been the right one since RFC 9239.
        let script = "text/javascript";
        if types.iter().any(|kind| kind.ends_with("javascript"))
          && !types.iter().any(|kind| kind == script)
        {
          types.push(script.to_owned());
        }
        entries.push(entry("types", types));
      }
    } else {
      entries.push(entry("types", vec!["text/html"]));
    }
    entries
  }

  /// The addresses with TLS or another option, with the certificates of all servers there.
  fn listeners_of(&mut self, servers: &[Server<'a>]) {
    let mut done = HashSet::new();
    for listen in servers.iter().flat_map(|server| &server.listens) {
      if !done.insert(listen.address.clone()) {
        continue;
      }
      let Some(default) = default_of(servers, &listen.address) else {
        continue;
      };
      let here = servers.iter().enumerate().filter(|(_, server)| {
        server
          .listens
          .iter()
          .any(|other| other.address == listen.address)
      });
      let mut here: Vec<(usize, &Server)> = here.collect();
      here.sort_by_key(|(index, _)| *index != default);
      let all: Vec<&Listen> = here
        .iter()
        .flat_map(|(_, server)| &server.listens)
        .filter(|other| other.address == listen.address)
        .collect();
      let mut entries = Entries::new();
      let lines = all.iter().map(|one| one.from);
      entries.extend(self.socket_options(lines.collect()));
      if all.iter().any(|one| one.tls) {
        if !all.iter().any(|one| one.quic) {
          entries.push(entry("http3", false));
        }
        let scopes: Vec<&Scope> = here.iter().map(|(_, server)| &server.scope).collect();
        if scopes
          .iter()
          .all(|scope| scope.last("ssl_certificate").is_none())
        {
          let why = "there is no ssl_certificate for it. Add one to [[certificates]]";
          self.notes.missing(listen.from, why);
        }
        let tls = self.tls(&scopes);
        entries.push(entry("tls", table(tls)));
      }
      if !entries.is_empty() {
        entries.insert(0, entry("address", listen.address.as_str()));
        let comment = format!("{} {}", listen.from.place, listen.from.show());
        self
          .listeners
          .push(Section::new("[[listeners]]", comment, entries));
      }
    }
  }

  pub fn socket_options(&mut self, lines: Vec<&'a Directive>) -> Entries {
    let mut entries = Entries::new();
    let mut push = |key: &str, value: Value| {
      if entries
        .iter()
        .all(|(other, _): &(String, Value)| other != key)
      {
        entries.push((key.to_owned(), value));
      }
    };
    for line in lines {
      for word in line.texts().skip(1) {
        let (key, value) = word.split_once('=').unwrap_or((word, ""));
        match key {
          "proxy_protocol" => push("proxy_protocol", true.into()),
          "backlog" => {
            if let Ok(number @ 1..) = value.parse::<u32>() {
              push("backlog", number.into());
            }
          }
          "so_keepalive" if value == "off" => push("keepalive", false.into()),
          "rcvbuf" | "sndbuf" => {
            if let Ok(bytes) = size(value) {
              let key = if key == "rcvbuf" {
                "receive_buffer"
              } else {
                "send_buffer"
              };
              push(key, bytes.into());
            }
          }
          "ssl" | "http2" | "quic" | "http3" | "default_server" | "default" | "reuseport"
          | "bind" | "deferred" | "ipv6only" | "so_keepalive" | "fastopen" | "udp" => {}
          _ => self
            .notes
            .different(line, &format!("{key} has no counterpart")),
        }
      }
    }
    entries
  }

  /// How an address speaks TLS. The first of these servers is the default.
  pub fn tls(&mut self, servers: &[&Scope<'a>]) -> Entries {
    let mut names: Vec<String> = Vec::new();
    for scope in servers {
      let certificates = scope.group(&["ssl_certificate"]);
      let keys = scope.group(&["ssl_certificate_key"]);
      for (certificate, key) in certificates.into_iter().zip(keys) {
        self.notes.done_all([certificate, key]);
        match self.certificate(certificate, key, scope) {
          Ok(name) if !names.contains(&name) => names.push(name),
          Ok(_) => {}
          Err(why) => self.notes.missing(certificate, &why),
        }
      }
    }
    let mut tls = vec![entry("certificates", names)];
    let get = |name: &str| servers.iter().find_map(|scope| scope.last(name));
    if let Some(one) = get("ssl_protocols") {
      match oldest_tls(one) {
        "1.3" => tls.push(entry("min_version", "1.3")),
        _ if one.texts().any(is_old_tls) => self.notes.different(one, OLD_TLS),
        _ => {}
      }
      self.notes.done(one);
    }
    if let Some(one) = get("ssl_early_data") {
      if one.word(0) == "on" {
        tls.push(entry("early_data", true));
      }
      self.notes.done(one);
    }
    let verifies = servers.iter().filter_map(|scope| {
      let verify = scope.last("ssl_verify_client")?;
      (verify.word(0) != "off").then_some((*scope, verify))
    });
    // The strictest one counts for the whole address, so that nobody gets in who didn't before.
    let strictness = |word: &str| {
      ["optional_no_ca", "optional", "on"]
        .iter()
        .position(|one| *one == word)
    };
    let strictest = verifies
      .clone()
      .rev()
      .max_by_key(|(_, one)| strictness(one.word(0)));
    let authorities_of = |scope: &Scope<'a>| {
      let own = scope.last("ssl_client_certificate");
      own.or_else(|| scope.last("ssl_trusted_certificate"))
    };
    let verify = strictest.map(|(_, verify)| verify);
    let authorities = strictest.and_then(|(scope, _)| authorities_of(scope));
    for (scope, other) in verifies {
      let theirs = authorities_of(scope).map(|one| one.word(0));
      if theirs != authorities.map(|one| one.word(0)) {
        self.notes.missing(
          other,
          "an address has one file with authorities, and another server there has a different one",
        );
      } else {
        self.notes.done(other);
      }
    }
    if let (Some(verify), Some(authorities)) = (verify, authorities) {
      let file = self.conf_file(authorities.word(0));
      let mut client = vec![entry("authorities", file)];
      if verify.word(0) != "on" {
        client.push(entry("required", false));
      }
      if verify.word(0) == "optional_no_ca" {
        client.push(entry("verify", false));
      }
      if let Some(revoked) = get("ssl_crl") {
        client.push(entry("revoked", self.conf_file(revoked.word(0))));
        self.notes.done(revoked);
      }
      tls.push(entry("client_certificates", table(client)));
      self.notes.done_all([verify, authorities]);
      if servers.len() > 1 {
        self.notes.different(
          verify,
          "it counts for the whole address, not for one name there",
        );
      }
    }
    tls
  }

  fn certificate(
    &mut self,
    certificate: &Directive,
    key: &Directive,
    scope: &Scope<'a>,
  ) -> Result<String, String> {
    let file = self.template(certificate.word(0), scope)?;
    if file.contains("${") || file.starts_with("data:") {
      return Err(
        "each certificate has its file here, and none is chosen by a variable".to_owned(),
      );
    }
    let file = self.conf_file(&file.replace("$$", "$"));
    let key = self.conf_file(key.word(0));
    let made = format!("certificate {file} {key}");
    if let Some(name) = self.made.get(&made) {
      return Ok(name.clone());
    }
    self.hint_at_rights();
    if file.starts_with("/etc/letsencrypt/") {
      self.hint(
        "`certbot --nginx` can't renew a certificate once NGINX is gone. The gateway can get its \
         own: `[acme]`, and in `[[certificates]]` the option `hosts` instead of the files.",
      );
    }
    let mut steps = file.rsplit('/');
    let last = steps.next().unwrap_or_default();
    let last = last
      .split('.')
      .next()
      .filter(|_| last.matches('.').count() == 1)
      .unwrap_or(last);
    let last = last.trim_end_matches(".pem").trim_end_matches(".crt");
    let is_usual = [
      "fullchain",
      "cert",
      "certificate",
      "chain",
      "server",
      "tls",
      "bundle",
    ];
    let wish = match is_usual.contains(&last) {
      true => steps.next().unwrap_or(last),
      false => last,
    };
    let name = self.names.new_name("certificate", &as_name(wish));
    let mut entries = vec![entry("name", name.as_str())];
    entries.push(entry("certificate", file));
    entries.push(entry("key", key));
    if let Some(ocsp) = scope.last("ssl_stapling_file") {
      entries.push(entry("ocsp", self.conf_file(ocsp.word(0))));
      self.notes.done(ocsp);
    }
    let comment = format!("{} {}", certificate.place, certificate.show());
    self
      .certificates
      .push(Section::new("[[certificates]]", comment, entries));
    self.made.insert(made, name.clone());
    Ok(name)
  }
}

/// How long bodies may be on most servers that do something with them.
fn usual_body(http: &[Directive]) -> u64 {
  let written = |level: &[Directive]| {
    let one = level
      .iter()
      .rfind(|one| one.name == "client_max_body_size")?;
    size(one.word(0)).ok()
  };
  let for_all = written(http).unwrap_or(USUAL_BODY);
  let has = |server: &&Directive, name: &str| server.inner().iter().any(|one| one.name == name);
  let servers = http.iter().filter(|one| one.name == "server");
  let servers = servers.filter(|server| has(server, "location") && !has(server, "return"));
  let mut counts: Vec<(u64, usize)> = Vec::new();
  for bytes in servers.map(|server| written(server.inner()).unwrap_or(for_all)) {
    match counts.iter_mut().find(|(other, _)| *other == bytes) {
      Some((_, count)) => *count += 1,
      None => counts.push((bytes, 1)),
    }
  }
  counts.reverse();
  counts
    .into_iter()
    .max_by_key(|(_, count)| *count)
    .map_or(for_all, |(bytes, _)| bytes)
}

/// The server that takes requests for unknown names there: the one that says so, or the first.
fn default_of(servers: &[Server], address: &str) -> Option<usize> {
  let find = |only_default: bool| {
    servers.iter().position(|server| {
      let mut listens = server.listens.iter();
      listens.any(|one| one.address == address && (one.is_default || !only_default))
    })
  };
  find(true).or_else(|| find(false))
}

/// The address and the port of `listen`.
fn split_listen(text: &str, usual: u16) -> Option<(String, u16)> {
  if text.starts_with("unix:") {
    return None;
  }
  if let Ok(port) = text.parse() {
    return Some(("0.0.0.0".to_owned(), port));
  }
  let (host, port) = match text.rsplit_once(':') {
    Some((host, port)) if !port.contains(']') => (host, port.parse().ok()?),
    _ => (text, usual),
  };
  let host = match host {
    "*" | "" => "0.0.0.0",
    "localhost" => "127.0.0.1",
    other => other,
  };
  format!("{host}:{port}").parse::<SocketAddr>().ok()?;
  Some((host.to_owned(), port))
}

/// Which requests of a server aren't logged, though the server itself has a log.
fn unlogged(site: &Site, server: &Scope) -> Logic {
  let is_off = |scope: &Scope| {
    let logs = scope.group(&["access_log"]);
    logs.iter().any(|one| one.word(0) == "off")
  };
  let mut all = Logic::Never;
  if is_off(server) {
    return all;
  }
  for location in site
    .locations
    .iter()
    .filter(|location| is_off(&location.scope))
  {
    let test = match &location.fits {
      Fits::Exact(path) => Logic::one_of("path", std::slice::from_ref(path)),
      Fits::Start(path) => Logic::Test(format!("path starts_with {}", crate::logic::quote(path))),
      Fits::Matching(_) => location.test().unwrap_or(Logic::Never),
      Fits::Named(_) => Logic::Never,
    };
    all = all.or(test);
  }
  all
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::testing::http;

  #[test]
  fn addresses_to_listen_on_are_read() {
    let is = |host: &str, port| Some((host.to_owned(), port));
    assert_eq!(split_listen("81", 80), is("0.0.0.0", 81));
    assert_eq!(split_listen("*:81", 80), is("0.0.0.0", 81));
    assert_eq!(split_listen("127.0.0.1", 80), is("127.0.0.1", 80));
    assert_eq!(split_listen("localhost:81", 80), is("127.0.0.1", 81));
    assert_eq!(split_listen("[::]:443", 80), is("[::]", 443));
    assert_eq!(split_listen("[::1]", 80), is("[::1]", 80));
    assert_eq!(split_listen("unix:/run/a.sock", 80), None);
    assert_eq!(split_listen("nothing:80", 80), None);
  }

  #[test]
  fn names_and_addresses_lead_to_the_same_server() {
    http(
      "server { listen 8000 default_server; listen [::]:8000 default_server; server_name _; return 444; }
       server { listen 8000; server_name a.test .b.test; return 204; }
       server { listen 8000; server_name a.test; return 200; }
       server { listen 81; server_name a.test; return 204; }",
    )
    .has("name = \"any-other\"\nlisten = [\"0.0.0.0:18000\", \"[::]:18000\"]\n[[virtual_servers.routes]]")
    .has("listen = \"0.0.0.0:18000\"\nhosts = [\"a.test\", \"b.test\", \"*.b.test\"]\n[[")
    .has("listen = \"0.0.0.0:81\"\nhosts = [\"a.test\"]\ndefault_on = \"0.0.0.0:81\"")
    .is_all()
    .says("no request gets here");
    http("server { server_name ~^a; return 204; }").says("not a regular expression");
  }

  #[test]
  fn addresses_with_tls_have_all_certificates() {
    http(
      "server { listen 443 ssl backlog=512; server_name a.test; ssl_certificate /c/a/fullchain.pem;
         ssl_certificate_key /c/a/key.pem; ssl_protocols TLSv1.3; return 204; }
       server { listen 443 ssl default_server; listen 443 quic; server_name b.test; ssl_certificate b.pem;
         ssl_certificate_key b.key; ssl_client_certificate ca.pem; ssl_verify_client optional; return 204; }",
    )
    .has(
      "address = \"0.0.0.0:443\"
       backlog = 512
       tls = { certificates = [\"b\", \"a\"], min_version = \"1.3\", client_certificates = { authorities = \"/n/ca.pem\", required = false } }",
    )
    .has("name = \"a\"\ncertificate = \"/c/a/fullchain.pem\"\nkey = \"/c/a/key.pem\"")
    .says("it counts for the whole address");
  }

  #[test]
  fn what_counts_for_all_stands_at_the_top() {
    http(
      "client_max_body_size 20m; client_header_timeout 5s; set_real_ip_from 10.0.0.0/8;
       gzip on; gzip_types text/css; gzip_min_length 1000; gzip_comp_level 6;
       server {
         location / { proxy_pass http://127.0.0.1:81; }
         location /big { client_max_body_size 0; gzip off; proxy_pass http://127.0.0.1:81; }
       }",
    )
    .has("trusted_proxies = [\"10.0.0.0/8\"]\nlimits = { header_timeout_seconds = 5, max_request_bytes = 20971520 }")
    .has("compression = { private = true, codings = [\"gzip\"], levels = { gzip = 6 }, min_bytes = 1000, types = [\"text/html\", \"text/css\"] }")
    .has("max_request_bytes = 9223372036854775807\npool = \"127-0-0-1-81\"\ncompression = false")
    .is_all();
  }

  #[test]
  fn the_strictest_server_says_who_needs_a_certificate() {
    let server = |name: &str, verify: &str, file: &str| {
      format!(
        "server {{ listen 443 ssl; server_name {name}; ssl_certificate a.pem;
           ssl_certificate_key a.key; ssl_client_certificate {file}; ssl_verify_client {verify};
           root /srv; }}"
      )
    };
    let two = |one: &str, other: &str, file: &str| {
      let (one, other) = (
        server("a.example", one, "ca.pem"),
        server("b.example", other, file),
      );
      http(&format!("{one} {other}"))
    };
    for imported in [
      two("optional", "on", "ca.pem"),
      two("on", "optional_no_ca", "ca.pem"),
    ] {
      imported
        .has_not("required = false")
        .has_not("verify = false");
    }
    two("optional", "optional_no_ca", "ca.pem")
      .has("tls = { certificates = [\"a\"], client_certificates = { authorities = \"/n/ca.pem\", required = false } }");
    two("on", "on", "cb.pem").says("another server there has a different one");
  }
}
