//! What answers a request in a location: servers, scripts or files.

use crate::import::{Cases, Import, Rule};
use crate::locations::{Fits, Site};
use crate::logic::{Logic, quote};
use crate::out::{Entries, Value, entry, one_or_many, table};
use crate::pools::{Talk, Wanted};
use crate::read::Directive;
use crate::rewrite::{At, NoFile, Phase};
use crate::scope::{Scope, variables};
use crate::words::{plain_in_regex, seconds, time};

/// What answers.
#[derive(Default)]
pub struct Content {
  /// `pool`, `files`, `strip_prefix` and so on.
  pub ways: Entries,
  /// What has to happen just before.
  pub rules: Vec<Rule>,
  pub servers: Option<Servers>,
  pub files: Option<Files>,
}

/// About the servers that answer.
#[derive(Clone)]
pub struct Servers {
  pub pool: String,
  pub talk: Talk,
  /// The hosts that NGINX names when nobody says another one.
  pub hosts: Cases,
  /// Whether they get another path, which redirects from them have to be repaired for.
  pub has_own_paths: bool,
}

#[derive(Clone)]
pub struct Files {
  pub folder: String,
  /// Taken away from the path before it is looked up.
  pub prefix: String,
}

/// `http://app/v1/` in its parts.
struct Address {
  tls: bool,
  host: String,
  /// With its slash, if there is one.
  rest: Option<String>,
}

impl<'a> Import<'a> {
  /// What a location does with a request that got through its rules.
  ///
  /// # Errors
  /// Says why the gateway can't do the same.
  pub fn content(
    &mut self,
    site: &mut Site<'a>,
    index: usize,
    scope: &Scope<'a>,
    phase: &Phase<'a>,
  ) -> Result<Content, String> {
    let own = |name: &str| scope.own(name).last();
    let mut content = if let Some(one) = own("proxy_pass") {
      self.notes.done(one);
      self.proxied(site, index, scope, one, Talk::Http, phase)?
    } else if let Some(one) = own("grpc_pass") {
      self.notes.done(one);
      self.proxied(site, index, scope, one, Talk::Grpc, phase)?
    } else if let Some(one) = own("fastcgi_pass") {
      self.notes.done(one);
      return self.scripts(scope, one);
    } else if let Some(one) = own("stub_status").or_else(|| own("vhost_traffic_status_display")) {
      let not_found = table(vec![entry("status", 404_u16)]);
      self
        .notes
        .not_needed(one, "`limentin status` and [metrics] have the numbers");
      return Ok(Content {
        rules: vec![Rule::always(vec![entry("answer", not_found)])],
        ..Content::default()
      });
    } else if let Some(one) = phase.without_file.and_then(only_servers) {
      // The files first, and the servers for everything else.
      self.notes.done(one);
      self.proxied(site, index, scope, one, Talk::Http, phase)?
    } else {
      let others = [
        "uwsgi_pass",
        "scgi_pass",
        "memcached_pass",
        "js_content",
        "empty_gif",
      ];
      let has_lua = |one: &&Directive| one.name.starts_with("content_by_lua");
      let level = scope.chain.last().copied().unwrap_or_default();
      let is_other = |one: &&Directive| others.contains(&one.name.as_str()) || has_lua(one);
      if let Some(one) = level.iter().find(is_other) {
        return Err(format!("nothing here does the same as {}", one.name));
      }
      return self.files(site, index, scope, phase);
    };
    if let Some(one) = scope.tries() {
      self
        .notes
        .missing(one, "in a location with servers, there are no files to try");
    }
    if let Some(no_file) = phase.without_file {
      if only_servers(no_file).is_none() {
        return Err("what happens to a request without a file can't be written here".to_owned());
      }
      self.notes.done_all(no_file.inner);
      let mut files = self.folder_of(site, index, scope)?;
      no_file.limit(&mut files);
      content.ways.insert(0, entry("files", table(files)));
    }
    Ok(content)
  }

  fn proxied(
    &mut self,
    site: &Site<'a>,
    index: usize,
    scope: &Scope<'a>,
    one: &'a Directive,
    talk: Talk,
    phase: &Phase<'a>,
  ) -> Result<Content, String> {
    let mut content = Content::default();
    let mut first: Option<(Address, String)> = None;
    let mut hosts = Cases::new();
    let mut covered = Logic::Never;
    for (when, text) in self.expand(one.word(0), scope)? {
      let Ok(address) = split_address(&text) else {
        // A map often has nothing for all others, and then NGINX has no server.
        covered = when.not().and(covered);
        continue;
      };
      let wanted = Wanted {
        target: address.host.clone(),
        tls: address.tls,
        talk: talk.clone(),
        more: Vec::new(),
      };
      let pool = self.pool(wanted, one, scope)?;
      covered = covered.or(when.clone());
      let is_socket = address.host.starts_with("unix:");
      let host = if is_socket {
        "localhost"
      } else {
        address.host.as_str()
      };
      hosts.push((
        if hosts.is_empty() {
          Logic::Always
        } else {
          when.clone()
        },
        host.to_owned(),
      ));
      match &first {
        None => first = Some((address, pool)),
        Some((other, _)) if other.rest != address.rest => {
          return Err("the servers get different paths".to_owned());
        }
        Some(_) => content
          .rules
          .push(Rule::new(when, vec![entry("pool", pool)])),
      }
    }
    let (address, pool) = first.ok_or("it names no server")?;
    if covered != Logic::Always {
      let nobody = table(vec![entry("status", 502_u16)]);
      content
        .rules
        .push(Rule::new(covered.not(), vec![entry("answer", nobody)]));
    }
    let has_variables = !variables(one.word(0)).is_empty();
    let own_paths = match &address.rest {
      None => false,
      Some(rest) if has_variables => {
        content.rules.extend(self.whole_path(rest, scope)?);
        false
      }
      Some(rest) => {
        match phase.has_new_path() {
          // After `rewrite … break`, NGINX leaves the path as it is.
          true => {
            let how = "the path after it doesn't count, because `rewrite` has already changed it";
            self.notes.different(one, how);
          }
          false => self.other_path(site, index, one, rest, &mut content)?,
        }
        true
      }
    };
    content.ways.insert(0, entry("pool", pool.as_str()));
    let prefix = talk.prefix();
    let times =
      ["read_timeout", "send_timeout"].map(|name| scope.last(&format!("{prefix}_{name}")));
    let mut longest = 0;
    for one in times.into_iter().flatten() {
      match time(one.word(0)) {
        Ok(time) => {
          longest = longest.max(seconds(time));
          self.notes.done(one);
        }
        Err(why) => self.notes.missing(one, &why),
      }
    }
    if longest > 0 && longest != 60 {
      content.ways.push(entry("idle_seconds", longest));
    }
    content.servers = Some(Servers {
      pool,
      talk,
      hosts,
      has_own_paths: own_paths,
    });
    Ok(content)
  }

  /// A path with variables in it: the servers get exactly this.
  fn whole_path(&mut self, rest: &str, scope: &Scope<'a>) -> Result<Option<Rule>, String> {
    let mut path = self.template(rest, scope)?;
    let same = ["${sent_target}", "${path}${with_query}", "${path}?${query}"];
    if same.contains(&path.as_str()) {
      return Ok(None);
    }
    if !path.contains('?') && !path.contains("${with_query}") && !path.contains("${sent_target}") {
      path.push('?');
    }
    let when = scope.bind(Logic::Always, &path);
    Ok(Some(Rule::new(when, vec![entry("rewrite", path)])))
  }

  /// `location /api/` with `proxy_pass http://app/v1/`: one start of the path instead of another.
  fn other_path(
    &mut self,
    site: &Site<'a>,
    index: usize,
    one: &Directive,
    rest: &str,
    content: &mut Content,
  ) -> Result<(), String> {
    let mut to = crate::scope::escape(rest);
    let mut query = "";
    if to.contains('?') {
      query = "${and_query}";
    }
    match site.locations.get(index).map(|location| &location.fits) {
      Some(Fits::Start(start)) if start == rest => {}
      Some(Fits::Start(start)) if rest == "/" => {
        if !start.ends_with('/') {
          let how = format!("/x below {start} goes to the server as /x, and not as //x");
          self.notes.different(one, &how);
        }
        content.ways.push(entry("strip_prefix", true));
      }
      Some(Fits::Start(start)) => {
        let when = format!(
          "path ~ {}",
          quote(&format!("^{}(.*)$", plain_in_regex(start)))
        );
        to = format!("{to}${{1}}{query}");
        content
          .rules
          .push(Rule::new(Logic::Test(when), vec![entry("rewrite", to)]));
      }
      Some(Fits::Exact(path)) if path == rest => {}
      Some(Fits::Exact(_)) => {
        content
          .rules
          .push(Rule::always(vec![entry("rewrite", format!("{to}{query}"))]));
      }
      _ => return Err("NGINX itself refuses a path here".to_owned()),
    }
    Ok(())
  }

  /// A text whose variables have only a few values, without them. The last case that holds counts.
  pub fn expand(&mut self, text: &str, scope: &Scope<'a>) -> Result<Cases, String> {
    let mut done: Cases = Vec::new();
    let mut open = vec![(Logic::Always, text.to_owned(), 0)];
    while let Some((when, text, depth)) = open.pop() {
      // What comes after the host may have variables.
      let host = text
        .split_once("://")
        .map_or(text.as_str(), |(_, rest)| rest);
      let scheme = text.len() - host.len();
      let end = host
        .find('/')
        .filter(|_| !host.starts_with("unix:"))
        .unwrap_or(host.len());
      let head = text.get(..scheme + end).unwrap_or(&text);
      let names = variables(head);
      let wanted = names
        .iter()
        .find(|name| !name.ends_with("uri") && *name != "is_args");
      let Some(name) = wanted else {
        done.push((when, text));
        continue;
      };
      if depth > 5 || done.len() + open.len() > 200 {
        return Err("too many servers could be meant".to_owned());
      }
      let why = "the gateway only goes to servers that its config names, and not wherever a \
                 variable points";
      let values = self
        .values(name, scope)
        .map_err(|_| format!("${name}: {why}"))?;
      // From the back, because the last one is taken first.
      for (also, value) in values.into_iter().rev() {
        let text = text
          .replace(&format!("${{{name}}}"), &value)
          .replace(&format!("${name}"), &value);
        open.push((when.clone().and(also), text, depth + 1));
      }
    }
    Ok(done)
  }

  fn scripts(&mut self, scope: &Scope<'a>, one: &'a Directive) -> Result<Content, String> {
    let targets = self.expand(one.word(0), scope)?;
    let target = match targets.as_slice() {
      [(_, only)] => only.clone(),
      _ => return Err("scripts have one pool in a location".to_owned()),
    };
    let fastcgi = self.params(scope)?;
    // A regular expression usually says itself that only scripts are meant.
    let takes_all = scope.brackets.is_none();
    if takes_all && !fastcgi.iter().any(|(key, _)| key == "script") {
      let how = "a path that doesn't lead to a script is a 404 here. With any_path = true in \
                 fastcgi, the scripts get those too";
      self.notes.different(one, how);
    }
    let wanted = Wanted {
      target,
      tls: false,
      talk: Talk::FastCgi,
      more: vec![entry("fastcgi", table(fastcgi))],
    };
    let pool = self.pool(wanted, one, scope)?;
    let mut ways = vec![entry("pool", pool.as_str())];
    if let Some(one) = scope.last("fastcgi_read_timeout") {
      match time(one.word(0)) {
        Ok(time) if seconds(time) != 60 => ways.push(entry("idle_seconds", seconds(time))),
        Ok(_) => {}
        Err(why) => self.notes.missing(one, &why),
      }
      self.notes.done(one);
    }
    self.notes.done_all(scope.last("fastcgi_send_timeout"));
    if let Some(one) = scope.tries() {
      match one.texts().last() {
        Some("=404") => self
          .notes
          .not_needed(one, "PHP says by itself that a script isn't there"),
        _ => self.notes.different(
          one,
          "every path here goes to the scripts, also one without a file",
        ),
      }
    }
    Ok(Content {
      ways,
      servers: Some(Servers {
        pool,
        talk: Talk::FastCgi,
        hosts: Cases::new(),
        has_own_paths: false,
      }),
      ..Content::default()
    })
  }

  /// `fastcgi_param` and what belongs to it.
  fn params(&mut self, scope: &Scope<'a>) -> Result<Entries, String> {
    let root = scope.fixed.get("document_root").cloned();
    let mut folder = root.clone();
    let (mut fastcgi, mut params) = (Entries::new(), Entries::new());
    for one in scope.group(&["fastcgi_param"]) {
      let (name, value) = (one.word(0), one.word(1));
      let plain = value.replace(['{', '}'], "");
      match name {
        "SCRIPT_FILENAME" => {
          let start = plain.strip_suffix("$fastcgi_script_name");
          match start.unwrap_or(&plain) {
            "$document_root" | "$document_root/" if start.is_some() => {}
            "$realpath_root" if start.is_some() => fastcgi.push(entry("follow_links", true)),
            "$request_filename" => {}
            other => {
              let whole = self.template(other, scope)?;
              if whole.contains("${") {
                self
                  .notes
                  .missing(one, "the folder of the scripts is a plain text here");
                continue;
              }
              if start.is_some() {
                folder = Some(whole);
              } else {
                let base = root
                  .as_deref()
                  .filter(|root| whole.starts_with(&format!("{root}/")));
                let cut = base.map_or_else(|| whole.rfind('/').unwrap_or(0), str::len);
                let (start, script) = whole.split_at_checked(cut).unwrap_or(("", &whole));
                folder = Some(start.to_owned());
                fastcgi.push(entry("script", script));
              }
            }
          }
          self.notes.done(one);
        }
        "DOCUMENT_ROOT" if ["$document_root", "$realpath_root"].contains(&plain.as_str()) => {
          self.notes.done(one);
        }
        "HTTP_PROXY" if value.is_empty() => {
          self
            .notes
            .not_needed(one, "scripts never see the header Proxy");
        }
        _ if is_usual_param(name) && !is_special(name, &plain) => self.notes.done(one),
        _ => match self.template(value, scope) {
          Ok(value) => {
            params.push(entry(name, value));
            self.notes.done(one);
          }
          Err(_) if name == "HTTPS" => {
            let how = "scripts learn HTTPS from the scheme of the request. Name the proxies before \
                       the gateway in trusted_proxies, and what they say about it counts";
            self.notes.different(one, how);
          }
          Err(why) => {
            self.notes.missing(one, &why);
            if name.starts_with("HTTP_") {
              // Without it, the script would take what a client writes into this header.
              params.push(entry(name, ""));
            }
          }
        },
      }
    }
    let folder = folder.ok_or("nothing says in which folder the scripts are")?;
    fastcgi.insert(0, entry("folder", self.whole_file(&folder)));
    if let Some(index) = scope.last("fastcgi_index") {
      if index.word(0) != "index.php" {
        fastcgi.push(entry("index", index.word(0)));
      }
      self.notes.done(index);
    }
    if let Some(split) = scope.last("fastcgi_split_path_info") {
      match split.word(0).contains(".php") || split.word(0).contains("[.]php") {
        true => self.notes.done(split),
        false => self
          .notes
          .different(split, "the name of a script ends with .php here"),
      }
    }
    let mut seen = Vec::new();
    params.retain(|(name, _)| {
      let is_new = !seen.contains(name);
      seen.push(name.clone());
      is_new
    });
    if !params.is_empty() {
      fastcgi.push(entry("params", table(params)));
    }
    if let Some(keep) = scope.last("fastcgi_keep_conn") {
      if keep.word(0) == "on" {
        fastcgi.push(entry("keep", 8_u32));
      }
      self.notes.done(keep);
    }
    Ok(fastcgi)
  }

  /// The folder of a location with how its files are looked up, but not what happens when there is
  /// none.
  pub fn folder_of(
    &mut self,
    site: &Site<'a>,
    index: usize,
    scope: &Scope<'a>,
  ) -> Result<Entries, String> {
    let files = self.place_of(site, index, scope)?;
    let mut entries = vec![entry("folder", files.folder)];
    if let Some(one) = scope.last("index") {
      let (names, paths): (Vec<&str>, Vec<&str>) =
        one.texts().partition(|name| !name.contains('/'));
      let names: Vec<String> = names.into_iter().map(str::to_owned).collect();
      let tries = scope.tries().and_then(|tries| tries.texts().last());
      let is_exact = site
        .locations
        .get(index)
        .is_some_and(|one| location_is_exact(&one.fits));
      let is_covered = |path: &&str| is_exact || tries == Some(*path);
      if !paths.iter().all(is_covered) || names.iter().any(|name| name.contains('$')) {
        self
          .notes
          .different(one, "only names of files in the same folder count");
      }
      let names: Vec<String> = names
        .into_iter()
        .filter(|name| !name.contains('$'))
        .collect();
      if names != ["index.html"] {
        entries.push(entry("index", one_or_many(names)));
      }
      self.notes.done(one);
    }
    let mut packed = Vec::new();
    for (name, coding) in [
      ("brotli_static", "br"),
      ("zstd_static", "zstd"),
      ("gzip_static", "gzip"),
    ] {
      if let Some(one) = scope.last(name) {
        if one.word(0) != "off" {
          packed.push(coding);
        }
        self.notes.done(one);
      }
    }
    if !packed.is_empty() {
      entries.push(entry("packed", packed));
    }
    if let Some(one) = scope.last("autoindex") {
      if one.word(0) == "on" {
        entries.push(entry("listing", true));
      }
      self.notes.done(one);
    }
    let is_hidden = site
      .locations
      .get(index)
      .is_some_and(|one| match &one.fits {
        Fits::Exact(path) | Fits::Start(path) => {
          path.contains("/.") && !path.contains("/.well-known")
        }
        _ => false,
      });
    if is_hidden {
      entries.push(entry("hidden", true));
    }
    match scope.last("charset") {
      Some(one) if one.word(0) != "off" => {
        if !one.word(0).eq_ignore_ascii_case("utf-8") {
          entries.push(entry("charset", one.word(0)));
        }
        self.notes.done(one);
      }
      _ => entries.push(entry("charset", "")),
    }
    let types = self.types(scope);
    if !types.is_empty() {
      entries.push(entry("types", table(types)));
    }
    self.hint(
      "Files whose name begins with a dot, and scripts such as `.php`, are never sent as files. \
       `hidden = true` in `files` changes this.",
    );
    Ok(entries)
  }

  /// Which folder has the files, and what is taken away from the path.
  pub fn place_of(
    &mut self,
    site: &Site<'a>,
    index: usize,
    scope: &Scope<'a>,
  ) -> Result<Files, String> {
    let location = site
      .locations
      .get(index)
      .ok_or("there is no such location")?;
    let (folder, prefix) = match scope.own("alias").last() {
      Some(alias) => {
        self.notes.done(alias);
        let prefix = match &location.fits {
          Fits::Exact(path) | Fits::Start(path) => path.clone(),
          _ => {
            return Err(
              "an alias with a regular expression can't be written here. Often a folder \
                        with links does the same"
                .to_owned(),
            );
          }
        };
        (self.template(alias.word(0), scope)?, prefix)
      }
      None => {
        self.notes.done_all(scope.last("root"));
        match scope.fixed.get("document_root") {
          Some(root) => (crate::scope::escape(root), String::new()),
          None if scope.last("root").is_some() => {
            return Err(
              "a folder with a variable in its name can't be written here. A virtual \
                        server for each value can"
                .to_owned(),
            );
          }
          None => return Err("nothing says which folder has the files".to_owned()),
        }
      }
    };
    if folder.contains("${") {
      return Err("a folder with a variable in its name can't be written here".to_owned());
    }
    let folder = self.whole_file(&folder.replace("$$", "$"));
    let folder = match folder.trim_end_matches('/') {
      "" => "/".to_owned(),
      rest if location_is_exact(&location.fits) => rest.to_owned(),
      rest => rest.to_owned(),
    };
    Ok(Files { folder, prefix })
  }

  /// `types`, when they aren't just the long list that comes with NGINX.
  fn types(&mut self, scope: &Scope<'a>) -> Entries {
    let mut types = Entries::new();
    for block in scope.group(&["types"]) {
      self.notes.done(block);
      if block.inner().len() > 40 {
        self
          .notes
          .not_needed(block, "the gateway knows the usual types");
        continue;
      }
      for line in block.inner() {
        let ends = line
          .texts()
          .filter(|end| !types.iter().any(|(other, _)| other == end));
        let ends: Vec<(String, Value)> = ends.map(|end| entry(end, line.name.as_str())).collect();
        types.extend(ends);
        self.notes.done(line);
      }
    }
    if let Some(one) = scope.last("default_type") {
      match one.word(0) {
        "application/octet-stream" => self.notes.done(one),
        _ => self.hint(
          "A file with an unknown ending is sent as application/octet-stream, which browsers save. \
           `types` in `files` names others.",
        ),
      }
    }
    types
  }

  fn files(
    &mut self,
    site: &mut Site<'a>,
    index: usize,
    scope: &Scope<'a>,
    phase: &Phase<'a>,
  ) -> Result<Content, String> {
    if scope.last("root").is_none() && scope.own("alias").next().is_none() {
      return self.without_root(site, scope);
    }
    let place = self.place_of(site, index, scope)?;
    let is_exact = site
      .locations
      .get(index)
      .is_some_and(|one| location_is_exact(&one.fits));
    let mut content = Content::default();
    if is_exact && !place.prefix.is_empty() {
      // `location = /favicon.ico { alias /srv/icon.ico; }`
      content.rules = vec![Rule::always(self.one_file(&place.folder, scope, 200)?)];
      return Ok(content);
    }
    let mut entries = self.folder_of(site, index, scope)?;
    if let Some(one) = scope.tries() {
      self.try_files(site, index, one, scope, &place, &mut entries, &mut content)?;
    } else if let Some(no_file) = phase.without_file.or(site.without_file) {
      self.without_file(site, no_file.inner, scope, &mut entries)?;
      no_file.limit(&mut entries);
    } else if is_folder(site, index)
      && let Some(path) = scope.last("index").and_then(|one| one.texts().last())
      && path.contains('/')
    {
      // `index index.php /index.php$request_uri`
      entries.push(entry("otherwise", self.jump_target(path, scope)?));
    }
    content.ways.push(entry("files", table(entries)));
    if !place.prefix.is_empty() {
      content.ways.push(entry("strip_prefix", true));
    }
    content.files = Some(place);
    Ok(content)
  }

  /// Files of a server that says nothing about where they are.
  fn without_root(&mut self, site: &mut Site<'a>, scope: &Scope<'a>) -> Result<Content, String> {
    self.hint(
      "Without `root`, NGINX looks for files in the folder html where it was installed. The \
       gateway answers as if there were none.",
    );
    let last = scope.tries().and_then(|one| {
      self.notes.done(one);
      one.texts().last()
    });
    let entries = match last {
      Some(code) if code.starts_with('=') => {
        let code: u16 = code
          .trim_start_matches('=')
          .parse()
          .map_err(|_| "it has no status")?;
        entry("answer", table(vec![entry("status", code)]))
      }
      Some(name) if name.starts_with('@') => {
        let target = site
          .named(name)
          .ok_or_else(|| format!("there is no location {name}"))?;
        entry("go_to", site.name(target))
      }
      Some(path) => entry("go_to", self.jump_target(path, scope)?),
      None => entry("answer", table(vec![entry("status", 404_u16)])),
    };
    Ok(Content {
      rules: vec![Rule::always(vec![entries])],
      ..Content::default()
    })
  }

  /// An answer with one file, whose path is known now.
  pub fn one_file(
    &mut self,
    file: &str,
    scope: &Scope<'a>,
    status: u16,
  ) -> Result<Entries, String> {
    if !self.folder.is_file(std::path::Path::new(file)) {
      return Err(format!("there is no file {file} on this computer"));
    }
    let end = file.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let own = self.types(scope);
    let own = own.iter().find_map(|(other, kind)| match kind {
      Value::Text(kind) if *other == end => Some(kind.clone()),
      _ => None,
    });
    let kind = own.unwrap_or_else(|| usual_type(&end).to_owned());
    let mut answer = vec![entry("file", file), entry("content_type", kind)];
    if status != 0 {
      answer.insert(0, entry("status", status));
    }
    Ok(vec![entry("answer", table(answer))])
  }

  #[expect(
    clippy::too_many_arguments,
    reason = "all of them are parts of one location"
  )]
  fn try_files(
    &mut self,
    site: &mut Site<'a>,
    index: usize,
    one: &'a Directive,
    scope: &Scope<'a>,
    place: &Files,
    entries: &mut Entries,
    content: &mut Content,
  ) -> Result<(), String> {
    let texts: Vec<&str> = one.texts().collect();
    let Some((last, tries)) = texts.split_last() else {
      return Err("try_files needs two words".to_owned());
    };
    let (mut endings, mut has_index) = (Vec::new(), false);
    for text in tries {
      match text.replace(['{', '}'], "").strip_prefix("$uri") {
        Some("") => {}
        Some("/") => has_index = true,
        Some(end) if end.starts_with('.') && !end.contains(['/', '$']) => {
          endings.push(end.to_owned());
        }
        Some(end) if end.starts_with("/index.") && !end.contains('$') => has_index = true,
        _ => {
          let why = format!("{text} can't be tried here, only $uri, $uri/ and $uri with an ending");
          self.notes.different(one, &why);
        }
      }
    }
    if !has_index {
      entries.retain(|(key, _)| key != "index");
      entries.push(entry("index", Vec::<String>::new()));
    }
    if !endings.is_empty() {
      entries.push(entry("endings", endings));
    }
    if has_index && !last.starts_with('=') {
      self.notes.different(
        one,
        &format!("a folder without an index goes on to {last}, and NGINX answers with 403"),
      );
    }
    if let Some(code) = last.strip_prefix('=') {
      if code != "404" {
        let code: u16 = code.parse().map_err(|_| format!("{last} is no status"))?;
        let answer = table(vec![entry("status", code)]);
        let when = Logic::test("status == 404 && !server");
        content
          .rules
          .push(Rule::new(when, vec![entry("answer", answer)]));
      }
    } else if last.starts_with('@') {
      let target = site
        .named(last)
        .ok_or_else(|| format!("there is no location {last}"))?;
      entries.push(entry("otherwise", site.name(target)));
    } else {
      let path = last.split('?').next().unwrap_or(last);
      let is_plain = variables(last).is_empty() && !path.ends_with(".php");
      if is_plain && site.find(path) == Some(index) {
        let inside = path.strip_prefix(place.prefix.as_str()).unwrap_or(path);
        entries.push(entry(
          "fallback",
          format!("/{}", inside.trim_start_matches('/')),
        ));
      } else {
        let to = self.jump_target(last, scope)?;
        entries.push(entry("otherwise", to));
      }
    }
    self.notes.done(one);
    Ok(())
  }

  /// Where a request goes on, as `go_to` and `otherwise` write it.
  pub fn jump_target(&mut self, text: &str, scope: &Scope<'a>) -> Result<String, String> {
    let ends = [
      "?$args",
      "?$query_string",
      "$is_args$args",
      "$is_args$query_string",
    ];
    let plain = text.replace(['{', '}'], "");
    let without = ends.iter().find_map(|end| plain.strip_suffix(end));
    if let Some(start) = without.filter(|start| !start.contains('?')) {
      return Ok(format!("{}${{with_query}}", self.template(start, scope)?));
    }
    let mut to = self.template(text, scope)?;
    let has_query = ["?", "${with_query}", "${sent_target}"]
      .iter()
      .any(|part| to.contains(part));
    if !has_query {
      // Without `?`, the gateway would keep the query, and NGINX forgets it.
      to.push('?');
    }
    Ok(to)
  }

  /// `if (!-e $request_filename) { … }`
  fn without_file(
    &mut self,
    site: &mut Site<'a>,
    inner: &'a [Directive],
    scope: &Scope<'a>,
    entries: &mut Entries,
  ) -> Result<(), String> {
    let mut phase = Phase::default();
    self.phase(
      inner,
      &Logic::Always,
      At::Location,
      &mut scope.clone(),
      &mut phase,
    );
    let ends = |rule: &Rule| Rule::always(rule.entries.clone()).is_end();
    if !phase.rules.iter().any(ends) || !phase.breaks.is_empty() {
      return Err("what happens to a request without a file can't be written here".to_owned());
    }
    match phase.rules.as_slice() {
      [rule]
        if rule.is_end() && matches!(rule.entries.as_slice(), [(key, _)] if key == "go_to") =>
      {
        entries.extend(
          rule
            .entries
            .iter()
            .map(|(_, to)| ("otherwise".to_owned(), to.clone())),
        );
      }
      _ => {
        if !phase.rules.last().is_some_and(Rule::is_end) {
          let not_found = table(vec![entry("status", 404_u16)]);
          phase
            .rules
            .push(Rule::always(vec![entry("answer", not_found)]));
        }
        let name = site.names.new_name("route", "without-file");
        entries.push(entry("otherwise", name.as_str()));
        self.more_routes.push((name, phase.rules));
      }
    }
    Ok(())
  }
}

impl NoFile<'_> {
  /// `!-f` never looks for a file in a folder.
  fn limit(&self, files: &mut Entries) {
    if !self.is_folder_enough {
      files.retain(|(key, _)| key != "index");
      files.push(entry("index", Vec::<String>::new()));
    }
  }
}

/// The servers that are asked when a file isn't there, if nothing else happens then.
fn only_servers<'a>(no_file: NoFile<'a>) -> Option<&'a Directive> {
  let mut all = no_file.inner.iter();
  let is_known = |one: &Directive| one.name == "break" || one.name == "proxy_pass";
  if !all.clone().all(is_known) {
    return None;
  }
  all.find(|one| one.name == "proxy_pass")
}

/// Whether a location is only for one folder, and not for what is in it.
fn is_folder(site: &Site, index: usize) -> bool {
  let location = site.locations.get(index);
  location.is_some_and(|one| matches!(&one.fits, Fits::Exact(path) if path.ends_with('/')))
}

fn location_is_exact(fits: &Fits) -> bool {
  matches!(fits, Fits::Exact(_))
}

fn split_address(text: &str) -> Result<Address, String> {
  let (scheme, rest) = match text.split_once("://") {
    Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
    None => ("grpc".to_owned(), text),
  };
  let tls = match scheme.as_str() {
    "http" | "grpc" => false,
    "https" | "grpcs" => true,
    _ => return Err(format!("the gateway doesn't speak {scheme}")),
  };
  let (host, rest) = if rest.starts_with("unix:") {
    // `unix:/run/app.sock:/path`
    match rest.match_indices(':').nth(1) {
      Some((at, _)) => rest
        .split_at_checked(at)
        .map_or((rest, ""), |(host, rest)| {
          (host, rest.trim_start_matches(':'))
        }),
      None => (rest, ""),
    }
  } else {
    let end = rest.find(['/', '$', '?']).unwrap_or(rest.len());
    rest.split_at_checked(end).unwrap_or((rest, ""))
  };
  if host.is_empty() {
    return Err("it names no server".to_owned());
  }
  Ok(Address {
    tls,
    host: host.to_owned(),
    rest: Some(rest.to_owned()).filter(|rest| !rest.is_empty()),
  })
}

/// Those that every script learns anyway.
fn is_usual_param(name: &str) -> bool {
  let usual = "QUERY_STRING REQUEST_METHOD CONTENT_TYPE CONTENT_LENGTH SCRIPT_NAME REQUEST_URI \
    DOCUMENT_URI SERVER_PROTOCOL REQUEST_SCHEME HTTPS GATEWAY_INTERFACE SERVER_SOFTWARE \
    REMOTE_ADDR REMOTE_PORT REMOTE_USER SERVER_ADDR SERVER_PORT SERVER_NAME REDIRECT_STATUS \
    PATH_INFO PATH_TRANSLATED HTTP_HOST";
  usual.split_whitespace().any(|usual| usual == name)
}

/// Whether a usual one has an unusual value here, such as `HTTPS on` behind another proxy.
fn is_special(name: &str, value: &str) -> bool {
  let is_plain = variables(value).is_empty();
  match name {
    "GATEWAY_INTERFACE" | "SERVER_SOFTWARE" | "REDIRECT_STATUS" => false,
    "HTTPS" => !["$https", "$https if_not_empty"].contains(&value),
    "SERVER_NAME" | "HTTP_HOST" => is_plain && !value.is_empty() && value != "_",
    _ => is_plain && !value.is_empty(),
  }
}

/// The type of an answer with one file.
fn usual_type(end: &str) -> &'static str {
  match end {
    "html" | "htm" => "text/html",
    "json" => "application/json",
    "txt" => "text/plain",
    "xml" => "text/xml",
    "css" => "text/css",
    "js" | "mjs" => "text/javascript",
    "svg" => "image/svg+xml",
    "png" => "image/png",
    "gif" => "image/gif",
    "jpg" | "jpeg" => "image/jpeg",
    "webp" => "image/webp",
    "ico" => "image/x-icon",
    "pdf" => "application/pdf",
    _ => "application/octet-stream",
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::testing::server;

  #[test]
  fn addresses_of_servers_are_split() {
    let split = |text: &str| {
      let address = split_address(text).expect(text);
      (address.tls, address.host, address.rest)
    };
    let is = |tls, host: &str, rest: Option<&str>| (tls, host.to_owned(), rest.map(str::to_owned));
    assert_eq!(split("http://app"), is(false, "app", None));
    assert_eq!(
      split("https://a.test:8443/v1/"),
      is(true, "a.test:8443", Some("/v1/"))
    );
    assert_eq!(
      split("http://app$request_uri"),
      is(false, "app", Some("$request_uri"))
    );
    assert_eq!(
      split("http://unix:/run/a.sock:/x"),
      is(false, "unix:/run/a.sock", Some("/x"))
    );
    assert_eq!(
      split("http://unix:/run/a.sock"),
      is(false, "unix:/run/a.sock", None)
    );
    assert_eq!(split("127.0.0.1:50051"), is(false, "127.0.0.1:50051", None));
    assert!(split_address("ftp://a").is_err() && split_address("http://").is_err());
  }

  #[test]
  fn a_path_behind_the_server_replaces_the_one_of_the_location() {
    server(
      "location /a/ { proxy_pass http://127.0.0.1:81/; }
       location /b { proxy_pass http://127.0.0.1:81/x; proxy_read_timeout 5m; }
       location = /c { proxy_pass http://127.0.0.1:81/y; }
       location /d { proxy_pass http://127.0.0.1:81$request_uri; }
       location /e/ { proxy_pass http://127.0.0.1:81/e/; }",
    )
    .has("path = \"/a/*\"\npool = \"127-0-0-1-81\"\nstrip_prefix = true")
    .has("path = \"/b*\"\npool = \"127-0-0-1-81\"\nidle_seconds = 300")
    .has("{ when = \"path ~ '^/b(.*)$'\", rewrite = \"/x${1}\" },")
    .has("{ rewrite = \"/y\" },")
    .has("path = \"/d*\"\npool = \"127-0-0-1-81\"\nrules = [{ fix_redirects = true, headers = { set = { Host = \"127.0.0.1:81\" } } }]")
    .has("path = \"/e/*\"\npool = \"127-0-0-1-81\"\nrules = [{ fix_redirects = true, headers = { set = { Host = \"127.0.0.1:81\" } } }]")
    .is_all();
  }

  #[test]
  fn a_variable_can_only_choose_between_servers_that_are_known() {
    server("location / { proxy_pass http://$http_x_to; }")
      .has("answer = { status = 501,")
      .says("the gateway only goes to servers that its config names");
  }

  #[test]
  fn what_try_files_tries_is_what_files_try() {
    server(
      "location / { root /srv; try_files $uri $uri/ $uri.html /index.html; }
       location /app/ { alias /srv/app/; try_files $uri /app/index.html; }
       location /php { root /srv; index index.php; try_files $uri $uri/ /index.php?$args; }
       location /x/ { root /srv; try_files $uri @back; }
       location /y/ { root /srv; try_files $uri =403; }
       location @back { proxy_pass http://127.0.0.1:81; }",
    )
    .has("files = { folder = \"/srv\", charset = \"\", endings = [\".html\"], fallback = \"/index.html\" }")
    .has("files = { folder = \"/srv/app\", charset = \"\", index = [], fallback = \"/index.html\" }")
    .has("strip_prefix = true")
    .has("index = \"index.php\", charset = \"\", otherwise = \"/index.php${with_query}\" }")
    .has("files = { folder = \"/srv\", charset = \"\", index = [], otherwise = \"back\" }")
    .has("rules = [{ when = \"status == 404 && !server\", answer = { status = 403 } }]")
    .has("name = \"back\"\npool = \"127-0-0-1-81\"")
    .says("a folder without an index goes on to /index.php?$args");
  }

  #[test]
  fn locations_do_not_inherit_try_files() {
    server(
      "root /srv; index index.php /index.php$request_uri; try_files $uri /index.php?$query_string;
       location /b { }
       location = / { }",
    )
    .has("path = \"/b*\"\nfiles = { folder = \"/srv\", index = \"index.php\", charset = \"\" }")
    .has("otherwise = \"/index.php${sent_target}\" }")
    .has("path = \"/\"\nfiles = { folder = \"/srv\", charset = \"\", index = [], otherwise = \"/index.php${with_query}\" }");
  }

  #[test]
  fn a_condition_on_a_missing_file_does_the_same() {
    server(
      "location / { root /srv; if (!-e $request_filename) { rewrite ^(.*)$ /index.php?q=$1 last; } }
       location /a { root /srv; if (!-f $request_filename) { proxy_pass http://127.0.0.1:81; break; } }
       location /b { root /srv; if (!-f $request_filename) { rewrite ^/b/(.*)$ /c?$1 last; } }",
    )
    .has("files = { folder = \"/srv\", charset = \"\", otherwise = \"/index.php?q=${path}${and_query}\" }")
    .has("files = { folder = \"/srv\", charset = \"\", index = [] }\npool = \"127-0-0-1-81\"")
    .has("otherwise = \"without-file\", index = [] }")
    .has(
      "name = \"without-file\"
       rules = [
         { when = \"path ~ '^/b/(.*)$'\", go_to = \"/c?${1}${and_query}\" },
         { answer = { status = 404 } },
       ]",
    )
    .is_all();
  }

  #[test]
  fn a_server_without_a_folder_has_no_files() {
    server("location /a { try_files $uri @x; } location @x { return 204; }")
      .has("path = \"/a*\"\nrules = [{ go_to = \"x\" }]")
      .has("path = \"/\"\nrules = [{ answer = { status = 404 } }]")
      .is_all();
  }

  #[test]
  fn folders_are_plain_and_one_file_is_an_answer() {
    server(
      "location /img/ { alias /srv/pictures/; autoindex on; gzip_static on; charset utf-8; types { text/x-a a aa; } }
       location = /icon { alias /srv/icon.ico; }
       location /.git/ { root /srv; }",
    )
    .has(
      "files = { folder = \"/srv/pictures\", packed = [\"gzip\"], listing = true, types = { a = \"text/x-a\", aa = \"text/x-a\" } }
       strip_prefix = true",
    )
    .has("{ answer = { status = 200, file = \"/srv/icon.ico\", content_type = \"image/x-icon\" } }")
    .has("hidden = true")
    .is_all();
    for location in ["~ ^/u/(.*)$ { alias /home/$1; }", "/v { root /srv/$host; }"] {
      server(&format!("location {location}"))
        .has("status = 501")
        .says("can't be written here");
    }
  }

  #[test]
  fn scripts_learn_what_the_config_says() {
    server(
      "location ~ [.]php$ {
         root /srv; fastcgi_pass unix:/run/php.sock; fastcgi_read_timeout 300s;
         fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
         fastcgi_param QUERY_STRING $query_string;
         fastcgi_param HTTPS on; fastcgi_param APP_ENV prod; fastcgi_param HTTP_PROXY '';
       }
       location /one { fastcgi_pass 127.0.0.1:9000; fastcgi_param SCRIPT_FILENAME /srv/front.php; }",
    )
    .has("matches = \"[.]php$\"\npool = \"php\"\nidle_seconds = 300")
    .has(
      "servers = [\"unix:/run/php.sock\"]
       fastcgi = { folder = \"/srv\", params = { HTTPS = \"on\", APP_ENV = \"prod\" } }",
    )
    .has("fastcgi = { folder = \"/srv\", script = \"/front.php\" }")
    .is_all();
  }

  #[test]
  fn says_that_only_scripts_get_requests() {
    let params = "fastcgi_param SCRIPT_FILENAME /srv$fastcgi_script_name;";
    server(&format!(
      "location /app {{ fastcgi_pass 127.0.0.1:9000; {params} }}"
    ))
    .says("any_path = true");
    server(&format!(
      "location ~ [.]php$ {{ fastcgi_pass 127.0.0.1:9000; {params} }}"
    ))
    .is_all();
  }

  #[test]
  fn what_no_server_answers_is_never_a_right_answer() {
    server("location / { uwsgi_pass 127.0.0.1:83; }")
      .has("answer = { status = 501,")
      .says("nothing here does the same as uwsgi_pass");
  }
}
