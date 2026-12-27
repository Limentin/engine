//! The block `stream`: connections and datagrams that aren't HTTP.

use std::collections::BTreeMap;

use crate::import::Import;
use crate::logic::Logic;
use crate::out::{Entries, Section, entry, one_or_many, table};
use crate::pools::{Talk, Wanted};
use crate::read::Directive;
use crate::scope::{Scope, variables};
use crate::words::{as_name, seconds, time};

impl<'a> Import<'a> {
  pub fn stream(&mut self, main: &'a [Directive], block: &'a Directive) {
    self.notes.done(block);
    let level = block.inner();
    let scope = Scope {
      chain: vec![main, level],
      ..Scope::default()
    };
    // The names of `http` don't count here, and the other way round.
    let sources = std::mem::take(&mut self.sources);
    self.find_shared(level);
    for server in level.iter().filter(|one| one.name == "server") {
      self.notes.done(server);
      if let Err(why) = self.stream_server(server, &scope.inside(server.inner())) {
        let from = server.inner().iter().find(|one| one.name == "proxy_pass");
        self.notes.missing(from.unwrap_or(server), &why);
      }
    }
    self.unused(level);
    if let Some(one) = scope.last("access_log") {
      self
        .notes
        .missing(one, "write it as [[access_logs]] with streams' own values");
    }
    self.sources = sources;
  }

  fn stream_server(&mut self, server: &'a Directive, scope: &Scope<'a>) -> Result<(), String> {
    let listens = self.listens(scope.own("listen").collect(), 80);
    let is_udp = listens.iter().any(|one| one.udp);
    let is_tls = listens.iter().any(|one| one.tls);
    let mut addresses: Vec<String> = Vec::new();
    for listen in &listens {
      if addresses.contains(&listen.address) {
        continue;
      }
      addresses.push(listen.address.clone());
      let mut entries = vec![entry("address", listen.address.as_str())];
      if is_udp {
        entries.push(entry("protocol", "udp"));
      }
      entries.extend(self.socket_options(vec![listen.from]));
      if is_tls {
        let tls = self.tls(&[scope]);
        entries.push(entry("tls", table(tls)));
      }
      if entries.len() > 1 + usize::from(is_udp) {
        let comment = format!("{} {}", listen.from.place, listen.from.show());
        self
          .listeners
          .push(Section::new("[[listeners]]", comment, entries));
      }
    }
    if addresses.is_empty() {
      return Err("it listens nowhere".to_owned());
    }
    let pass = scope
      .own("proxy_pass")
      .last()
      .ok_or("it has no servers behind it")?;
    self.notes.done(pass);
    let mut common = Entries::new();
    let idle = match scope.last("proxy_timeout") {
      Some(one) => {
        self.notes.done(one);
        seconds(time(one.word(0))?)
      }
      None => 600,
    };
    common.push(entry("idle_seconds", idle));
    if let Some(one) = scope.last("proxy_responses") {
      if let Ok(count @ 1..) = one.word(0).parse::<u32>() {
        common.push(entry("answers", count));
      }
      self.notes.done(one);
    }
    let denied = self.denied(&scope.group(&["allow", "deny"]));
    if denied != Logic::Never {
      let when = denied.when().map(|when| entry("when", when));
      let rule = when.into_iter().chain([entry("refuse", true)]).collect();
      common.push(entry("rules", vec![table(rule)]));
    }
    let reads_name = scope
      .last("ssl_preread")
      .is_some_and(|one| one.word(0) == "on");
    self.notes.done_all(scope.last("ssl_preread"));
    let targets = self.targets(pass.word(0), reads_name)?;
    for (hosts, target) in targets {
      let wish = match hosts.first() {
        Some(host) => as_name(host),
        None => as_name(&target),
      };
      let pool = self.stream_pool(&target, pass, scope)?;
      let name = self.names.new_name("stream", &wish);
      let mut entries = vec![
        entry("name", name),
        entry("listen", one_or_many(addresses.clone())),
      ];
      if is_udp {
        entries.push(entry("protocol", "udp"));
      }
      if !hosts.is_empty() {
        entries.push(entry("hosts", hosts));
      }
      if reads_name {
        entries.push(entry("pass_tls", true));
      }
      entries.push(entry("pool", pool));
      entries.extend(common.clone());
      let comment = format!("{} server", server.place);
      self
        .streams
        .push(Section::new("[[streams]]", comment, entries));
    }
    Ok(())
  }

  fn stream_pool(
    &mut self,
    target: &str,
    pass: &Directive,
    scope: &Scope<'a>,
  ) -> Result<String, String> {
    let is_on = |name: &str| scope.last(name).is_some_and(|one| one.word(0) == "on");
    let mut more = Entries::new();
    if is_on("proxy_protocol") {
      more.push(entry("send_proxy_protocol", "v1"));
    }
    let wanted = Wanted {
      target: target.to_owned(),
      tls: is_on("proxy_ssl"),
      talk: Talk::Bytes,
      more,
    };
    self.notes.done_all(
      ["proxy_protocol", "proxy_ssl"]
        .iter()
        .filter_map(|name| scope.last(name)),
    );
    self.pool(wanted, pass, scope)
  }

  /// Where connections go, by the name that a client asks for if the config looks at it.
  fn targets(
    &mut self,
    text: &str,
    reads_name: bool,
  ) -> Result<Vec<(Vec<String>, String)>, String> {
    let names = variables(text);
    let Some(name) = names.first() else {
      return Ok(vec![(Vec::new(), text.to_owned())]);
    };
    let source = self
      .sources
      .get(name.as_str())
      .ok_or("the gateway only goes to known servers")?;
    let block = source.block;
    if !reads_name || block.word(0) != "$ssl_preread_server_name" || names.len() > 1 {
      return Err("only the name that a client of TLS asks for can choose the servers".to_owned());
    }
    let mut hosts: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut default = None;
    self.notes.done(block);
    for line in block.inner() {
      let target = line.word(0);
      match line.name.as_str() {
        "default" => default = Some(target),
        "hostnames" | "volatile" => {}
        name if name.starts_with('~') => {
          self.notes.missing(
            line,
            "a host is a name or *.name here, not a regular expression",
          );
          continue;
        }
        name if name.starts_with('.') => {
          let all = hosts.entry(target).or_default();
          all.extend([name.trim_start_matches('.').to_owned(), format!("*{name}")]);
        }
        name => hosts.entry(target).or_default().push(name.to_owned()),
      }
      self.notes.done(line);
    }
    let mut targets: Vec<(Vec<String>, String)> = Vec::new();
    for (target, hosts) in hosts {
      targets.push((hosts, target.to_owned()));
    }
    targets.extend(
      default
        .filter(|to| !to.is_empty())
        .map(|to| (Vec::new(), to.to_owned())),
    );
    Ok(targets)
  }
}

#[cfg(test)]
mod tests {
  use crate::testing::whole;

  #[test]
  fn connections_go_to_the_same_servers() {
    whole(
      "stream {
         upstream db { server 10.0.0.1:5432; server 10.0.0.2:5432 backup; }
         map $ssl_preread_server_name $to { a.test 10.0.0.3:443; b.test db; default 10.0.0.4:443; }
         server { listen 5432; proxy_pass db; proxy_timeout 1h; }
         server { listen 443; ssl_preread on; proxy_pass $to; }
         server { listen 53 udp; proxy_pass 10.0.0.5:53; proxy_responses 1; }
         server { listen 6000; proxy_pass 10.0.0.6:6000; proxy_protocol on; allow 10.0.0.0/8; deny all; }
       }",
    )
    .has("listen = \"0.0.0.0:5432\"\npool = \"db\"\nidle_seconds = 3600")
    .has("hosts = [\"b.test\"]\npass_tls = true\npool = \"db\"")
    .has("pass_tls = true\npool = \"10-0-0-4-443\"")
    .has("protocol = \"udp\"\npool = \"10-0-0-5-53\"\nidle_seconds = 600\nanswers = 1")
    .has("rules = [{ when = \"client != '10.0.0.0/8'\", refuse = true }]")
    .has("servers = [\"10.0.0.6:6000\"]\nsend_proxy_protocol = \"v1\"")
    .is_all();
  }
}
