use std::path::PathBuf;

use limentin_base::Name;
use limentin_expression::{Moment, Template};

use crate::check::{Result, wrong};
use crate::check_rule::Names;
use crate::check_stream::uses;
use crate::{Check, Pool, PoolHttp3, Protocol, ServerName, Source, Stream, VirtualServer, file};

/// More is a mistake.
const MOST_PARAMS: usize = 200;
const MOST_KEPT: u32 = 1000;

/// How to ask servers that speak `FastCGI`, such as the one of PHP.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FastCgi {
  /// Where the servers find their scripts, without a slash at the end.
  pub folder: String,
  /// The same as this computer knows it, if links on the way should be followed here.
  pub real: Option<PathBuf>,
  /// The only script, which gets every request. Otherwise the path says which one it is.
  pub script: Option<String>,
  /// The script for a path that ends in a slash.
  pub index: String,
  /// How the names of scripts end. What comes after it in a path is for the script to read.
  pub ending: String,
  /// Whether the servers also get paths that don't lead to a script.
  pub any_path: bool,
  /// What the scripts learn beyond the usual. An empty value takes something away.
  pub params: Vec<(String, Template)>,
  /// Connections for each server that stay open without a request.
  pub keep: usize,
  /// How much of a body is read ahead when the client doesn't say how long it is.
  pub unknown_length: usize,
}

pub fn check_fastcgi(what: &str, written: file::FastCgi) -> Result<FastCgi> {
  let what = format!("{what}: fastcgi");
  let is_path = |path: &str| path.starts_with('/') && !path.split('/').any(|step| step == "..");
  if !is_path(&written.folder) {
    return wrong(format!(
      "{what}: folder {:?} is not a whole path such as /srv/shop/public",
      written.folder
    ));
  }
  if let Some(script) = written.script.as_ref().filter(|script| !is_path(script)) {
    return wrong(format!(
      "{what}: script {script:?} is not a path in the folder: it starts with a slash"
    ));
  }
  if written.index.is_empty() || written.index.contains('/') {
    return wrong(format!(
      "{what}: index {:?} is not the name of a script",
      written.index
    ));
  }
  if !written.ending.starts_with('.') || written.ending.contains('/') || written.ending.len() < 2 {
    return wrong(format!(
      "{what}: ending {:?} is not the end of a name such as .php",
      written.ending
    ));
  }
  if written.keep > MOST_KEPT {
    return wrong(format!("{what}: keep is at most {MOST_KEPT}"));
  }
  if written.params.len() > MOST_PARAMS {
    return wrong(format!("{what}: at most {MOST_PARAMS} params"));
  }
  let mut params = Vec::new();
  for (name, value) in written.params {
    let is_good = |byte: u8| byte.is_ascii_alphanumeric() || b"_-.[]".contains(&byte);
    if name.is_empty() || !name.bytes().all(is_good) {
      return wrong(format!("{what}: {name:?} is not the name of a param"));
    }
    let place = format!("{what}: {name}");
    let value = Template::parse(&value).or_else(|error| wrong(format!("{place}: {error}")))?;
    params.push((name, value));
  }
  let folder = written.folder.trim_end_matches('/').to_owned();
  Ok(FastCgi {
    real: written.follow_links.then(|| {
      PathBuf::from(if folder.is_empty() {
        "/"
      } else {
        folder.as_str()
      })
    }),
    folder,
    script: written.script,
    index: written.index,
    ending: written.ending,
    any_path: written.any_path,
    params,
    keep: usize::try_from(written.keep).unwrap_or(0),
    unknown_length: usize::try_from(written.unknown_length_bytes).unwrap_or(usize::MAX),
  })
}

/// Whether the options of a pool make sense for what its servers are.
pub fn check_kind(what: &str, pool: &Pool) -> Result<()> {
  let has_socket = has_socket(pool);
  let is_fastcgi = pool.fastcgi.is_some();
  let asks_over_udp = pool
    .health
    .as_ref()
    .is_some_and(|health| match &health.check {
      Check::Say { protocol, .. } | Check::Dns { protocol, .. } => *protocol == Protocol::Udp,
      _ => false,
    });
  // What it is, whether the pool has it, and whether it works with a socket and with scripts.
  let options = [
    ("tls", pool.tls.is_some(), false, false),
    ("http2", pool.http2, true, false),
    ("http3", pool.http3 != PoolHttp3::Off, false, false),
    ("picker", pool.picker.is_some(), false, false),
    (
      "send_proxy_protocol",
      pool.send_proxy_protocol.is_some(),
      true,
      false,
    ),
    ("source", pool.source != Source::System, false, true),
    ("agent", pool.agent.is_some(), false, true),
    ("a health check over UDP", asks_over_udp, false, true),
  ];
  for (name, is_on, with_socket, with_scripts) in options {
    if is_on && has_socket && !with_socket {
      return wrong(format!("{what}: {name} doesn't work with a Unix socket"));
    }
    if is_on && is_fastcgi && !with_scripts {
      return wrong(format!("{what}: {name} doesn't work with fastcgi"));
    }
  }
  Ok(())
}

/// Whether scripts can learn all that `params` names.
pub fn check_params(pools: &[Pool], known: &Names) -> Result<()> {
  for pool in pools {
    for (name, value) in pool.fastcgi.iter().flat_map(|fastcgi| &fastcgi.params) {
      let place = format!("pool {}: fastcgi: {name}", pool.name);
      known.fields(&place, value.fields())?;
      if known.moment(value.fields()) != Moment::Request {
        return wrong(format!("{place} must be known when the request comes"));
      }
    }
  }
  Ok(())
}

/// Whether pools with sockets or scripts are used only where that can work.
pub fn check_uses(pools: &[Pool], servers: &[VirtualServer], streams: &[Stream]) -> Result<()> {
  let find = |name: &Option<Name>| {
    let mut pools = pools.iter();
    pools.find(|pool| Some(&pool.name) == name.as_ref())
  };
  for server in servers {
    let calls = server.routes.iter().filter(|route| route.webrtc.is_some());
    for (route, pool) in calls.filter_map(|route| Some((route, find(&route.pool)?))) {
      if has_socket(pool) || pool.fastcgi.is_some() {
        return wrong(format!(
          "virtual server {}: route {}: webrtc needs servers with an address that speak HTTP",
          server.name, route.path
        ));
      }
    }
  }
  for (stream, pool) in streams.iter().flat_map(|stream| {
    // Rules can choose others.
    let mine = pools.iter().filter(move |pool| uses(stream, &pool.name));
    mine.map(move |pool| (stream, pool))
  }) {
    if stream.protocol == Protocol::Udp && has_socket(pool) {
      return wrong(format!(
        "stream {}: a Unix socket takes no datagrams",
        stream.name
      ));
    }
    if pool.fastcgi.is_some() {
      return wrong(format!(
        "stream {}: pool {} has fastcgi, which is for virtual servers",
        stream.name, pool.name
      ));
    }
  }
  Ok(())
}

fn has_socket(pool: &Pool) -> bool {
  let mut servers = pool.servers.iter();
  servers.any(|server| matches!(server.address, ServerName::Unix(_)))
}

#[cfg(test)]
mod tests {
  use crate::{Config, Place};

  fn pool(text: &str) -> Result<crate::Pool, String> {
    let config = format!(
      "[[pools]]\nname = \"php\"\n{text}\n\n[[virtual_servers]]\nname = \"a\"\n\
       listen = \"127.0.0.1:80\"\nroutes = [{{ path = \"/\", pool = \"php\" }}]\n"
    );
    let config = Config::parse(&config).map_err(|error| error.to_string())?;
    config.pools.into_iter().next().ok_or_else(String::new)
  }

  fn refusal(text: &str) -> String {
    pool(text).err().unwrap_or_default()
  }

  #[test]
  fn a_pool_can_be_a_php_server_behind_a_socket() {
    let pool = pool(
      r#"servers = ["unix:/run/php/fpm.sock"]
      fastcgi = { folder = "/srv/Shop/", params = { APP_ENV = "prod", X = "${client}" } }"#,
    )
    .expect("a good pool");
    let server = pool.servers.first().expect("a server");
    assert_eq!(server.address.to_string(), "unix:/run/php/fpm.sock");
    assert_eq!(server.address.host(), "localhost");
    assert!(matches!(server.address.place(), Some(Place::Unix(_))));
    let fastcgi = pool.fastcgi.expect("fastcgi");
    assert_eq!(
      (fastcgi.folder.as_str(), fastcgi.ending.as_str()),
      ("/srv/Shop", ".php")
    );
    assert_eq!(fastcgi.params.len(), 2);
  }

  #[test]
  fn what_is_wrong_with_a_php_server_is_said() {
    let with = |fastcgi: &str| refusal(&format!("servers = [\"a:9000\"]\nfastcgi = {fastcgi}"));
    assert!(with("{ folder = \"srv\" }").contains("whole path"));
    assert!(with("{ folder = \"/a/../b\" }").contains("whole path"));
    assert!(with("{ folder = \"/a\", script = \"x.php\" }").contains("starts with a slash"));
    assert!(with("{ folder = \"/a\", index = \"a/b\" }").contains("name of a script"));
    assert!(with("{ folder = \"/a\", ending = \"php\" }").contains("such as .php"));
    assert!(with("{ folder = \"/a\", params = { \"A B\" = \"\" } }").contains("name of a param"));
    assert!(with("{ folder = \"/a\", params = { A = \"${status}\" } }").contains("known when"));
    assert!(with("{ folder = \"/a\", params = { A = \"${table.x}\" } }").contains("no table"));
    assert!(with("{ folder = \"/a\" }\nhttp2 = true").contains("doesn't work with fastcgi"));
  }

  #[test]
  fn a_socket_needs_a_whole_path_and_no_network() {
    for path in ["", "run/x.sock", &format!("/{}", "x".repeat(200))] {
      let text = format!("servers = [\"unix:{path}\"]");
      assert!(refusal(&text).contains("needs a whole path"), "{path}");
    }
    let refusal = refusal("servers = [\"unix:/run/x.sock\"]\nsource = \"127.0.0.1\"");
    assert!(
      refusal.contains("source doesn't work with a Unix socket"),
      "{refusal}"
    );
  }

  #[test]
  fn sockets_and_scripts_are_refused_where_they_can_not_work() {
    let check = |servers: &str, protocol: &str| {
      let config = format!(
        "[[pools]]\nname = \"p\"\n{servers}\n\n[[streams]]\nname = \"a\"\n\
         protocol = \"{protocol}\"\nlisten = \"127.0.0.1:80\"\npool = \"p\"\n"
      );
      let config = Config::parse(&config).map_err(|error| error.to_string());
      config.err().unwrap_or_default()
    };
    let socket = "servers = [\"unix:/run/x.sock\"]";
    assert_eq!(check(socket, "tcp"), "");
    assert!(check(socket, "udp").contains("no datagrams"));
    let scripts = "servers = [\"a:9000\"]\nfastcgi = { folder = \"/a\" }";
    assert!(check(scripts, "tcp").contains("for virtual servers"));
  }

  #[test]
  fn a_rule_of_a_stream_cant_choose_a_server_of_scripts_either() {
    let config = |server: &str, more: &str, protocol: &str| {
      Config::parse(&format!(
        "[[pools]]\nname = \"a\"\nservers = [\"{server}\"]\n{more}\n[[streams]]\nname = \"s\"\n\
         listen = \"127.0.0.1:81\"\nprotocol = \"{protocol}\"\nrules = [{{ pool = \"a\" }}]\n"
      ))
    };
    let scripts = "fastcgi = { folder = \"/srv\" }";
    let wrong = config("127.0.0.1:9000", scripts, "tcp").expect_err("scripts");
    assert!(wrong.to_string().contains("has fastcgi"), "{wrong}");
    let wrong = config("unix:/run/a.sock", "", "udp").expect_err("a socket");
    assert!(wrong.to_string().contains("no datagrams"), "{wrong}");
    config("127.0.0.1:9000", "", "tcp").expect("a good stream");
    config("unix:/run/a.sock", "", "tcp").expect("a good stream");
  }
}
