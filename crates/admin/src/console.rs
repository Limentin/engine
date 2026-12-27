//! `limentin console`: shows the web console to whoever runs the gateway, on this computer only. It
//! is a small gateway of its own between the browser and the socket of the config API.

use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use limentin_config::Config;
use limentin_proxy::Gateway;

use crate::client::call;

/// Where the packages put the socket: on Linux, and with Homebrew on both kinds of Mac.
const SOCKETS: [&str; 3] = [
  "/run/limentin/admin.sock",
  "/opt/homebrew/var/run/limentin/admin.sock",
  "/usr/local/var/run/limentin/admin.sock",
];

/// Where the console is, unless `--port` says something else.
const PORT: u16 = 18499;

/// The socket that the commands use when nobody names one: `LIMENTIN_SOCKET`, or the one of the
/// package.
#[must_use]
pub fn usual_socket() -> String {
  if let Some(socket) = std::env::var("LIMENTIN_SOCKET")
    .ok()
    .filter(|one| !one.is_empty())
  {
    return socket;
  }
  let there = SOCKETS.iter().find(|socket| Path::new(socket).exists());
  let [first, ..] = SOCKETS;
  (*there.unwrap_or(&first)).to_owned()
}

/// Where the files of the console are: `LIMENTIN_CONSOLE`, or next to the program, as in
/// `/usr/bin/limentin` and `/usr/share/limentin/console`.
fn console_files() -> Result<PathBuf, String> {
  let named = std::env::var_os("LIMENTIN_CONSOLE").map(PathBuf::from);
  let program = std::env::current_exe().and_then(|program| program.canonicalize());
  let next_to_it = program.ok().and_then(|program| {
    let above = program.parent()?.parent()?;
    Some(above.join("share/limentin/console"))
  });
  let folder = named.or(next_to_it).unwrap_or_default();
  match folder.join("index.html").is_file() {
    true => Ok(folder),
    false => Err(format!(
      "the files of the console aren't in {}. LIMENTIN_CONSOLE can say where they are",
      folder.display()
    )),
  }
}

/// Opens the console, and says at which address. `words` can be `--port <n>` and `--only-look`.
///
/// # Errors
/// When there is no gateway at the socket, or when something here can't be opened.
pub async fn show(socket: &Path, words: &[&str]) -> Result<(Arc<Gateway>, String), String> {
  let mut console = Console {
    socket: socket.to_owned(),
    files: console_files()?,
    port: PORT,
    key: new_key()?,
    only_looks: false,
  };
  let mut words = words.iter();
  while let Some(word) = words.next() {
    match *word {
      "--only-look" => console.only_looks = true,
      "--port" => {
        let port = words.next().and_then(|port| port.parse().ok());
        console.port = port.ok_or("--port needs a number")?;
      }
      other => return Err(format!("{other} is no option of the console")),
    }
  }
  call(socket, http::Method::GET, "/status", String::new()).await?;
  let gateway = Gateway::start(console.config()?).await?;
  Ok((gateway, console.address()))
}

fn new_key() -> Result<String, String> {
  let mut bytes = [0; 24];
  getrandom::fill(&mut bytes).map_err(|error| error.to_string())?;
  let mut key = String::new();
  for byte in bytes {
    let _ = write!(key, "{byte:02x}");
  }
  Ok(key)
}

/// How somebody on this computer sees the console.
struct Console {
  /// The socket of the config API.
  socket: PathBuf,
  files: PathBuf,
  port: u16,
  /// Whoever has it may use the API. Other people on this computer can reach the port too.
  key: String,
  /// Whether it can't change anything.
  only_looks: bool,
}

impl Console {
  /// The address for the browser. What is behind `#` never leaves it.
  fn address(&self) -> String {
    format!("http://127.0.0.1:{}/#key={}", self.port, self.key)
  }

  /// The config of the small gateway.
  fn config(&self) -> Result<Config, String> {
    let text = |path: &Path| match path.to_str() {
      Some(text) if !text.contains(['\'', '$', '\n']) => Ok(text.to_owned()),
      _ => Err(format!("{} can't be the path of this", path.display())),
    };
    let (socket, files) = (text(&self.socket)?, text(&self.files)?);
    let (port, key) = (self.port, &self.key);
    let looking = match self.only_looks {
      true => {
        "{ when = \"method != 'GET' and path not in ['/api/explain', '/api/config/check']\", \
         answer = { status = 403, content_type = 'application/json', \
         text = '{\"error\":\"this console only looks\"}' } },"
      }
      false => "",
    };
    // The host keeps out other websites whose name suddenly leads to this computer.
    let config = format!(
      r#"
[limits]
shutdown_timeout_seconds = 1

[[virtual_servers]]
name = "console"
listen = "127.0.0.1:{port}"
hosts = ["127.0.0.1", "localhost"]
rules = [{{ security_headers = {{ frames = "DENY", referrer = "no-referrer", content = "{CONTENT}" }} }}]

[[virtual_servers.routes]]
path = "/api"
strip_prefix = true
pool = "api"
rules = [
  {{ when = "header.x-api-key != '{key}'", answer = {{ status = 401, content_type = 'application/json', text = '{{"error":"the key is missing"}}' }} }},
  {looking}
  {{ headers = {{ remove = ["X-API-Key"] }} }},
]

[[virtual_servers.routes]]
path = "/"
files = '{files}'

[[pools]]
name = "api"
servers = ['unix:{socket}']
"#
    );
    Config::parse_for(&config, "console").map_err(|error| error.to_string())
  }
}

/// All that the pages may load is on the same address.
const CONTENT: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
  connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'";

#[cfg(test)]
mod tests {
  use super::*;

  fn console(files: &str) -> Console {
    Console {
      socket: "/run/limentin/admin.sock".into(),
      files: files.into(),
      port: 18499,
      key: "abc".to_owned(),
      only_looks: true,
    }
  }

  #[test]
  fn the_config_is_good_and_only_for_this_computer() {
    let config = console("/usr/share/limentin/console")
      .config()
      .expect("a config");
    let server = config.virtual_servers.first().expect("one virtual server");
    assert!(
      server
        .listen
        .iter()
        .all(|address| address.ip().is_loopback())
    );
  }

  #[test]
  fn every_key_is_another_one() {
    let (one, other) = (new_key().expect("a key"), new_key().expect("a key"));
    assert_eq!(one.len(), 48);
    assert_ne!(one, other);
  }

  #[test]
  fn a_path_cannot_become_a_part_of_the_config() {
    console("/a'\n[limits]").config().expect_err("no path");
    console("/${client}").config().expect_err("no path");
  }
}
