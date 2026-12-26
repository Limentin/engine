//! The command line. Wiring only: behaviour belongs to the crates.

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use http::Method;
use limentin_admin::{Admin, call, open};
use limentin_authority::{Kind, create, revoke, sign};
use limentin_base::log;
use limentin_config::Config;
use tokio::runtime::Runtime;
use tokio::signal::unix::{SignalKind, signal};

const USAGE: &str = "\
usage: limentin run <config.toml>
       limentin check <config.toml>
       limentin --version

certificates of your own, for backends, clients and tests:
       limentin authority create <folder> [--classic]
       limentin authority sign <folder> <name> <host>...
       limentin authority revoke <folder> <name>

with a running gateway, by the socket that its config names under [admin]:
       limentin status <socket>
       limentin reload <socket>
       limentin server <socket> <pool> <address> enabled|drain|offline
       limentin history <socket>
       limentin return <socket> <number>
       limentin save <socket>";

fn main() -> ExitCode {
  let arguments: Vec<String> = std::env::args().skip(1).collect();
  let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
  let done = match arguments.as_slice() {
    ["--version"] => say(&format!("limentin {}", env!("CARGO_PKG_VERSION"))),
    ["check", path] => read(path).and_then(|_| say("the config is good")),
    ["run", path] => run(Path::new(path)),
    ["authority", "create", folder] => create(Path::new(folder), Kind::PostQuantum),
    ["authority", "create", folder, "--classic"] => create(Path::new(folder), Kind::Classic),
    ["authority", "sign", folder, name, hosts @ ..] if !hosts.is_empty() => {
      sign(Path::new(folder), name, hosts)
    }
    ["authority", "revoke", folder, name] => revoke(Path::new(folder), name),
    ["status", socket] => ask(socket, Method::GET, "/status?format=text", ""),
    ["reload", socket] => ask(socket, Method::POST, "/config/reload", ""),
    ["save", socket] => ask(socket, Method::POST, "/config/save", ""),
    ["history", socket] => ask(socket, Method::GET, "/history", ""),
    ["return", socket, number] => ask(socket, Method::POST, &format!("/history/{number}"), ""),
    [
      "server",
      socket,
      pool,
      address,
      state @ ("enabled" | "drain" | "offline"),
    ] => ask(
      socket,
      Method::PATCH,
      &format!("/pools/{pool}/servers/{address}"),
      &format!("{{\"state\":\"{state}\"}}"),
    ),
    _ => Err(USAGE.to_owned()),
  };
  match done {
    Ok(()) => ExitCode::SUCCESS,
    Err(message) => {
      log(&message);
      ExitCode::FAILURE
    }
  }
}

fn say(text: &str) -> Result<(), String> {
  writeln!(io::stdout(), "{text}").map_err(|error| error.to_string())
}

fn read(path: &str) -> Result<Config, String> {
  let text = std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?;
  Config::parse(&text).map_err(|error| format!("{path}: {error}"))
}

fn runtime() -> Result<Runtime, String> {
  Runtime::new().map_err(|error| error.to_string())
}

fn ask(socket: &str, method: Method, path: &str, body: &str) -> Result<(), String> {
  let answer = runtime()?.block_on(call(Path::new(socket), method, path, body.to_owned()))?;
  say(&answer)
}

fn run(file: &Path) -> Result<(), String> {
  let runtime = runtime()?;
  let served = runtime.block_on(async {
    let of = |kind| signal(kind).map_err(|error| error.to_string());
    let mut terminate = of(SignalKind::terminate())?;
    let mut interrupt = of(SignalKind::interrupt())?;
    let mut hang_up = of(SignalKind::hangup())?;
    let admin = Admin::start(file.to_owned()).await?;
    let api = match admin.admin_socket() {
      Some(socket) => Some(open(admin.clone(), &socket).await?),
      None => None,
    };
    loop {
      tokio::select! {
        _ = terminate.recv() => break,
        _ = interrupt.recv() => break,
        _ = hang_up.recv() => if let Err(refused) = admin.reload().await {
          log(&format!("the config stays as it is: {refused}"));
        },
      }
    }
    log("stopping, open requests may finish");
    drop(api);
    admin.gateway().stop().await;
    Ok(())
  });
  // Whatever is still open after the time limit is cut.
  runtime.shutdown_background();
  served
}
