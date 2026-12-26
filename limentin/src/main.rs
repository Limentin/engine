//! The command line. Wiring only: behaviour belongs to the crates.

use std::io::{self, Write};
use std::process::ExitCode;

use limentin_base::log;
use limentin_config::Config;
use limentin_proxy::Proxy;
use tokio::signal::unix::{SignalKind, signal};

const USAGE: &str = "usage: limentin run <config.toml> | limentin check <config.toml> | \
                     limentin --version";

fn main() -> ExitCode {
  let arguments: Vec<String> = std::env::args().skip(1).collect();
  let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
  let done = match arguments.as_slice() {
    ["--version"] => say(&format!("limentin {}", env!("CARGO_PKG_VERSION"))),
    ["check", path] => read(path).and_then(|_| say("the config is good")),
    ["run", path] => read(path).and_then(run),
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

fn run(config: Config) -> Result<(), String> {
  let runtime = tokio::runtime::Runtime::new().map_err(|error| error.to_string())?;
  let served = runtime.block_on(async {
    let mut terminate = signal(SignalKind::terminate())?;
    let proxy = Proxy::bind(config).await?;
    for address in proxy.addresses()? {
      log(&format!("listening on {address}"));
    }
    let stop = async {
      tokio::select! {
        _ = terminate.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
      }
      log("stopping, open requests may finish");
    };
    proxy.run(stop).await;
    Ok::<(), io::Error>(())
  });
  // Whatever is still open after the time limit is cut.
  runtime.shutdown_background();
  served.map_err(|error| error.to_string())
}
