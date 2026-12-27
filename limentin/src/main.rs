//! The command line. Wiring only: behaviour belongs to the crates.

use std::io::{self, Write};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::Method;
use limentin_access::{add_api_key, new_api_key, read_secret, sign_link};
use limentin_admin::{Admin, call, in_words, open, open_after, show, usual_socket};
use limentin_authority::{Kind, create, revoke, sign};
use limentin_base::{Level, log, log_at_once};
use limentin_compare::compare;
use limentin_config::Config;
use limentin_nginx_import::translate;
use limentin_templates::{list, write_config, write_new};
use serde_json::{Map, Value, json};
use tokio::runtime::Runtime;
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::sleep;

/// Every request takes and returns a few dozen small pieces of memory.
#[global_allocator]
static MEMORY: mimalloc::MiMalloc = mimalloc::MiMalloc;

const SAY_SO: Duration = Duration::from_millis(100);

const USAGE: &str = "\
usage: limentin new [<template> <new config.toml> [<name>=<value>]...]
       limentin check <config.toml> [--name <gateway>]
       limentin run <config.toml> [--name <gateway>] [--take-over]
       limentin schema
       limentin --version

coming from NGINX: the config is read, and a report says what became of each line. Then both get the
same requests, from an access log or written by hand, and all differences are listed:
       limentin import <nginx.conf> <new config.toml> [--port <there>=<here>]...
       limentin compare <old address> <new address> <requests> [--host <host>] [--known <file>]
                        [--header <name: value>]... [--at-once <n>] [--any-certificate]

certificates of your own, for backends, clients and tests:
       limentin authority create <folder> [--classic]
       limentin authority sign <folder> <name> <host>...
       limentin authority revoke <folder> <name>

keys and links, for the rules api_key and signed_link:
       limentin key <name> [<plan>] [--file <file>]
       limentin sign <secret file> <address> <minutes> [<whom it is for>]

with a running gateway, by the socket that its config names under [admin]. Without one, it is
LIMENTIN_SOCKET, or else the one of the installed gateway. --json shows an answer as the API gives it:
       limentin console [<socket>] [--port <n>] [--only-look]
       limentin status [<socket>]
       limentin reload [<socket>]
       limentin upgrade [<socket>]
       limentin server [<socket>] <pool> <address> enabled|drain|offline
       limentin table [<socket>] <table> [<key> <value>|<key> --remove]
       limentin purge [<socket>] <cache> <address>|<beginning>*|--tag <tag>|--all
       limentin sign-out [<socket>] <sign-in> <user>
       limentin found [<socket>] <filter>
       limentin explain [<socket>] [<method>] <url> [<header>:<value>]... [--from <address>]
       limentin capture [<socket>] [<condition>] [--count <n>] [--seconds <n>] [--bodies]
       limentin history [<socket>]
       limentin changes [<socket>]
       limentin return [<socket>] <number>
       limentin save [<socket>]";

/// The commands for a running gateway.
const WITH_SOCKET: [&str; 15] = [
  "console", "status", "reload", "upgrade", "server", "table", "purge", "sign-out", "found",
  "explain", "capture", "history", "changes", "return", "save",
];

fn main() -> ExitCode {
  let arguments: Vec<String> = std::env::args().skip(1).collect();
  let mut arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
  let usual = usual_socket();
  let has_path = arguments
    .get(1)
    .is_some_and(|word| word.starts_with(['/', '.']));
  let is_for_socket = arguments
    .first()
    .is_some_and(|command| WITH_SOCKET.contains(command));
  if is_for_socket && !has_path {
    arguments.insert(1, &usual);
  }
  let words = arguments.len();
  arguments.retain(|word| !is_for_socket || *word != "--json");
  let is_raw = arguments.len() < words;
  let command = arguments.first().copied().unwrap_or_default();
  let ask = |socket: &str, method: Method, path: &str, body: &str| {
    let answer = ask(socket, method, path, body)?;
    let words = if is_raw {
      answer
    } else {
      in_words(command, &answer)
    };
    say(&words)
  };
  let done = match arguments.as_slice() {
    ["--version"] => say(&format!("limentin {}", env!("CARGO_PKG_VERSION"))),
    ["--help" | "-h" | "help"] => say(USAGE),
    ["new"] | ["new", "--help" | "-h"] => say(&list()),
    [command, .., "--help" | "-h"] => say(&usage_of(command)),
    ["new", name, file, values @ ..] => write_new(name, file, values)
      .and_then(|said| check(file, &own_name()).and_then(|()| say(&said))),
    ["schema"] => say(&format!("{:#}", limentin_config::schema())),
    ["check", path] => check(path, &own_name()),
    ["check", path, "--name", name] => check(path, name),
    ["run", path, options @ ..] => run(Path::new(path), options),
    ["import", from, to, options @ ..] => import(from, to, options)
      .and_then(|said| say(&said))
      .and_then(|()| check(to, &own_name())),
    ["compare", old, new, file, options @ ..] => runtime()
      .and_then(|runtime| runtime.block_on(compare(old, new, file, options)))
      .and_then(|compared| {
        say(&compared.text)?;
        let is_explained = compared.is_explained.then_some(());
        is_explained.ok_or_else(|| "some answers are different".to_owned())
      }),
    ["authority", "create", folder] => create(Path::new(folder), Kind::PostQuantum),
    ["authority", "create", folder, "--classic"] => create(Path::new(folder), Kind::Classic),
    ["authority", "sign", folder, name, hosts @ ..] if !hosts.is_empty() => {
      sign(Path::new(folder), name, hosts)
    }
    ["authority", "revoke", folder, name] => revoke(Path::new(folder), name),
    ["key", name] => key(name, None, None),
    ["key", name, "--file", file] => key(name, None, Some(file)),
    ["key", name, plan] => key(name, Some(plan), None),
    ["key", name, plan, "--file", file] => key(name, Some(plan), Some(file)),
    ["sign", secret, address, minutes] => link(secret, address, minutes, ""),
    ["sign", secret, address, minutes, whom] => link(secret, address, minutes, whom),
    ["sign-out", socket, sign_in, user] => {
      let path = format!("/sign-ins/{sign_in}/sign-out");
      let who = json!({ "user": user }).to_string();
      ask(socket, Method::POST, &path, &who)
    }
    ["console", socket, options @ ..] => console(Path::new(socket), options),
    ["found", socket, filter] => ask(socket, Method::GET, &format!("/filters/{filter}"), ""),
    ["status", socket] if is_raw => ask(socket, Method::GET, "/status", ""),
    ["status", socket] => ask(socket, Method::GET, "/status?format=text", ""),
    ["reload", socket] => ask(socket, Method::POST, "/config/reload", ""),
    ["upgrade", socket] => ask(socket, Method::POST, "/upgrade", ""),
    ["save", socket] => ask(socket, Method::POST, "/config/save", ""),
    ["history", socket] => ask(socket, Method::GET, "/history", ""),
    ["changes", socket] => ask(socket, Method::GET, "/changes", ""),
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
    ["table", socket, table] => ask(socket, Method::GET, &format!("/tables/{table}"), ""),
    ["table", socket, table, key, value] => {
      let value = Some(*value).filter(|value| *value != "--remove");
      let change = json!({ (*key): value }).to_string();
      ask(socket, Method::PATCH, &format!("/tables/{table}"), &change)
    }
    ["purge", socket, cache, what @ ..] if !what.is_empty() => {
      let what = match what {
        ["--all"] => Ok(json!({ "all": true })),
        ["--tag", tag] => Ok(json!({ "tag": tag })),
        [address] if !address.starts_with('-') => Ok(match address.strip_suffix('*') {
          Some(prefix) => json!({ "prefix": prefix }),
          None => json!({ "address": address }),
        }),
        _ => Err(USAGE.to_owned()),
      };
      let path = format!("/caches/{cache}/purge");
      what.and_then(|what| ask(socket, Method::POST, &path, &what.to_string()))
    }
    ["explain", socket, question @ ..] => explain(question)
      .and_then(|question| ask(socket, Method::POST, "/explain", &question.to_string())),
    ["capture", socket, options @ ..] => capture(options)
      .and_then(|options| ask(socket, Method::POST, "/capture", &options.to_string())),
    _ => Err(USAGE.to_owned()),
  };
  match done {
    Ok(()) => ExitCode::SUCCESS,
    Err(message) => {
      log_at_once(&message);
      ExitCode::FAILURE
    }
  }
}

fn explain(words: &[&str]) -> Result<Value, String> {
  let mut question = Map::new();
  let mut headers = Map::new();
  let mut words = words.iter();
  while let Some(word) = words.next() {
    if *word == "--from" {
      let address = words.next().ok_or_else(|| USAGE.to_owned())?;
      question.insert("client".to_owned(), json!(address));
    } else if word.starts_with("--") {
      return Err(format!("explain has no option {word}"));
    } else if word.contains("://") {
      question.insert("url".to_owned(), json!(word));
    } else if let Some((name, value)) = word.split_once(':') {
      headers.insert(name.to_owned(), json!(value.trim()));
    } else {
      question.insert("method".to_owned(), json!(word));
    }
  }
  if !question.contains_key("url") {
    return Err("which address? Write for example https://example.com/path".to_owned());
  }
  question.insert("headers".to_owned(), headers.into());
  Ok(question.into())
}

fn capture(words: &[&str]) -> Result<Value, String> {
  let mut options = Map::new();
  let mut words = words.iter();
  while let Some(word) = words.next() {
    match *word {
      name @ ("--count" | "--seconds") => {
        let number = words.next().and_then(|number| number.parse::<u64>().ok());
        let number = number.ok_or_else(|| format!("{name} needs a number"))?;
        options.insert(name.replace("--", ""), json!(number));
      }
      "--bodies" => drop(options.insert("bodies".to_owned(), json!(true))),
      condition => drop(options.insert("when".to_owned(), json!(condition))),
    }
  }
  Ok(options.into())
}

fn key(name: &str, plan: Option<&str>, file: Option<&str>) -> Result<(), String> {
  let (key, line) = new_api_key(name, plan)?;
  let key = format!("the key, which is shown only now:\n{key}\n");
  let Some(file) = file else {
    return say(&format!(
      "{key}\nthe line for the file of the keys:\n{line}"
    ));
  };
  let more = if add_api_key(Path::new(file), &line)? {
    format!(".\nThe older key of {name} stays good until you take out its line")
  } else {
    String::new()
  };
  say(&format!("{key}\n{file} has the line for it now{more}"))
}

fn link(secret: &str, address: &str, minutes: &str, whom: &str) -> Result<(), String> {
  let minutes: u32 = minutes
    .parse()
    .map_err(|_| "how many minutes?".to_owned())?;
  let secret = read_secret(Path::new(secret))?;
  let end = SystemTime::now() + Duration::from_secs(u64::from(minutes) * 60);
  let end = end.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
  say(&sign_link(secret.as_bytes(), address, end, whom)?)
}

fn say(text: &str) -> Result<(), String> {
  writeln!(io::stdout(), "{text}").map_err(|error| error.to_string())
}

/// The lines about one command, or all if there is no such command.
fn usage_of(command: &str) -> String {
  let mut is_about_it = false;
  let mut lines = Vec::new();
  for line in USAGE.lines() {
    is_about_it = match line.split_once("limentin ") {
      Some((_, words)) => words.split(' ').next() == Some(command),
      // A long line goes on below, further to the right.
      None => is_about_it && line.starts_with("        "),
    };
    if is_about_it {
      lines.push(line.trim_start_matches("usage:").trim_start());
    }
  }
  match lines.is_empty() {
    true => USAGE.to_owned(),
    false => format!("usage: {}", lines.join("\n       ")),
  }
}

/// Shows the console until somebody presses Ctrl-C.
fn console(socket: &Path, options: &[&str]) -> Result<(), String> {
  let runtime = runtime()?;
  runtime.block_on(async {
    let (gateway, address) = show(socket, options).await?;
    say(&format!(
      "the console is open, until you press Ctrl-C:\n\n  {address}\n"
    ))?;
    let done = tokio::signal::ctrl_c().await;
    gateway.stop().await;
    done.map_err(|error| error.to_string())
  })
}

/// Who this gateway is among several, if nobody says it: the name of the computer, or of the pod.
fn own_name() -> String {
  let name = nix::unistd::gethostname().unwrap_or_default();
  let name = name.to_string_lossy();
  name.split('.').next().unwrap_or_default().to_owned()
}

fn import(from: &str, to: &str, options: &[&str]) -> Result<String, String> {
  let imported = translate(from, options)?;
  let next = write_config(to, &imported.config)?;
  let said = imported.write_report(to)?;
  Ok(format!("{said}. Have a look at both, and then: {next}"))
}

fn check(path: &str, name: &str) -> Result<(), String> {
  let text = std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?;
  let config = Config::parse_for(&text, name).map_err(|error| format!("{path}: {error}"))?;
  limentin_dns::check(&config).map_err(|error| format!("{path}: {error}"))?;
  say("the config is good")
}

fn runtime() -> Result<Runtime, String> {
  Runtime::new().map_err(|error| error.to_string())
}

fn ask(socket: &str, method: Method, path: &str, body: &str) -> Result<String, String> {
  runtime()?.block_on(call(Path::new(socket), method, path, body.to_owned()))
}

/// Tells systemd, if it runs this program with `Type=notify`.
fn notify(text: &str) {
  if let Some(place) = std::env::var_os("NOTIFY_SOCKET") {
    let told = UnixDatagram::unbound().and_then(|socket| socket.send_to(text.as_bytes(), place));
    if let Err(error) = told {
      Level::Warning.log(&format!("systemd was not told: {error}"));
    }
  }
}

fn run(file: &Path, options: &[&str]) -> Result<(), String> {
  let (name, takes_over) = match options {
    [] => (own_name(), false),
    ["--take-over"] => (own_name(), true),
    ["--name", name] => ((*name).to_owned(), false),
    ["--name", name, "--take-over"] => ((*name).to_owned(), true),
    _ => return Err(USAGE.to_owned()),
  };
  let runtime = runtime()?;
  let served = runtime.block_on(async {
    let of = |kind| signal(kind).map_err(|error| error.to_string());
    let mut terminate = of(SignalKind::terminate())?;
    let mut interrupt = of(SignalKind::interrupt())?;
    let mut hang_up = of(SignalKind::hangup())?;
    let file = file.to_owned();
    let admin = match takes_over {
      true => Admin::take_over(file, &name).await?,
      false => Admin::start(file, &name).await?,
    };
    let api = match admin.admin_socket() {
      Some(socket) if takes_over => Some(open_after(admin.clone(), &socket).await?),
      Some(socket) => Some(open(admin.clone(), &socket).await?),
      None => None,
    };
    notify("READY=1");
    loop {
      tokio::select! {
        _ = terminate.recv() => break,
        _ = interrupt.recv() => break,
        id = admin.succeeded() => {
          notify(&format!("MAINPID={id}"));
          log(&format!("process {id} has taken over, open requests may finish"));
          // Whoever asked for it gets the answer.
          sleep(SAY_SO).await;
          if let Some(api) = api {
            api.leave();
          }
          admin.stop().await;
          return Ok(());
        }
        _ = hang_up.recv() => if let Err(refused) = admin.reload().await {
          Level::Error.log(&format!("the config stays as it is: {refused}"));
        },
      }
    }
    log("stopping, open requests may finish");
    drop(api);
    admin.stop().await;
    Ok(())
  });
  // Whatever is still open after the time limit is cut.
  runtime.shutdown_background();
  served
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn one_command_has_its_own_help() {
    let help = usage_of("authority");
    assert!(
      help.starts_with("usage: limentin authority create"),
      "{help}"
    );
    assert_eq!(help.lines().count(), 3, "{help}");
    let help = usage_of("compare");
    assert!(help.ends_with("[--any-certificate]"), "{help}");
    assert_eq!(usage_of("nothing"), USAGE);
  }

  #[test]
  fn the_guide_has_every_command() {
    let guide = include_str!("../../guide/commands.md");
    let lines = USAGE
      .lines()
      .filter_map(|line| line.split_once("limentin "));
    for (_, words) in
      lines.filter(|(before, _)| before.trim_end_matches("usage: ").trim().is_empty())
    {
      let is_name = |word: &&str| !word.starts_with(['<', '[', '-']);
      let name: Vec<&str> = words.split(' ').take_while(is_name).take(2).collect();
      let command = format!("| `limentin {}", name.join(" "));
      assert!(guide.contains(&command) || name.is_empty(), "{command}");
    }
  }
}
