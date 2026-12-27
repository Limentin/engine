//! Servers that say themselves how much they can take, in the words of the agent check of
//! `HAProxy`: <https://docs.haproxy.org/3.0/configuration.html#5.2-agent-check>

use std::net::SocketAddr;
use std::sync::Weak;
use std::time::Duration;

use limentin_base::log;
use limentin_config::Agent;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

use crate::member::State;

/// Far more than one line needs.
const LONGEST: u64 = 512;
const LONGEST_WAIT: Duration = Duration::from_secs(5);
const LARGEST_PERCENT: u32 = 1000;

/// What a server said last.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
  /// Of its weight in the config.
  pub percent: u32,
  /// The most requests at the same time.
  pub connections: Option<usize>,
  mood: Mood,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
enum Mood {
  #[default]
  Open,
  /// Only clients that already belong to it.
  Leaving,
  Down(String),
}

impl Default for Report {
  fn default() -> Self {
    Self {
      percent: 100,
      connections: None,
      mood: Mood::Open,
    }
  }
}

impl Report {
  pub fn is_down(&self) -> bool {
    matches!(self.mood, Mood::Down(_))
  }

  pub fn is_leaving(&self) -> bool {
    self.mood == Mood::Leaving
  }

  pub fn why_down(&self) -> Option<String> {
    match &self.mood {
      Mood::Down(why) if why.is_empty() => Some("it says so itself".to_owned()),
      Mood::Down(why) => Some(format!("it says: {why}")),
      _ => None,
    }
  }

  /// What a line doesn't mention stays as it was. Words that we don't know are left out.
  fn read(&mut self, line: &str) {
    let (words, why) = line.split_once('#').unwrap_or((line, ""));
    for word in words.split([' ', '\t', ',']) {
      if let Some(percent) = word.strip_suffix('%') {
        match percent.parse::<u32>() {
          // A server without any weight gets nobody new.
          Ok(0) => self.mood = Mood::Leaving,
          Ok(percent) => {
            self.percent = percent.min(LARGEST_PERCENT);
            if self.is_leaving() {
              self.mood = Mood::Open;
            }
          }
          Err(_) => {}
        }
      } else if let Some(most) = word.strip_prefix("maxconn:") {
        self.connections = most.parse().ok().filter(|most| *most > 0);
      } else {
        match word {
          "up" | "ready" => self.mood = Mood::Open,
          "drain" => self.mood = Mood::Leaving,
          "down" | "fail" | "failed" | "stopped" | "maint" => {
            let why: String = why.chars().filter(|letter| !letter.is_control()).collect();
            self.mood = Mood::Down(why.trim().to_owned());
          }
          _ => {}
        }
      }
    }
  }
}

/// A server that doesn't answer stays as it was: the health check is there to find out whether it
/// works.
pub async fn ask_again_and_again(
  state: Weak<State>,
  address: SocketAddr,
  agent: Agent,
  line: String,
) {
  loop {
    let answer = timeout(agent.interval.min(LONGEST_WAIT), ask(address)).await;
    let Some(state) = state.upgrade() else {
      return;
    };
    if let Ok(Ok(text)) = answer {
      let mut report = state
        .report()
        .map_or_else(Report::default, |now| now.clone());
      let before = report.mood.clone();
      report.read(text.lines().next().unwrap_or_default());
      if report.mood != before {
        let now = match &report.mood {
          Mood::Open => "it takes new clients".to_owned(),
          Mood::Leaving => "it wants no new clients".to_owned(),
          Mood::Down(_) => format!("it is down, {}", report.why_down().unwrap_or_default()),
        };
        log(&format!("{line}: {now}"));
      }
      state.set_report(report);
    }
    drop(state);
    sleep(agent.interval).await;
  }
}

async fn ask(address: SocketAddr) -> std::io::Result<String> {
  let stream = TcpStream::connect(address).await?;
  let mut answer = Vec::new();
  let mut stream = stream.take(LONGEST);
  while !answer.contains(&b'\n') && stream.read_buf(&mut answer).await? > 0 {}
  Ok(String::from_utf8_lossy(&answer).into_owned())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn reads_what_agents_say() {
    let mut report = Report::default();
    report.read("up 75% maxconn:30");
    assert_eq!((report.percent, report.connections), (75, Some(30)));
    report.read("drain");
    assert!(report.is_leaving() && report.percent == 75);
    report.read("down#the disk is\x07 full");
    assert_eq!(
      report.why_down().as_deref(),
      Some("it says: the disk is full")
    );
    report.read("50%");
    assert!(report.is_down(), "a weight alone brings nobody back");
    report.read("ready");
    assert!(!report.is_down() && !report.is_leaving());
    report.read("0%");
    assert!(report.is_leaving());
    report.read("10%");
    assert!(!report.is_leaving());
  }

  #[test]
  fn nonsense_changes_nothing() {
    let mut report = Report::default();
    for line in ["", "%", "-5%", "99999999999%", "hello,world", "#down"] {
      report.read(line);
      assert_eq!(report, Report::default(), "{line}");
    }
    report.read("5000% maxconn:0");
    assert_eq!((report.percent, report.connections), (1000, None));
  }
}
