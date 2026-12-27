//! TCP connections and UDP sessions that aren't about HTTP, from the first byte to the log line.
//! `stream` carries their bytes, this crate decides with the config in its hands.

mod dns;
mod explain;
mod https;
mod talk;
mod tcp;
mod udp;

use std::borrow::Cow;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use limentin_base::Name;
use limentin_config::{Config, Field};
use limentin_limits::caps::Counters;
use limentin_limits::{Limiters, Places};
use limentin_plugin_host::{Change, From, Visit};
use limentin_tls::Tls;
use limentin_upstream::Pools;

pub use dns::Dns;
pub use explain::{explain, explain_dns};
pub use https::{LARGEST_QUESTION, answer as answer_https};
pub use talk::{Between, Seen, Talk};
pub use tcp::{Door, let_in};
pub use udp::Running;

/// What streams need from the gateway around them, with one config.
pub trait Rooms: Send + Sync {
  fn config(&self) -> &Config;
  fn tls(&self) -> &Tls;
  fn pools(&self) -> &Pools;
  fn limiters(&self) -> &Limiters;
  fn counts(&self) -> &limentin_limits::Counters;
  /// Of one stream.
  fn counters(&self, stream: &Name) -> Option<&Arc<Counters>>;
  fn dns(&self) -> &Dns;
  /// The content of a file that a rule answers with.
  fn answer_file(&self, file: &Path) -> Option<Bytes>;
  /// Of a table, a counter and other things that aren't about one connection.
  fn look_up(&self, field: &Field, facts: &Seen<'_>) -> Option<Cow<'_, str>>;
  /// `None` when one is missing that has to be there.
  fn open_plugins<'a>(
    &'a self,
    names: &'a [Name],
    talk: &'a Talk,
    idle: Duration,
  ) -> Pin<Box<dyn Future<Output = Option<Vec<Visit>>> + Send + 'a>>;
  /// The last word about a connection, for logs and numbers.
  fn is_over(&self, talk: &Talk);
}

/// Where the newest config is. A connection may stay longer than many configs.
pub trait House: Send + Sync {
  fn rooms(&self) -> Arc<dyn Rooms>;
  /// How many UDP sessions there can be.
  fn udp_places(&self) -> &Places;
}

/// Lets plugins change what one side of a TCP connection sent.
async fn change_bytes(
  plugins: &[Visit],
  by_client: bool,
  mut bytes: Vec<u8>,
) -> io::Result<Vec<u8>> {
  let from = if by_client {
    From::Client
  } else {
    From::Server
  };
  for number in 0..plugins.len() {
    let place = if by_client {
      number
    } else {
      plugins.len() - 1 - number
    };
    if let Some(plugin) = plugins.get(place).filter(|_| !bytes.is_empty())
      && let Change::Replace(new) = plugin.bytes(from, &bytes).await.map_err(io::Error::other)?
    {
      bytes = new;
    }
  }
  Ok(bytes)
}
