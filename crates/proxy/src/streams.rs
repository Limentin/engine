//! What TCP connections and UDP sessions of streams get from the gateway.

use std::borrow::Cow;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use limentin_base::Name;
use limentin_config::{Config, Field};
use limentin_limits::caps::Counters;
use limentin_limits::{Limiters, Places};
use limentin_plugin_host::Visit as OfPlugin;
use limentin_streams::{Between, Dns, House, Rooms, Seen, Talk};
use limentin_tls::Tls;
use limentin_upstream::Pools;

use crate::facts::look_up;
use crate::forward::Ends;
use crate::gateway::Gateway;
use crate::plugins::open_for_stream;
use crate::snapshot::Snapshot;

impl Rooms for Snapshot {
  fn config(&self) -> &Config {
    &self.config
  }

  fn tls(&self) -> &Tls {
    &self.tls
  }

  fn pools(&self) -> &Pools {
    &self.pools
  }

  fn limiters(&self) -> &Limiters {
    &self.limiters
  }

  fn counts(&self) -> &limentin_limits::Counters {
    &self.counts
  }

  fn counters(&self, stream: &Name) -> Option<&Arc<Counters>> {
    self.counters(stream)
  }

  fn dns(&self) -> &Dns {
    &self.dns
  }

  fn answer_file(&self, file: &Path) -> Option<Bytes> {
    self.answer_file(file)
  }

  fn look_up(&self, field: &Field, facts: &Seen<'_>) -> Option<Cow<'_, str>> {
    look_up(self, field, facts)
  }

  fn open_plugins<'a>(
    &'a self,
    names: &'a [Name],
    talk: &'a Talk,
    idle: Duration,
  ) -> Pin<Box<dyn Future<Output = Option<Vec<OfPlugin>>> + Send + 'a>> {
    Box::pin(async move {
      let gateway = self.gateway.get()?.upgrade()?;
      open_for_stream(names, talk, self, &gateway, idle).await
    })
  }

  fn is_over(&self, talk: &Talk) {
    let observer = &self.observer;
    if let Some(numbers) = observer.connections.get(&talk.stream) {
      let time = talk.started.elapsed();
      numbers.add(talk.status, time, talk.received, talk.sent);
    }
    let seen = Seen { talk, rooms: self };
    if !observer.logs.is_empty() {
      observer.logs.write(&seen, Some(&talk.stream));
    }
    if !observer.captures.is_empty() {
      observer.captures.show(&seen, |_| talk.picture());
    }
  }
}

impl House for Gateway {
  fn rooms(&self) -> Arc<dyn Rooms> {
    self.snapshot()
  }

  fn udp_places(&self) -> &Places {
    &self.udp_places
  }
}

pub fn between(ends: &Ends) -> Between {
  Between {
    listen: ends.listen,
    local: ends.local,
    client: ends.client,
    private_link: ends.private_link.clone(),
  }
}
