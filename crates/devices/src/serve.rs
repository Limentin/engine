//! The way of one device, from its first message to its goodbye.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use http::{HeaderMap, StatusCode};
use limentin_base::{Name, QuietLog};
use limentin_client::write_header;
use limentin_config::{Action, Mqtt, SameBrokerBy};
use limentin_expression::Found;
use limentin_limits::Passes;
use limentin_mqtt::{
  Bad, Between, Broker, Connect, Event, Limits, Refused, Rights, Trouble, Version, carry, connack,
  read_connect,
};
use limentin_upstream::{Ask, NoServer, Purpose, Stream, Taken, To};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::time::{sleep, timeout};

use crate::{Caller, House, Leave, Numbers, Rooms, Seen, Service, Visit, groups, sign_in};

/// How often a device looks whether its broker has to go.
const LOOK: Duration = Duration::from_secs(2);
/// For a no to get to the device.
const TO_REFUSE: Duration = Duration::from_secs(5);

/// Everybody can say nonsense, so it may not fill the log.
static TROUBLE: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);

/// What was decided about a device before a broker hears of it.
struct Decided {
  pool: Name,
  rights: Rights,
  limits: Limits,
  numbers: Arc<Numbers>,
  passes: Passes,
}

/// Serves one device until it leaves. It has `patience` to say who it is.
pub async fn serve<C>(
  mut client: C,
  service: Arc<Service>,
  house: Arc<dyn House>,
  caller: Caller,
  leave: Leave,
  patience: Duration,
) where
  C: AsyncRead + AsyncWrite + Unpin + Send,
{
  let mut visit = Visit::new(&service, Arc::clone(&house), caller);
  let mut rest = BytesMut::new();
  let read = timeout(patience, read_connect(&mut client, &mut rest)).await;
  let mut connect = match read {
    Ok(Ok(connect)) => connect,
    Ok(Err(Trouble::Bad(bad))) => {
      visit.said_nonsense();
      if bad == Bad::VERSION {
        visit.is_refused(Refused::Version);
        refuse(&mut client, Version::V3, Refused::Version).await;
      }
      let (name, from) = (visit.name(), visit.caller().client);
      TROUBLE.log(&format!("mqtt {name}: refused {from}: {bad}"));
      return;
    }
    _ => {
      visit.said_nonsense();
      return;
    }
  };
  visit.has_said(&connect);
  let Some(rooms) = house.rooms() else {
    return;
  };
  let entered = async {
    let decided = decide(&service.config, &*rooms, &mut connect, &mut visit).await?;
    let met = meet(
      &service.config,
      &*rooms,
      &decided.pool,
      &connect,
      &mut visit,
    )
    .await?;
    Ok((decided, met))
  };
  let (decided, (broker, taken)) = match Box::pin(entered).await {
    Ok(entered) => entered,
    Err(why) => {
      visit.is_refused(why);
      refuse(&mut client, connect.version, why).await;
      return;
    }
  };
  // The device may stay long. It must not keep an old config alive.
  drop(rooms);

  let numbers = &decided.numbers;
  let (name, who) = (service.config.name.clone(), connect.client.clone());
  let hear = |event: Event<'_>| {
    let number = match event {
      Event::Published => &numbers.published,
      Event::Delivered => &numbers.delivered,
      Event::RefusedMessage(topic) => {
        let topic = topic.get(..100).unwrap_or(topic);
        TROUBLE.log(&format!(
          "mqtt {name}: {who:?} may not publish on {topic:?}"
        ));
        &numbers.refused_messages
      }
      Event::RefusedFilter => &numbers.refused_filters,
    };
    number.fetch_add(1, Ordering::Relaxed);
  };
  let server = taken.server().address;
  let leave = async {
    tokio::select! {
      () = leave => {}
      () = broker_leaves(&*house, &service.config, &decided.pool, server) => {}
    }
  };
  let between = Between {
    client,
    rest,
    broker,
  };
  let pace = |bytes| decided.passes.pace(bytes);
  let carried = carry(
    between,
    &connect,
    decided.rights,
    decided.limits,
    pace,
    hear,
    leave,
  );
  visit.was_carried(Box::pin(carried).await);
  drop(taken);
}

async fn refuse(client: &mut (impl AsyncWrite + Unpin), version: Version, why: Refused) {
  let say = async {
    client.write_all(&connack(version, why)).await?;
    client.shutdown().await
  };
  let _ = timeout(TO_REFUSE, say).await;
}

/// Who it is, what it may do, and which brokers are for it.
async fn decide(
  config: &Mqtt,
  rooms: &dyn Rooms,
  connect: &mut Connect,
  visit: &mut Visit,
) -> Result<Decided, Refused> {
  // Without a name there is nothing to come back to (section 3.1.3.1 of MQTT 3.1.1).
  if connect.client.is_empty() && !connect.clean && connect.version == Version::V3 {
    return Err(Refused::ClientName);
  }
  sign_in::sign_in(config, rooms, connect, visit).await?;
  let all = |name: &str| Name::try_from(name).map_err(|_| Refused::NotAllowed);
  let (name, rights, group) = if config.groups.is_empty() {
    (all("all")?, Rights::default(), None)
  } else {
    let seen = Seen { visit, rooms };
    let group = groups::find(&config.groups, &seen).ok_or(Refused::NotAllowed)?;
    (
      group.name.clone(),
      groups::rights(group, &seen),
      Some(group),
    )
  };
  let numbers = visit.joins(&name);
  if let Some(will) = &connect.will
    && !rights.may_publish(&will.topic)
  {
    numbers.refused_messages.fetch_add(1, Ordering::Relaxed);
    return Err(Refused::NotAllowed);
  }
  let largest = group.and_then(|group| group.largest_message);
  let limits = Limits {
    largest: largest.unwrap_or(config.largest_message),
    messages_per_second: group.and_then(|group| group.messages_per_second),
    silence: config.silence,
    strict: group.is_some_and(|group| group.strict),
  };
  let seen = Seen { visit, rooms };
  let (pool, passes) = follow_rules(config, rooms, &seen)?;
  if let Some(login) = &config.broker_login {
    let found = Found::default();
    let user = login.user.fill(&seen, &found).into_owned();
    connect.user = Some(user);
    let file = login.password.as_ref();
    let secret = file.map(|file| rooms.secret(file).ok_or(Refused::Unavailable));
    let secret = secret.transpose()?;
    connect.password = secret.map(|secret| secret.slice_ref(secret.trim_ascii()));
  }
  Ok(Decided {
    pool,
    rights,
    limits,
    numbers,
    passes,
  })
}

/// They can limit, count, refuse, and choose the brokers.
fn follow_rules(
  config: &Mqtt,
  rooms: &dyn Rooms,
  seen: &Seen<'_>,
) -> Result<(Name, Passes), Refused> {
  let mut passes = Passes::default();
  let mut pool = config.pool.as_ref();
  for rule in &config.rules {
    let mut found = Found::default();
    if let Some(when) = &rule.when
      && !when.holds(seen, &mut found)
    {
      continue;
    }
    for action in &rule.actions {
      match action {
        Action::Refuse => return Err(Refused::NotAllowed),
        Action::Pool(chosen) => pool = Some(chosen),
        Action::Count(name) => {
          let counters = &rooms.config().counters;
          rooms.counts().count_for(counters, name, seen);
        }
        Action::Limit(name) => {
          let asked = passes.ask(rooms.limiters(), name, seen);
          asked.map_err(|_| Refused::TooFast)?;
        }
        _ => {}
      }
    }
    if rule.last {
      break;
    }
  }
  let pool = pool.ok_or(Refused::NotAllowed)?;
  Ok((pool.clone(), passes))
}

/// Goes from broker to broker until one takes the device. Always the same one comes first.
async fn meet(
  config: &Mqtt,
  rooms: &dyn Rooms,
  pool: &Name,
  connect: &Connect,
  visit: &mut Visit,
) -> Result<(Broker<Stream>, Taken), Refused> {
  let pool = rooms.pools().get(pool).ok_or(Refused::Unavailable)?;
  let (client, local) = (visit.caller().client, visit.caller().local);
  let first = pool
    .send_proxy_protocol()
    .map(|version| write_header(version, client, local))
    .unwrap_or_default();
  let key = match config.same_broker_by {
    SameBrokerBy::Client => Some(visit.client.clone()),
    SameBrokerBy::User => visit.user.clone(),
  };
  let key = key.filter(|key| !key.is_empty());
  let retry = pool.retry();
  let start = Instant::now();
  let mut tried: Vec<SocketAddr> = Vec::new();
  loop {
    let ask = Ask {
      client: client.ip(),
      path: "",
      headers: &HeaderMap::new(),
      tried: &tried,
      only: None,
      key: key.as_deref(),
      scores: None,
    };
    let taken = pool.take(&ask).await.map_err(|why| {
      let why = match why {
        NoServer::Down => "no broker is up",
        NoServer::Busy => "all brokers are busy",
        NoServer::Failing => "too many of its connections fail",
      };
      TROUBLE.log(&format!("mqtt {}: {why}", config.name));
      Refused::Unavailable
    })?;
    let server = taken.server();
    tried.push(server.address);
    let to = To {
      address: server.address,
      host: server.host,
      first: &first,
      purpose: Purpose::Stream(None),
      client: Some(client),
    };
    let met = async {
      let wire = pool.dial().connect(to).await;
      let wire = wire.map_err(|error| format!("can't connect: {error}"))?;
      let met = timeout(pool.dial().timeout, Broker::meet(wire.stream, connect)).await;
      met.unwrap_or_else(|_| Err("no answer in time".to_owned()))
    };
    let why = match Box::pin(met).await {
      Ok(broker) => {
        taken.answered(StatusCode::OK);
        visit.server = Some(taken.label().to_owned());
        visit.server_time = Some(visit.elapsed());
        return Ok((broker, taken));
      }
      Err(why) => why,
    };
    taken.failed();
    TROUBLE.log(&format!("{}: {why}", taken.label()));
    let may_go_on = u32::try_from(tried.len()).is_ok_and(|count| count < retry.attempts)
      && start.elapsed() < retry.within
      && pool.may_try_again();
    if !may_go_on {
      return Err(Refused::Unavailable);
    }
  }
}

/// Waits until the broker of a device has to go, and then for the turn of this device. All at once,
/// the devices would run over the other brokers.
async fn broker_leaves(house: &dyn House, config: &Mqtt, pool: &Name, server: SocketAddr) {
  let has_to_go = || {
    // When the gateway itself stops, others say so.
    let rooms = house.rooms()?;
    let is_leaving = rooms.pools().get(pool).map(|pool| pool.is_leaving(server));
    Some(is_leaving.unwrap_or(true))
  };
  loop {
    sleep(LOOK).await;
    if has_to_go() != Some(true) {
      continue;
    }
    let drain = u64::try_from(config.drain.as_millis()).unwrap_or(u64::MAX);
    sleep(Duration::from_millis(fastrand::u64(0..=drain))).await;
    // Somebody may have changed their mind.
    if has_to_go() == Some(true) {
      return;
    }
  }
}
