//! What requests to AI models and to servers with tools get from the gateway.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{LazyLock, Weak};
use std::time::Duration;

use bytes::Bytes;
use http::uri::PathAndQuery;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use limentin_base::{Name, Place, QuietLog};
use limentin_http::{full, hold, limit_idle};
use limentin_models::{
  Answerer, Asked, Came, Errand, Pick, Post, Reading, Reply as Told, Sending, Talk, Watched, pick,
};
use limentin_upstream::Server;
use tokio::time::{sleep, timeout_at};

use crate::exchange::{Choice, Exchange, Way};
use crate::gateway::Gateway;
use crate::record::CAPTURED_BODY;
use crate::reply::{Failure, From, Reply};
use crate::snapshot::Snapshot;
use crate::visit::Visit;

/// Between two looks at how busy the model servers are.
const LOOK: Duration = Duration::from_secs(1);
/// Of the page on which they say it.
const LARGEST_PAGE: usize = 4 * 1024 * 1024;

static NO_PICK: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);

/// Carries requests to pools for one visit.
struct Courier<'a> {
  snapshot: &'a Snapshot,
  way: Way,
}

impl Post for Courier<'_> {
  fn send<'a>(&'a self, errand: Errand<'a>) -> Sending<'a> {
    let idle = self.way.idle;
    let way = Way {
      idle: errand.patience.unwrap_or(idle),
      only: errand.only,
      websocket: false,
      ..self.way
    };
    Box::pin(async move {
      let (snapshot, body) = (self.snapshot, errand.body);
      let exchange = Exchange::new(snapshot, errand.pool, errand.head, errand.path, body, way);
      let mut exchange = exchange.ok_or("its pool is gone")?;
      exchange.choice = Choice {
        avoid: errand.avoid,
        scores: errand.scores,
        is_repeatable: errand.is_repeatable,
      };
      let nobody = Failure::new(StatusCode::SERVICE_UNAVAILABLE, "no server is available");
      let (answer, taken) = exchange.run(nobody).await.map_err(|failure| failure.text)?;
      let From { server, names } = From::of(&taken);
      let place = Answerer {
        address: taken.server().address,
        label: server.unwrap_or_default(),
        names,
        token: taken.token().to_owned(),
      };
      let answer = answer.map(|body| hold(limit_idle(body, idle), taken));
      let answer = Reply::clean(answer);
      Ok(Came { answer, place })
    })
  }

  fn secret(&self, file: &Path) -> Option<Bytes> {
    self.snapshot.answer_file(file)
  }
}

fn reply(told: Told) -> Reply {
  let from = told.place.map(|place| From {
    server: Some(place.label),
    names: place.names,
  });
  Reply {
    from,
    ..Reply::own(told.response)
  }
}

async fn whole_body(visit: &mut Visit<'_>, most: usize) -> Result<Bytes, Failure> {
  let too_long = || Failure::new(StatusCode::PAYLOAD_TOO_LARGE, "the body is too long");
  visit.read_ahead(most).await?.ok_or_else(too_long)
}

/// A request to one of the models behind a route.
pub async fn ask(
  visit: &mut Visit<'_>,
  name: &Name,
  path: &PathAndQuery,
) -> Result<Reply, Failure> {
  let snapshot = visit.snapshot;
  let nothing = || Failure::new(StatusCode::NOT_FOUND, "no models are here");
  let service = snapshot.models.named(name).ok_or_else(nothing)?;
  let body = whole_body(visit, service.config.largest_request).await?;
  if !service.config.capture_prompts {
    visit.known.is_private = true;
  } else if !snapshot.observer.captures.is_empty() {
    let start = body.get(..CAPTURED_BODY).unwrap_or(&body);
    visit.known.body_start = Some(Bytes::copy_from_slice(start));
  }
  let asked = Asked {
    method: &visit.parts.method,
    path: path.path(),
    query: path.query(),
    headers: &visit.parts.headers,
    body,
  };
  let (report, plan) = service.plan(asked, &visit.known);
  visit.known.model = Some(report);
  let plan = match plan {
    Ok(plan) => plan,
    Err(response) => return Ok(Reply::own(response)),
  };
  let courier = Courier {
    snapshot,
    way: visit.way,
  };
  let run = plan.run(&courier);
  let told = match visit.answer_until {
    None => run.await,
    Some(end) => timeout_at(end, run).await.map_err(|_| {
      let text = "the answer took longer than it may";
      Failure::new(StatusCode::GATEWAY_TIMEOUT, text)
    })?,
  };
  Ok(reply(told))
}

/// A message to a server with tools.
pub async fn call(
  visit: &mut Visit<'_>,
  name: &Name,
  path: &PathAndQuery,
) -> Result<Reply, Failure> {
  let snapshot = visit.snapshot;
  let nothing = || Failure::new(StatusCode::NOT_FOUND, "no tools are here");
  let tooling = snapshot.models.tooling(name).ok_or_else(nothing)?;
  let pool = snapshot
    .pools
    .get(&tooling.config.pool)
    .ok_or_else(nothing)?;
  let body = whole_body(visit, tooling.config.largest_message).await?;
  let message = match tooling.read(&mut visit.parts, body, pool, &visit.known) {
    Ok(message) => message,
    Err(response) => return Ok(Reply::own(response)),
  };
  visit.known.tool = Some(Box::new(message.call.clone()));
  if visit.credentials.is_some() {
    visit.show_credentials().await?;
  }
  let courier = Courier {
    snapshot,
    way: visit.way,
  };
  let told = message.run(&tooling.config, &visit.parts, path, &courier);
  let told = told.await;
  told
    .map(reply)
    .map_err(|why| Failure::new(StatusCode::BAD_GATEWAY, why))
}

/// What a picker leaves to do.
pub enum Choosing {
  /// The pool chooses, as always.
  Free,
  Picked(Vec<SocketAddr>, Talk),
  Answered(Reply),
}

/// Asks the picker of a pool, if it has one, which servers should get a request.
pub async fn choose(
  visit: &mut Visit<'_>,
  name: &Name,
  path: &PathAndQuery,
) -> Result<Choosing, Failure> {
  let snapshot = visit.snapshot;
  let Some((pool, picker)) = snapshot
    .pools
    .get(name)
    .and_then(|pool| Some((pool, pool.picker()?)))
  else {
    return Ok(Choosing::Free);
  };
  let body = whole_body(visit, picker.largest_request).await?;
  let courier = Courier {
    snapshot,
    way: visit.way,
  };
  let known = |server: &SocketAddr| {
    let servers = pool.servers();
    servers.iter().any(|(own, ..)| own.ip() == Some(*server))
  };
  let picked = pick(&courier, picker, &mut visit.parts, path, body).await;
  let why = match picked {
    Ok(Pick::Refused(response)) => return Ok(Choosing::Answered(Reply::own(response))),
    // A picker chooses from our servers, and can't send a request anywhere else.
    Ok(Pick::To(mut picked)) => {
      picked.servers.retain(known);
      visit.body = full(picked.body);
      if !picked.servers.is_empty() {
        return Ok(Choosing::Picked(picked.servers, picked.talk));
      }
      "none of its servers is in the pool".to_owned()
    }
    Err(why) => why,
  };
  NO_PICK.error(&format!("pool {name}: its picker: {why}"));
  if picker.is_open {
    return Ok(Choosing::Free);
  }
  let text = "nobody chose a server";
  Err(Failure::new(StatusCode::SERVICE_UNAVAILABLE, text))
}

/// The best one first, and none that wasn't picked.
pub fn by_order(picked: &[SocketAddr], server: Place) -> f64 {
  let place = picked.iter().position(|one| server.ip() == Some(*one));
  let place = place.and_then(|place| u32::try_from(place).ok());
  place.map_or(f64::INFINITY, f64::from)
}

impl Watched for Snapshot {
  fn servers(&self, pool: &Name) -> Vec<(Place, String, usize)> {
    let pool = self.pools.get(pool);
    pool.map(|pool| pool.servers()).unwrap_or_default()
  }

  fn read(&self, pool: &Name, address: Place, host: &str, path: &str) -> Reading {
    let backend = self.backend(pool).cloned();
    let (host, path) = (host.to_owned(), path.parse::<PathAndQuery>());
    Box::pin(async move {
      let backend = backend.ok_or("its pool is gone")?;
      let path = path.map_err(|error| error.to_string())?;
      let request = Request::get(path.clone())
        .header(header::ACCEPT, "text/plain")
        .body(full(""))
        .map_err(|error| error.to_string())?;
      let server = Server {
        address,
        host: &host,
      };
      let answer = backend.tcp.send(request, &path, server).await;
      let answer = answer.map_err(|error| error.to_string())?;
      if !answer.status().is_success() {
        return Err(format!("status {}", answer.status()));
      }
      let page = Limited::new(answer.into_body(), LARGEST_PAGE)
        .collect()
        .await;
      Ok(page.map_err(|error| error.to_string())?.to_bytes())
    })
  }
}

/// Keeps asking the model servers how busy they are.
pub async fn look_after(gateway: Weak<Gateway>) {
  loop {
    let Some(snapshot) = gateway.upgrade().map(|gateway| gateway.snapshot()) else {
      return;
    };
    if snapshot.models.has_stations() {
      snapshot
        .models
        .ask_around(&snapshot.config, &*snapshot)
        .await;
    }
    drop(snapshot);
    sleep(LOOK).await;
  }
}
