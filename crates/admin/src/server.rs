use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use limentin_base::Level;
use limentin_config::Role;
use limentin_proxy::{Api, ApiAnswering, Purge, User, address_in_cache};
use limentin_request::decode;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

use crate::changes::{Who, shorten};
use crate::edit::{self, Change};
use crate::handover;
use crate::look;
use crate::parts::{self, Part};
use crate::show;
use crate::versions::{Admin, Applied, Refused, age};

const LARGEST_BODY: usize = 1024 * 1024;
const CONNECTIONS: usize = 32;
const TIMEOUT: Duration = Duration::from_secs(10);

/// The open socket of the config API. Dropping it closes the API.
pub struct Opened {
  task: tokio::task::JoinHandle<()>,
  path: PathBuf,
  is_taken: bool,
}

impl Opened {
  /// Another process has the socket now, so it stays.
  pub fn leave(mut self) {
    self.is_taken = true;
  }
}

impl Drop for Opened {
  fn drop(&mut self) {
    self.task.abort();
    if !self.is_taken {
      let _ = fs::remove_file(&self.path);
    }
  }
}

/// Opens the config API at `path`. Only the user that runs the gateway can use it.
///
/// # Errors
/// When something else is there, or the folder can't be written.
pub async fn open(admin: Arc<Admin>, path: &Path) -> Result<Opened, String> {
  open_at(admin, path, false).await
}

/// The same in the place of the gateway that this one has replaced.
///
/// # Errors
/// Like [`open`].
pub async fn open_after(admin: Arc<Admin>, path: &Path) -> Result<Opened, String> {
  open_at(admin, path, true).await
}

async fn open_at(admin: Arc<Admin>, path: &Path, is_after: bool) -> Result<Opened, String> {
  let listener = bind(path, is_after)
    .await
    .map_err(|error| format!("{}: {error}", path.display()))?;
  let task = tokio::spawn(async move {
    let places = Arc::new(Semaphore::new(CONNECTIONS));
    while let Ok(place) = Arc::clone(&places).acquire_owned().await {
      match listener.accept().await {
        Ok((stream, _)) => {
          let admin = Arc::clone(&admin);
          tokio::spawn(async move {
            serve(&admin, stream).await;
            drop(place);
          });
        }
        Err(error) => {
          Level::Error.log(&format!("config API: {error}"));
          sleep(Duration::from_millis(100)).await;
        }
      }
    }
  });
  Ok(Opened {
    task,
    path: path.to_owned(),
    is_taken: false,
  })
}

pub async fn bind(path: &Path, is_after: bool) -> io::Result<UnixListener> {
  match fs::symlink_metadata(path) {
    Ok(there) if !there.file_type().is_socket() => {
      return Err(io::Error::other("something that is no socket is there"));
    }
    Ok(_) if is_after => {}
    Ok(_) if UnixStream::connect(path).await.is_ok() => {
      return Err(io::Error::other("another gateway uses it"));
    }
    // A gateway that was killed leaves its socket behind.
    Ok(_) => fs::remove_file(path)?,
    Err(_) => {}
  }
  // The socket gets its place only once nobody else can use it.
  let mut name = path.file_name().unwrap_or_default().to_owned();
  name.push(format!(".{}", std::process::id()));
  let first = path.with_file_name(name);
  let listener = UnixListener::bind(&first)?;
  let ready = fs::set_permissions(&first, fs::Permissions::from_mode(0o600))
    .and_then(|()| fs::rename(&first, path));
  if let Err(error) = ready {
    let _ = fs::remove_file(&first);
    return Err(error);
  }
  Ok(listener)
}

async fn serve(admin: &Arc<Admin>, stream: UnixStream) {
  let service =
    service_fn(|request| async move { Ok::<_, Infallible>(answer(admin, request).await) });
  let _ = http1::Builder::new()
    .timer(TokioTimer::new())
    .header_read_timeout(TIMEOUT)
    .serve_connection(TokioIo::new(stream), service)
    .await;
}

type Reply = Result<Response<Bytes>, (StatusCode, String)>;

async fn answer(admin: &Arc<Admin>, request: Request<Incoming>) -> Response<Full<Bytes>> {
  let (parts, body) = request.into_parts();
  let body = timeout(TIMEOUT, Limited::new(body, LARGEST_BODY).collect()).await;
  let body = match body {
    Ok(Ok(body)) => body.to_bytes(),
    Ok(Err(error)) => return refuse(bad(&error.to_string())),
    Err(_) => return refuse(bad("the body did not come in time")),
  };
  let request = Request::from_parts(parts, body);
  let answer = answer_to(admin, &Who::at_the_socket(), request).await;
  answer.map(Full::new)
}

fn refuse((status, reason): (StatusCode, String)) -> Response<Full<Bytes>> {
  refusal(status, &reason).map(Full::new)
}

fn refusal(status: StatusCode, reason: &str) -> Response<Bytes> {
  let mut response = as_json(&json!({ "error": reason }));
  *response.status_mut() = status;
  response
}

/// The same for everybody, wherever they come from. Whatever changes something is written down.
pub async fn answer_to(admin: &Arc<Admin>, who: &Who, request: Request<Bytes>) -> Response<Bytes> {
  let (method, path) = (request.method().clone(), request.uri().path().to_owned());
  let steps: Vec<_> = path.trim_matches('/').split('/').map(decode).collect();
  let steps: Vec<&str> = steps.iter().map(AsRef::as_ref).collect();
  let needs = match is_a_try(&method, request.uri(), &steps) {
    true => Some(Role::Viewer),
    false => needed(&method, &steps, who),
  };
  let changes = !matches!(needs, Some(Role::Viewer));
  let with = match steps.as_slice() {
    ["config"] => String::new(),
    _ => shorten(&String::from_utf8_lossy(request.body())),
  };
  let reply = match needs {
    Some(role) if role <= who.role => route(admin, who, &steps, request).await,
    Some(role) => {
      let text = format!("only somebody with the role {} may do that", role.name());
      Err((StatusCode::FORBIDDEN, text))
    }
    None => Err((
      StatusCode::FORBIDDEN,
      "that only works at the socket".to_owned(),
    )),
  };
  if changes {
    let refused = reply.as_ref().err().map(|(_, reason)| reason.clone());
    let did = format!("{method} {path}");
    admin.write_down(who, did, with, refused).await;
  }
  reply.unwrap_or_else(|(status, reason)| refusal(status, &reason))
}

/// Whether a change of a part of the config is only tried. That changes nothing.
fn is_a_try(method: &Method, address: &http::Uri, steps: &[&str]) -> bool {
  let is_part = matches!(
    (method, steps),
    (&Method::PUT | &Method::DELETE, ["config", _, ..])
  );
  is_part && address.query() == Some("try")
}

/// Which role somebody needs at least. Without one, nobody can do it from elsewhere.
fn needed(method: &Method, steps: &[&str], who: &Who) -> Option<Role> {
  match (method, steps) {
    (&Method::GET, _) | (_, ["explain"] | ["config", "check"]) => Some(Role::Viewer),
    (_, ["handover"]) if who.name.is_some() => None,
    (&Method::PATCH, ["pools" | "tables", ..])
    | (_, ["caches", _, "purge"] | ["sign-ins", _, "sign-out"] | ["capture"]) => {
      Some(Role::Operator)
    }
    _ => Some(Role::Admin),
  }
}

/// The API for whoever comes over a route of the gateway.
pub struct Remote(pub Weak<Admin>);

impl Api for Remote {
  fn answer(&self, user: User, request: Request<Bytes>) -> ApiAnswering<'_> {
    Box::pin(async move {
      let who = Who {
        name: Some(user.name),
        role: user.role,
        client: Some(user.client),
      };
      match self.0.upgrade() {
        Some(admin) => answer_to(&admin, &who, request).await,
        None => refusal(StatusCode::SERVICE_UNAVAILABLE, "the gateway is stopping"),
      }
    })
  }
}

#[derive(Deserialize)]
struct NewServer {
  address: String,
  #[serde(flatten)]
  change: serde_json::Map<String, Value>,
}

/// What to throw out of a cache.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum What {
  All(bool),
  Address(String),
  Prefix(String),
  Tag(String),
}

#[derive(Deserialize)]
struct SignedIn {
  user: String,
}

async fn route(admin: &Arc<Admin>, who: &Who, steps: &[&str], request: Request<Bytes>) -> Reply {
  let (parts, body) = request.into_parts();
  let expected = expected_version(&parts.headers)?;
  let is_only_a_try = is_a_try(&parts.method, &parts.uri, steps);
  let is_only_new = parts.headers.contains_key(header::IF_NONE_MATCH);
  let title = who.title();
  let body = || String::from_utf8(body.to_vec()).map_err(|_| bad("the body is not text"));
  match (parts.method.clone(), steps) {
    (Method::GET, ["status"]) => {
      let status = admin.status();
      if parts.uri.query() == Some("format=text") {
        let others = admin.others();
        let text = show::text(&status, admin.number(), others.as_ref());
        return Ok(as_text(text));
      }
      let mut status = serde_json::to_value(&status);
      if let (Ok(Value::Object(status)), Some(others)) = (&mut status, admin.others()) {
        status.insert("cluster".to_owned(), json!(others));
      }
      if let Ok(Value::Object(status)) = &mut status {
        let config = json!({ "version": admin.number(), "saved": admin.is_saved().await });
        status.insert("config".to_owned(), config);
      }
      status
        .map(|status| as_json(&status))
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))
    }
    (Method::GET, ["config"]) => {
      let history = admin.history().await;
      let Some(now) = history.first() else {
        return Err(not_found());
      };
      let mut response = match parts.uri.query() {
        Some("format=json") => as_json(&parts::read_all(&now.text).map_err(|error| bad(&error))?),
        _ => as_text(now.text.clone()),
      };
      response.headers_mut().extend(etag(now.number));
      Ok(response)
    }
    (Method::GET, ["me"]) => Ok(as_json(&json!({
      "name": who.name,
      "role": who.role.name(),
      "program": env!("CARGO_PKG_VERSION"),
    }))),
    (Method::GET, ["schema"]) => Ok(as_json(&limentin_config::schema())),
    (Method::GET, ["config", setting, name @ ..]) => {
      let part = part(setting, name)?;
      let history = admin.history().await;
      let now = history.first().ok_or_else(not_found)?;
      let there = parts::read(&now.text, part).map_err(|error| bad(&error))?;
      let mut response = as_json(&there.ok_or_else(not_found)?);
      response.headers_mut().extend(etag(now.number));
      Ok(response)
    }
    (Method::PUT, ["config", setting, name @ ..]) => {
      let part = part(setting, name)?;
      let new: Value = from_json(&body()?)?;
      let from = format!("{title}: {}", part.title());
      let write = |text: &str| {
        if is_only_new && parts::read(text, part)?.is_some() {
          return Err(format!("the config has {} already", part.title()));
        }
        parts::write(text, part, new.clone())
      };
      match is_only_a_try {
        true => admin.try_out(write).map(as_text).map_err(|no| refused(&no)),
        false => applied(admin.change(&from, expected, write).await),
      }
    }
    (Method::DELETE, ["config", setting, name @ ..]) => {
      let part = part(setting, name)?;
      let from = format!("{title}: without {}", part.title());
      let remove = |text: &str| parts::remove(text, part);
      match is_only_a_try {
        true => admin
          .try_out(remove)
          .map(as_text)
          .map_err(|no| refused(&no)),
        false => applied(admin.change(&from, expected, remove).await),
      }
    }
    (Method::PUT, ["config"]) => {
      let text = body()?;
      applied(admin.change(title, expected, |_| Ok(text.clone())).await)
    }
    (Method::POST, ["config", "check"]) => match admin.parse(&body()?) {
      Ok(_) => Ok(as_json(&json!({ "good": true }))),
      Err(error) => Err(refused(&error)),
    },
    (Method::POST, ["handover"]) => match handover::offer(admin).await {
      Ok(place) => Ok(as_text(place)),
      Err(error) => Err((StatusCode::CONFLICT, error)),
    },
    (Method::POST, ["upgrade"]) => match handover::upgrade(admin).await {
      Ok(done) => Ok(as_text(done)),
      Err(error) => Err((StatusCode::CONFLICT, error)),
    },
    (Method::POST, ["config", "reload"]) => applied(admin.reload().await),
    (Method::POST, ["config", "save"]) => match admin.save().await {
      Ok(()) => Ok(as_json(&json!({ "saved": true }))),
      Err(error) => Err((StatusCode::INTERNAL_SERVER_ERROR, error)),
    },
    (Method::GET, ["changes"]) => Ok(as_json(&json!(admin.changes()))),
    (Method::GET, ["history"]) => {
      let history = admin.history().await;
      let list: Vec<Value> = history
        .iter()
        .map(|version| {
          json!({
            "version": version.number,
            "from": version.from,
            "seconds_ago": age(version).as_secs(),
          })
        })
        .collect();
      Ok(as_json(&json!(list)))
    }
    (Method::GET, ["history", number]) => {
      let history = admin.history().await;
      history
        .iter()
        .find(|version| version.number.to_string() == **number)
        .map(|version| as_text(version.text.clone()))
        .ok_or_else(not_found)
    }
    (Method::POST, ["history", number]) => {
      let number = number.parse().map_err(|_| not_found())?;
      applied(admin.return_to(title, number).await)
    }
    (Method::POST, ["pools", pool, "servers"]) => {
      let new: NewServer = from_json(&body()?)?;
      let change: Change = serde_json::from_value(Value::Object(new.change))
        .map_err(|error| bad(&error.to_string()))?;
      let from = format!("{title}: new server {} in {pool}", new.address);
      let add = |text: &str| edit::add_server(text, pool, &new.address, &change);
      applied(admin.change(&from, expected, add).await)
    }
    (Method::PATCH, ["pools", pool, "servers", address]) => {
      let text = body()?;
      let change: Change = from_json(&text)?;
      let from = format!("{title}: {address} in {pool}: {}", text.trim());
      let edit = |text: &str| edit::change_server(text, pool, address, &change);
      applied(admin.change(&from, expected, edit).await)
    }
    (Method::DELETE, ["pools", pool, "servers", address]) => {
      let from = format!("{title}: without {address} in {pool}");
      let remove = |text: &str| edit::remove_server(text, pool, address);
      applied(admin.change(&from, expected, remove).await)
    }
    (Method::GET, ["tables", table]) => {
      let entries = admin.gateway().table(table).await;
      entries
        .map(|entries| as_json(&json!(entries)))
        .map_err(|error| (StatusCode::NOT_FOUND, error))
    }
    (Method::PATCH, ["tables", table]) => {
      let changes: BTreeMap<String, Option<String>> = from_json(&body()?)?;
      for (key, value) in changes {
        let change = admin.gateway().change_table(table, &key, value).await;
        change.map_err(|error| refused(&error))?;
      }
      Ok(as_json(&json!({ "changed": true })))
    }
    (Method::POST, ["caches", cache, "purge"]) => {
      let what: What = from_json(&body()?)?;
      let purge = match what {
        What::All(true) => Purge::All,
        What::All(false) => return Err(bad("all can only be true")),
        What::Address(address) => Purge::Address(address_in_cache(&address, &[])),
        What::Prefix(prefix) => Purge::Prefix(prefix),
        What::Tag(tag) => Purge::Tag(tag),
      };
      let purged = admin.gateway().purge(cache, purge).await;
      purged
        .map(|count| as_json(&json!({ "purged": count })))
        .map_err(|error| (StatusCode::NOT_FOUND, error))
    }
    (Method::POST, ["sign-ins", sign_in, "sign-out"]) => {
      let signed_in: SignedIn = from_json(&body()?)?;
      let ended = admin.gateway().sign_out(sign_in, &signed_in.user).await;
      ended
        .map(|count| as_json(&json!({ "ended": count })))
        .map_err(|error| (StatusCode::NOT_FOUND, error))
    }
    (Method::GET, ["filters", filter]) => {
      let found = admin.gateway().findings(filter);
      found
        .map(|found| as_json(&json!(found)))
        .map_err(|error| (StatusCode::NOT_FOUND, error))
    }
    (Method::POST, ["explain"]) => {
      let asked = from_json(&body()?)?;
      look::explain(admin.gateway(), asked)
        .map(as_text)
        .map_err(|error| bad(&error))
    }
    (Method::POST, ["capture"]) => {
      let asked = from_json(&body()?)?;
      let lines = look::capture(admin.gateway(), asked).await;
      lines.map(as_text).map_err(|error| bad(&error))
    }
    _ => Err(not_found()),
  }
}

fn etag(version: u64) -> Option<(header::HeaderName, HeaderValue)> {
  let version = HeaderValue::from_str(&format!("\"{version}\"")).ok()?;
  Some((header::ETAG, version))
}

fn part<'a>(setting: &'a str, name: &[&'a str]) -> Result<Part<'a>, (StatusCode, String)> {
  match name {
    [] => Ok(Part {
      setting,
      name: None,
    }),
    [name] => Ok(Part {
      setting,
      name: Some(name),
    }),
    _ => Err(not_found()),
  }
}

/// `If-Match: "7"` makes a change only if config 7 is still in use.
fn expected_version(headers: &http::HeaderMap) -> Result<Option<u64>, (StatusCode, String)> {
  let Some(value) = headers.get(header::IF_MATCH) else {
    return Ok(None);
  };
  value
    .to_str()
    .ok()
    .and_then(|value| value.trim_matches('"').parse().ok())
    .map(Some)
    .ok_or_else(|| bad("If-Match is the number of a config"))
}

fn from_json<T: for<'de> Deserialize<'de>>(text: &str) -> Result<T, (StatusCode, String)> {
  serde_json::from_str(text).map_err(|error| bad(&error.to_string()))
}

fn applied(result: Result<Applied, Refused>) -> Reply {
  match result {
    Ok(done) => Ok(as_json(
      &json!({ "version": done.version, "notes": done.notes }),
    )),
    Err(outdated @ Refused::Outdated(_)) => {
      Err((StatusCode::PRECONDITION_FAILED, outdated.to_string()))
    }
    Err(busy @ Refused::Busy) => Err((StatusCode::CONFLICT, busy.to_string())),
    Err(Refused::Config(reason)) => Err(refused(&reason)),
  }
}

fn bad(reason: &str) -> (StatusCode, String) {
  (StatusCode::BAD_REQUEST, reason.to_owned())
}

fn refused(reason: &str) -> (StatusCode, String) {
  (StatusCode::UNPROCESSABLE_ENTITY, reason.to_owned())
}

fn not_found() -> (StatusCode, String) {
  (StatusCode::NOT_FOUND, "there is no such thing".to_owned())
}

fn as_json(value: &Value) -> Response<Bytes> {
  with_type(format!("{value}\n"), "application/json")
}

fn as_text(text: String) -> Response<Bytes> {
  with_type(text, "text/plain; charset=utf-8")
}

fn with_type(body: String, kind: &'static str) -> Response<Bytes> {
  let mut response = Response::new(Bytes::from(body));
  response
    .headers_mut()
    .insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
  response
}
