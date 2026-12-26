use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use limentin_base::log;
use limentin_config::Config;
use limentin_proxy::{Purge, address_in_cache};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::sleep;

use crate::edit::{self, Change};
use crate::look;
use crate::show;
use crate::versions::{Admin, Applied, Refused};

const LARGEST_BODY: usize = 1024 * 1024;
const CONNECTIONS: usize = 32;
const TIMEOUT: Duration = Duration::from_secs(10);

/// The open socket of the config API. Dropping it closes the API.
pub struct Api {
  task: tokio::task::JoinHandle<()>,
  path: PathBuf,
}

impl Drop for Api {
  fn drop(&mut self) {
    self.task.abort();
    let _ = fs::remove_file(&self.path);
  }
}

/// Opens the config API at `path`. Only the user that runs the gateway can use it.
///
/// # Errors
/// When something else is there, or the folder can't be written.
pub async fn open(admin: Arc<Admin>, path: &Path) -> Result<Api, String> {
  let listener = bind(path)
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
          log(&format!("config API: {error}"));
          sleep(Duration::from_millis(100)).await;
        }
      }
    }
  });
  Ok(Api {
    task,
    path: path.to_owned(),
  })
}

async fn bind(path: &Path) -> io::Result<UnixListener> {
  match fs::symlink_metadata(path) {
    Ok(there) if !there.file_type().is_socket() => {
      return Err(io::Error::other("something that is no socket is there"));
    }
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

async fn serve(admin: &Admin, stream: UnixStream) {
  let service =
    service_fn(|request| async move { Ok::<_, Infallible>(answer(admin, request).await) });
  let _ = http1::Builder::new()
    .timer(TokioTimer::new())
    .header_read_timeout(TIMEOUT)
    .serve_connection(TokioIo::new(stream), service)
    .await;
}

type Reply = Result<Response<Full<Bytes>>, (StatusCode, String)>;

async fn answer(admin: &Admin, request: Request<Incoming>) -> Response<Full<Bytes>> {
  route(admin, request)
    .await
    .unwrap_or_else(|(status, reason)| {
      let mut response = as_json(&json!({ "error": reason }));
      *response.status_mut() = status;
      response
    })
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
struct Who {
  user: String,
}

async fn route(admin: &Admin, request: Request<Incoming>) -> Reply {
  let (parts, body) = request.into_parts();
  let expected = expected_version(&parts.headers)?;
  let steps: Vec<&str> = parts.uri.path().trim_matches('/').split('/').collect();
  let body = || async {
    let body = tokio::time::timeout(TIMEOUT, Limited::new(body, LARGEST_BODY).collect())
      .await
      .map_err(|_| bad("the body did not come in time"))?
      .map_err(|error| bad(&error.to_string()))?;
    String::from_utf8(body.to_bytes().to_vec()).map_err(|_| bad("the body is not text"))
  };
  match (parts.method.clone(), steps.as_slice()) {
    (Method::GET, ["status"]) => {
      let status = admin.status();
      if parts.uri.query() == Some("format=text") {
        let version = admin.history().await.first().map_or(0, |now| now.number);
        return Ok(as_text(show::text(&status, version)));
      }
      serde_json::to_value(&status)
        .map(|status| as_json(&status))
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))
    }
    (Method::GET, ["config"]) => {
      let history = admin.history().await;
      let Some(now) = history.first() else {
        return Err(not_found());
      };
      let mut response = as_text(now.text.clone());
      if let Ok(version) = HeaderValue::from_str(&format!("\"{}\"", now.number)) {
        response.headers_mut().insert(header::ETAG, version);
      }
      Ok(response)
    }
    (Method::PUT, ["config"]) => {
      let text = body().await?;
      applied(admin.change("the API", expected, |_| Ok(text)).await)
    }
    (Method::POST, ["config", "check"]) => match Config::parse(&body().await?) {
      Ok(_) => Ok(as_json(&json!({ "good": true }))),
      Err(error) => Err(refused(&error.to_string())),
    },
    (Method::POST, ["config", "reload"]) => applied(admin.reload().await),
    (Method::POST, ["config", "save"]) => match admin.save().await {
      Ok(()) => Ok(as_json(&json!({ "saved": true }))),
      Err(error) => Err((StatusCode::INTERNAL_SERVER_ERROR, error)),
    },
    (Method::GET, ["history"]) => {
      let history = admin.history().await;
      let list: Vec<Value> = history
        .iter()
        .map(|version| {
          json!({
            "version": version.number,
            "from": version.from,
            "seconds_ago": version.age().as_secs(),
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
      applied(admin.return_to(number).await)
    }
    (Method::POST, ["pools", pool, "servers"]) => {
      let new: NewServer = from_json(&body().await?)?;
      let change: Change = serde_json::from_value(Value::Object(new.change))
        .map_err(|error| bad(&error.to_string()))?;
      let from = format!("the API: new server {} in {pool}", new.address);
      let add = |text: &str| edit::add_server(text, pool, &new.address, &change);
      applied(admin.change(&from, expected, add).await)
    }
    (Method::PATCH, ["pools", pool, "servers", address]) => {
      let text = body().await?;
      let change: Change = from_json(&text)?;
      let from = format!("the API: {address} in {pool}: {}", text.trim());
      let edit = |text: &str| edit::change_server(text, pool, address, &change);
      applied(admin.change(&from, expected, edit).await)
    }
    (Method::DELETE, ["pools", pool, "servers", address]) => {
      let from = format!("the API: without {address} in {pool}");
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
      let changes: BTreeMap<String, Option<String>> = from_json(&body().await?)?;
      for (key, value) in changes {
        let change = admin.gateway().change_table(table, &key, value).await;
        change.map_err(|error| refused(&error))?;
      }
      Ok(as_json(&json!({ "changed": true })))
    }
    (Method::POST, ["caches", cache, "purge"]) => {
      let what: What = from_json(&body().await?)?;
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
      let who: Who = from_json(&body().await?)?;
      let ended = admin.gateway().sign_out(sign_in, &who.user);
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
      let asked = from_json(&body().await?)?;
      look::explain(admin.gateway(), asked)
        .map(as_text)
        .map_err(|error| bad(&error))
    }
    (Method::POST, ["capture"]) => {
      let asked = from_json(&body().await?)?;
      let lines = look::capture(admin.gateway(), asked).await;
      lines.map(as_text).map_err(|error| bad(&error))
    }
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

fn as_json(value: &Value) -> Response<Full<Bytes>> {
  with_type(format!("{value}\n"), "application/json")
}

fn as_text(text: String) -> Response<Full<Bytes>> {
  with_type(text, "text/plain; charset=utf-8")
}

fn with_type(body: String, kind: &'static str) -> Response<Full<Bytes>> {
  let mut response = Response::new(Full::from(body));
  response
    .headers_mut()
    .insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
  response
}
