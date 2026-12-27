//! What `wit/plugin.wit` offers to plugins.

use std::future::ready;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header};
use limentin_base::Name;
use tokio::io::AsyncWrite;
use wasmtime::component::ResourceTable;
use wasmtime::{Error, ResourceLimiter};
use wasmtime_wasi::cli::{IsTerminal, StdoutStream};
use wasmtime_wasi::p2::{OutputStream, Pollable, StreamError};
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

use crate::body::{read_whole, whole};
use crate::load::Shared;
use crate::{Caller, Facts, Message};

mod generated {
  wasmtime::component::bindgen!({
    path: "wit",
    world: "plugin",
    imports: {
      "limentin:plugin/message.read-body": async,
      "limentin:plugin/gateway.call": async,
    },
    exports: { default: async },
  });
}

pub use generated::limentin::plugin::gateway::{Level, Outgoing};
pub use generated::limentin::plugin::types::{Body as WholeBody, Change, Next, Reply, Side, Steps};
pub use generated::limentin::plugin::{gateway, message, table, types};
pub use generated::{Plugin as Bindings, PluginPre};

/// The longest line of a plugin in the log, in bytes.
const LONGEST_LINE: usize = 4096;
/// Of WebAssembly, for functions. No plugin comes near.
const MOST_ELEMENTS: usize = 100_000;

/// Those that say how the bytes of a message travel. A wrong one would let somebody hide a request
/// in another one, or break a connection.
const NOT_FOR_PLUGINS: [HeaderName; 8] = [
  header::CONNECTION,
  header::CONTENT_LENGTH,
  header::TRAILER,
  header::TRANSFER_ENCODING,
  header::UPGRADE,
  HeaderName::from_static("keep-alive"),
  HeaderName::from_static("proxy-connection"),
  HeaderName::from_static("http2-settings"),
];

/// Everything that one copy of a plugin can reach.
pub struct State {
  pub shared: Arc<Shared>,
  pub wasi: WasiCtx,
  pub resources: ResourceTable,
  pub memory: Memory,
  pub message: Option<Message>,
  pub facts: Facts,
  pub caller: Option<Arc<dyn Caller>>,
  /// How often the clock ticked while the current step was computing.
  pub ticks: u32,
}

impl WasiView for State {
  fn ctx(&mut self) -> WasiCtxView<'_> {
    WasiCtxView {
      ctx: &mut self.wasi,
      table: &mut self.resources,
    }
  }
}

/// Counts the memory of a copy, whatever it consists of.
pub struct Memory {
  pub most: usize,
  pub used: usize,
}

impl ResourceLimiter for Memory {
  fn memory_growing(
    &mut self,
    current: usize,
    desired: usize,
    _: Option<usize>,
  ) -> wasmtime::Result<bool> {
    let used = self.used.saturating_add(desired.saturating_sub(current));
    let fits = used <= self.most;
    if fits {
      self.used = used;
    }
    Ok(fits)
  }

  fn table_growing(&mut self, _: usize, to: usize, _: Option<usize>) -> wasmtime::Result<bool> {
    Ok(to <= MOST_ELEMENTS)
  }
}

/// What a plugin writes to its error output, such as the reason of a panic.
#[derive(Clone)]
pub struct Errors(pub Arc<Shared>);

impl IsTerminal for Errors {
  fn is_terminal(&self) -> bool {
    false
  }
}

impl StdoutStream for Errors {
  fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> {
    Box::new(tokio::io::sink())
  }

  fn p2_stream(&self) -> Box<dyn OutputStream> {
    Box::new(self.clone())
  }
}

impl OutputStream for Errors {
  fn write(&mut self, bytes: Bytes) -> Result<(), StreamError> {
    let text = String::from_utf8_lossy(&bytes);
    let text = text.trim();
    if !text.is_empty() {
      self.0.say(limentin_base::Level::Notice, text);
    }
    Ok(())
  }

  fn flush(&mut self) -> Result<(), StreamError> {
    Ok(())
  }

  fn check_write(&mut self) -> Result<usize, StreamError> {
    Ok(LONGEST_LINE)
  }
}

impl Pollable for Errors {
  fn ready<'a: 'b, 'b>(&'a mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'b>> {
    Box::pin(ready(()))
  }
}

pub fn to_headers(headers: &HeaderMap) -> types::Headers {
  headers
    .iter()
    .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
    .collect()
}

pub fn from_headers(headers: types::Headers) -> Result<HeaderMap, String> {
  let mut map = HeaderMap::new();
  for (name, value) in headers {
    // An answer that a plugin passes on has some of them, and the gateway writes its own.
    let is_ours = |ours: &HeaderName| ours.as_str().eq_ignore_ascii_case(&name);
    if NOT_FOR_PLUGINS.iter().any(is_ours) {
      continue;
    }
    let (name, value) = header(&name, &value)?;
    let done = map.try_append(name, value);
    done.map_err(|error| error.to_string())?;
  }
  Ok(map)
}

fn header(name: &str, value: &[u8]) -> Result<(HeaderName, HeaderValue), String> {
  let parsed: HeaderName = name
    .parse()
    .map_err(|_| format!("{name:?} can't be the name of a header"))?;
  let is_wish = parsed == header::TE && value == b"trailers";
  if NOT_FOR_PLUGINS.contains(&parsed) || (parsed == header::TE && !is_wish) {
    return Err(format!("{parsed} is not for plugins"));
  }
  let value = HeaderValue::from_bytes(value)
    .map_err(|_| format!("header {parsed} would have a value that it can't have"))?;
  Ok((parsed, value))
}

pub fn from_reply(reply: Reply) -> Result<Response<Bytes>, String> {
  let status = status(reply.status)?;
  let mut response = Response::new(Bytes::from(reply.body));
  *response.status_mut() = status;
  *response.headers_mut() = from_headers(reply.headers)?;
  Ok(response)
}

pub fn status(code: u16) -> Result<StatusCode, String> {
  let status = StatusCode::from_u16(code).ok();
  status
    .filter(|status| (200..=599).contains(&status.as_u16()))
    .ok_or_else(|| format!("{code} is not a status from 200 to 599"))
}

fn nothing_here() -> String {
  "there is no message in this step".to_owned()
}

impl types::Host for State {}

impl message::Host for State {
  fn method(&mut self) -> String {
    let message = self.message.as_ref();
    message.map_or_else(String::new, |message| message.method.to_string())
  }

  fn set_method(&mut self, method: String) -> Result<(), String> {
    let message = self.message.as_mut().ok_or_else(nothing_here)?;
    if message.status.is_some() {
      return Err("the request is gone already".to_owned());
    }
    let method = Method::from_bytes(method.as_bytes());
    let method = method.ok().filter(|method| *method != Method::CONNECT);
    message.method = method.ok_or("there is no such method")?;
    Ok(())
  }

  fn path(&mut self) -> String {
    let message = self.message.as_ref();
    message.map_or_else(String::new, |message| message.path.clone())
  }

  fn set_path(&mut self, path: String) -> Result<(), String> {
    let message = self.message.as_mut().ok_or_else(nothing_here)?;
    if message.status.is_some() {
      return Err("the request is gone already".to_owned());
    }
    let is_good = |byte: u8| byte.is_ascii_graphic() && byte != b'#';
    if !path.starts_with('/') || !path.bytes().all(is_good) {
      return Err(format!("{path:?} is not a path"));
    }
    message.path = path;
    Ok(())
  }

  fn status(&mut self) -> u16 {
    let status = self.message.as_ref().and_then(|message| message.status);
    status.map_or(0, |status| status.as_u16())
  }

  fn set_status(&mut self, code: u16) -> Result<(), String> {
    let new = status(code)?;
    let message = self.message.as_mut().ok_or_else(nothing_here)?;
    let status = message.status.as_mut();
    *status.ok_or("a request has no status")? = new;
    Ok(())
  }

  fn header(&mut self, name: String) -> Option<Vec<u8>> {
    let value = self.message.as_ref()?.headers.get(name)?;
    Some(value.as_bytes().to_vec())
  }

  fn all_headers(&mut self) -> types::Headers {
    let message = self.message.as_ref();
    message.map_or_else(Vec::new, |message| to_headers(&message.headers))
  }

  fn set_header(&mut self, name: String, value: Vec<u8>) -> Result<(), String> {
    let (name, value) = header(&name, &value)?;
    let message = self.message.as_mut().ok_or_else(nothing_here)?;
    let done = message.headers.try_insert(name, value);
    done.map(drop).map_err(|error| error.to_string())
  }

  fn add_header(&mut self, name: String, value: Vec<u8>) -> Result<(), String> {
    let (name, value) = header(&name, &value)?;
    let message = self.message.as_mut().ok_or_else(nothing_here)?;
    let done = message.headers.try_append(name, value);
    done.map(drop).map_err(|error| error.to_string())
  }

  fn remove_header(&mut self, name: String) {
    if let Some(message) = &mut self.message
      && let Ok(name) = name.parse::<HeaderName>()
      && !NOT_FOR_PLUGINS.contains(&name)
    {
      message.headers.remove(name);
    }
  }

  async fn read_body(&mut self, most: u32) -> Result<WholeBody, String> {
    let most = usize::try_from(most).unwrap_or(usize::MAX);
    let most = most.min(self.memory.most);
    let message = self.message.as_mut().ok_or_else(nothing_here)?;
    let (bytes, trailers) = read_whole(&mut message.body, most).await?;
    Ok(WholeBody {
      bytes: bytes.to_vec(),
      trailers: to_headers(&trailers),
    })
  }

  fn set_body(&mut self, body: WholeBody) {
    if let Some(message) = &mut self.message {
      // A trailer that can't be one is no reason to lose the body.
      let trailers = from_headers(body.trailers).unwrap_or_default();
      message.body = whole(body.bytes.into(), trailers);
      message.has_new_body = true;
    }
  }

  fn choose_pool(&mut self, name: String) -> Result<(), String> {
    let pool = self.shared.pool(&name)?.clone();
    let message = self.message.as_mut().ok_or_else(nothing_here)?;
    if message.status.is_some() {
      return Err("the request is gone already".to_owned());
    }
    message.pool = Some(pool);
    Ok(())
  }
}

impl gateway::Host for State {
  fn log(&mut self, level: Level, text: String) {
    // The usual error output doesn't show the level.
    let (level, text) = match level {
      Level::Info => (limentin_base::Level::Notice, text),
      Level::Warning => (limentin_base::Level::Warning, format!("warning: {text}")),
      Level::Error => (limentin_base::Level::Error, format!("error: {text}")),
    };
    self.shared.say(level, &text);
  }

  fn fact(&mut self, name: String) -> Option<String> {
    let mut facts = self.facts.iter();
    let (_, value) = facts.find(|(fact, _)| *fact == name)?;
    (!value.is_empty()).then(|| value.clone())
  }

  fn file(&mut self, name: String) -> Option<Vec<u8>> {
    self.shared.files.get(&name).map(|content| content.to_vec())
  }

  fn count(&mut self, name: String, more: u64) {
    self.shared.lasting.count(&name, more);
  }

  async fn call(&mut self, pool: String, request: Outgoing) -> Result<Reply, String> {
    let pool: Name = self.shared.pool(&pool)?.clone();
    let caller = self
      .caller
      .clone()
      .ok_or("a plugin can't call anybody while it starts")?;
    if !request.path.starts_with('/') {
      return Err(format!("{:?} is not a path", request.path));
    }
    let mut call = Request::builder()
      .method(request.method.as_str())
      .uri(request.path)
      .body(Bytes::from(request.body))
      .map_err(|error| error.to_string())?;
    *call.headers_mut() = from_headers(request.headers)?;
    self.shared.lasting.calls.fetch_add(1, Ordering::Relaxed);
    let answer = caller.call(&pool, call, self.memory.most).await?;
    Ok(Reply {
      status: answer.status().as_u16(),
      headers: to_headers(answer.headers()),
      body: answer.into_body().into(),
    })
  }
}

impl table::Host for State {
  fn get(&mut self, key: String) -> Option<Vec<u8>> {
    self.shared.lasting.table.get(&key, Instant::now())
  }

  fn set(&mut self, key: String, value: Vec<u8>, milliseconds: u32) -> Result<(), String> {
    let (table, most) = (&self.shared.lasting.table, self.shared.table_entries);
    table.set(&key, value, milliseconds, Instant::now(), most)
  }

  fn add(&mut self, key: String, more: i64, milliseconds: u32) -> Result<i64, String> {
    let (table, most) = (&self.shared.lasting.table, self.shared.table_entries);
    table.add(&key, more, milliseconds, Instant::now(), most)
  }

  fn remove(&mut self, key: String) {
    self.shared.lasting.table.remove(&key);
  }
}

/// Cuts a line of a plugin to a length that the log can take.
pub fn shorten(text: &str) -> &str {
  if text.len() <= LONGEST_LINE {
    return text;
  }
  text
    .get(..text.floor_char_boundary(LONGEST_LINE))
    .unwrap_or_default()
}

pub fn explain(error: &Error) -> String {
  // The chain has the reason at its end, after a list of functions that only its author knows.
  error.root_cause().to_string()
}
