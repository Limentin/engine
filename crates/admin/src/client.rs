use std::io::{Error, ErrorKind};
use std::path::Path;

use bytes::Bytes;
use http::{Method, Request, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;

fn no_gateway(socket: &Path, error: &Error) -> String {
  let hint = match error.kind() {
    ErrorKind::PermissionDenied => "only root and the user of the gateway may, so try it with sudo",
    ErrorKind::NotFound | ErrorKind::ConnectionRefused => {
      "no gateway runs here, or its config names another socket under [admin]"
    }
    _ => return format!("{}: {error}", socket.display()),
  };
  format!("{}: {error}\n{hint}", socket.display())
}

/// Sends one request to the config API of a running gateway and returns its answer.
///
/// # Errors
/// When no gateway is there, or it refuses. The message is the reason it gives.
pub async fn call(
  socket: &Path,
  method: Method,
  path: &str,
  body: String,
) -> Result<String, String> {
  let stream = UnixStream::connect(socket)
    .await
    .map_err(|error| no_gateway(socket, &error))?;
  let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
    .await
    .map_err(|error| error.to_string())?;
  tokio::spawn(connection);
  let request = Request::builder()
    .method(method)
    .uri(path)
    .header(header::HOST, "limentin")
    .body(Full::<Bytes>::from(body))
    .map_err(|error| error.to_string())?;
  let answer = sender
    .send_request(request)
    .await
    .map_err(|error| error.to_string())?;
  let good = answer.status().is_success();
  let body = answer
    .into_body()
    .collect()
    .await
    .map_err(|error| error.to_string())?
    .to_bytes();
  let text = String::from_utf8_lossy(&body).trim_end().to_owned();
  if good {
    return Ok(text);
  }
  let reason = serde_json::from_str::<serde_json::Value>(&text)
    .ok()
    .and_then(|answer| Some(answer.get("error")?.as_str()?.to_owned()));
  Err(reason.unwrap_or(text))
}
