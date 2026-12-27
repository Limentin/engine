use http::{Method, StatusCode};
use http_body::Body as _;
use limentin_config::Compression;
use limentin_http::{Exchange, Fitting, pack, unpack};

use crate::facts::Known;
use crate::reply::{Failure, Reply};

/// Packs an answer for a client that wants it, or unpacks one for a client that can't.
pub fn fit_to_client(
  known: &Known,
  compression: &Compression,
  reply: Reply,
) -> Result<Reply, Failure> {
  let Reply { response, .. } = &reply;
  let exchange = Exchange {
    wishes: &known.headers,
    is_secret: known.scheme == "https",
    is_head: known.method == Method::HEAD,
    status: response.status(),
    length: response.body().size_hint().upper(),
  };
  let mut reply = reply;
  let fitting = exchange.fit(compression, reply.response.headers_mut());
  let (parts, body) = reply.response.into_parts();
  let body = match fitting {
    Fitting::AsItIs | Fitting::AsThisClientLikes => Ok(body),
    Fitting::Pack(coding) => pack(body, coding, compression.levels.of(coding)),
    Fitting::Unpack(coding) => unpack(body, coding),
  };
  let body = body.map_err(|_| {
    let text = "no memory to pack the answer";
    Failure::new(StatusCode::INTERNAL_SERVER_ERROR, text)
  })?;
  reply.response = http::Response::from_parts(parts, body);
  Ok(reply)
}
