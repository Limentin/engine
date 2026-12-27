//! A route with `dns` answers DNS questions that come with HTTPS.

use std::net::SocketAddr;
use std::sync::{Arc, Weak};

use http::uri::PathAndQuery;
use http::{Request, StatusCode, Uri};
use limentin_base::Name;
use limentin_http::full;
use limentin_streams::{House, LARGEST_QUESTION, answer_https};

use crate::reply::{Failure, Reply};
use crate::streams::between;
use crate::visit::Visit;

pub async fn ask(
  visit: &mut Visit<'_>,
  name: &Name,
  path: &PathAndQuery,
) -> Result<Reply, Failure> {
  let gateway = visit.snapshot.gateway.get().and_then(Weak::upgrade);
  let closed = || Failure::new(StatusCode::SERVICE_UNAVAILABLE, "the gateway is closing");
  let house: Arc<dyn House> = gateway.ok_or_else(closed)?;
  let body = visit.read_ahead(LARGEST_QUESTION).await?;
  let too_long = || Failure::new(StatusCode::PAYLOAD_TOO_LARGE, "the question is too long");
  let mut request = Request::new(body.ok_or_else(too_long)?);
  request.method_mut().clone_from(&visit.parts.method);
  request.headers_mut().clone_from(&visit.parts.headers);
  *request.uri_mut() = Uri::from(path.clone());
  let ends = &visit.known.ends;
  let mut between = between(ends);
  between.client = SocketAddr::new(visit.known.client, ends.client.port());
  let answer = answer_https(&house, name, between, ends.tls.clone(), &request).await;
  let answer = answer.map_err(|(status, text)| Failure::new(status, text))?;
  Ok(Reply::own(answer.map(full)))
}
