//! The config API for people and programs elsewhere. It is behind a route like everything else, so
//! TLS, who may come in, limits and logs are those of the virtual server.

use std::net::IpAddr;
use std::pin::Pin;

use bytes::Bytes;
use http::uri::PathAndQuery;
use http::{Method, Request, Response, StatusCode, Uri};
use limentin_config::Role;
use limentin_http::full;

use crate::reply::{Failure, Reply};
use crate::visit::Visit;

/// Of a body, in bytes. The longest is a config.
const LARGEST: usize = 1024 * 1024;

pub type Answering<'a> = Pin<Box<dyn Future<Output = Response<Bytes>> + Send + 'a>>;

/// The config API.
pub trait Api: Send + Sync {
  fn answer(&self, who: User, request: Request<Bytes>) -> Answering<'_>;
}

/// Somebody whom the rules of the virtual server let in.
#[derive(Clone, Debug)]
pub struct User {
  pub name: String,
  pub role: Role,
  pub client: IpAddr,
}

/// Browsers send cookies along, whichever page asks them to.
fn comes_from_another_page(visit: &Visit<'_>) -> bool {
  let from = visit.parts.headers.get("sec-fetch-site");
  let is_read = matches!(visit.parts.method, Method::GET | Method::HEAD);
  !is_read && from.is_some_and(|from| from != "same-origin" && from != "none")
}

pub async fn ask(visit: &mut Visit<'_>, path: &PathAndQuery) -> Result<Reply, Failure> {
  let name = visit.known.user.clone();
  let nobody = "the config API is only for users who have signed in";
  let name = name.ok_or_else(|| Failure::new(StatusCode::UNAUTHORIZED, nobody))?;
  let role = visit.snapshot.config.admin.users.get(&name).copied();
  let stranger = "this user has no role under [admin]";
  let role = role.ok_or_else(|| Failure::new(StatusCode::FORBIDDEN, stranger))?;
  if comes_from_another_page(visit) {
    let text = "another web page can't change anything here";
    return Err(Failure::new(StatusCode::FORBIDDEN, text));
  }
  let gateway = visit.snapshot.gateway.get();
  let gateway = gateway.and_then(std::sync::Weak::upgrade);
  let api = gateway.as_ref().and_then(|gateway| gateway.api.get());
  let closed = || Failure::new(StatusCode::NOT_FOUND, "there is no config API");
  let api = api.ok_or_else(closed)?;
  let body = visit.read_ahead(LARGEST).await?;
  let too_long = || Failure::new(StatusCode::PAYLOAD_TOO_LARGE, "the body is too long");
  let mut request = Request::new(body.ok_or_else(too_long)?);
  request.method_mut().clone_from(&visit.parts.method);
  request.headers_mut().clone_from(&visit.parts.headers);
  *request.uri_mut() = Uri::from(path.clone());
  // A config or a capture can have somebody's secrets in it.
  visit.known.is_private = true;
  let user = User {
    name,
    role,
    client: visit.known.client,
  };
  Ok(Reply::own(api.answer(user, request).await.map(full)))
}
