//! Where a request meets the cache: after the rules about it, and before those about the answer.

use std::sync::{Arc, LazyLock};

use http::request::Parts;
use http::uri::{Authority, PathAndQuery};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use http_body::Body as _;
use limentin_base::{Name, QuietLog};
use limentin_cache::{Answer, Cache, Fetched, How, Purge, Request, Seen, Source};
use limentin_config::Caching;
use limentin_expression::Found;
use limentin_http::{full, hold, limit_idle};
use tokio::time::timeout_at;

use crate::entry::add_credentials;
use crate::exchange::{Exchange, Way};
use crate::reply::{Failure, From, Reply};
use crate::snapshot::Snapshot;
use crate::visit::Visit;

pub type Answers = Cache<Failure>;

static GONE: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);

/// The way of one request to its pool, which others may wait for.
#[derive(Clone)]
struct Pool {
  snapshot: Arc<Snapshot>,
  pool: Name,
  parts: Arc<Parts>,
  path: PathAndQuery,
  way: Way,
  nobody: Failure,
  credentials: Option<Name>,
}

impl Source for Pool {
  type Trouble = Failure;
  /// Who answered, and the cookie that keeps the client at this server.
  type More = (From, Option<HeaderValue>);

  async fn ask(&self, headers: HeaderMap) -> Result<Fetched<Self::More>, Failure> {
    let mut parts = Parts::clone(&self.parts);
    parts.headers = headers;
    if let Some(name) = &self.credentials {
      add_credentials(&self.snapshot, name, &mut parts.headers).await?;
    }
    let way = self.way;
    let exchange = Exchange::new(
      &self.snapshot,
      &self.pool,
      &parts,
      &self.path,
      full(""),
      way,
    );
    let exchange = exchange.ok_or_else(|| self.nobody.clone())?;
    let (response, taken) = Box::pin(exchange.run(self.nobody.clone())).await?;
    if let Some(pool) = self.snapshot.pools.get(&self.pool) {
      pool.learn(&taken, response.headers());
    }
    let (from, cookie) = (From::of(&taken), taken.set_cookie.clone());
    let names = from.names.clone();
    let response = response.map(|body| hold(limit_idle(body, way.idle), taken));
    Ok(Fetched {
      response: Reply::clean(response),
      names,
      more: (from, cookie),
    })
  }
}

/// How a request is cached that goes to the backend.
pub struct Plan {
  cache: Arc<Answers>,
  rules: Arc<Caching>,
  /// What the client asked for.
  address: String,
}

impl Visit<'_> {
  /// An answer from the cache, or one that it fetched. `None` if the request has to go to the pool
  /// as it is.
  pub async fn ask_cache(
    &mut self,
    plan: &Plan,
    pool: &Name,
    path: &PathAndQuery,
    nobody: Failure,
  ) -> Result<Option<Reply>, Failure> {
    let known = &self.known;
    let is_head = known.method == Method::HEAD;
    if !(is_head || known.method == Method::GET) || !self.body.is_end_stream() {
      return Ok(None);
    }
    let rules = &plan.rules;
    let more = rules.key.iter();
    let more = more.map(|text| text.fill(known, &Found::default()).into_owned());
    // An answer for one user of the backend isn't for another. Their secret stays out of the key.
    let more = more.chain(self.credentials.map(ToString::to_string));
    let seen = Seen {
      scheme: known.scheme,
      path: &known.sent_path,
      query: known.sent_query.as_deref(),
      before: self.before.as_ref().unwrap_or(&self.parts.headers),
      pool: pool.as_str(),
      to_server: path,
      headers: &self.parts.headers,
      request_id: known.request_id(),
      more: more.collect(),
    };
    let (key, path, headers) = limentin_cache::read(&seen, rules);
    let request = Request {
      key,
      headers,
      is_head,
      rules: Arc::clone(rules),
    };
    let source = || {
      let mut parts = self.parts.clone();
      parts.method = Method::GET;
      parts.headers = HeaderMap::new();
      Pool {
        snapshot: Arc::clone(self.snapshot),
        pool: pool.clone(),
        parts: Arc::new(parts),
        path,
        way: self.way,
        nobody,
        credentials: self.credentials.cloned(),
      }
    };
    let answer = plan.cache.answer(source, request);
    let answer = match self.answer_until {
      None => answer.await,
      Some(end) => timeout_at(end, answer).await.map_err(|_| {
        let text = "the answer took longer than it may";
        Failure::new(StatusCode::GATEWAY_TIMEOUT, text)
      })?,
    };
    let (mut reply, how) = match answer {
      Answer::Yourself => return Ok(None),
      Answer::Trouble(failure) => return Err(failure),
      Answer::Nothing => {
        let text = "the cache doesn't have it";
        return Err(Failure::new(StatusCode::GATEWAY_TIMEOUT, text));
      }
      Answer::Kept {
        response,
        names,
        how,
      } => {
        let from = From {
          server: None,
          names,
        };
        (Reply::from_backend(response, from), how)
      }
      Answer::Passed(fetched) => {
        let (from, cookie) = fetched.more;
        let mut reply = Reply::from_backend(fetched.response, from);
        if let Some(cookie) = cookie {
          let headers = reply.response.headers_mut();
          headers.append(header::SET_COOKIE, cookie);
        }
        (reply, How::Pass)
      }
    };
    self.tell(plan, how, &mut reply);
    Ok(Some(reply))
  }

  /// Whether a cache may have the answer. `None` if no rule wants that.
  pub fn plan(&mut self) -> Option<Plan> {
    let rules = Arc::clone(self.caching?);
    let cache = self.snapshot.cache(&rules.cache)?;
    let known = &self.known;
    let host = self.before.as_ref()?.get(header::HOST)?.to_str().ok()?;
    let query = known.sent_query.as_deref();
    let query = query.map_or_else(String::new, |query| format!("?{query}"));
    Some(Plan {
      cache: Arc::clone(cache),
      address: format!("{}://{host}{}{query}", known.scheme, known.sent_path),
      rules,
    })
  }

  /// After an answer that came past the cache. If the request changed something, what the cache has
  /// at its address is wrong now.
  pub fn passed(&mut self, plan: &Plan, reply: &mut Reply) {
    self.tell(plan, How::Pass, reply);
    let is_safe = self.known.method.is_safe();
    let is_good = reply.status.is_success() || reply.status.is_redirection();
    if is_safe || !is_good {
      return;
    }
    let mut places = vec![plan.address.clone()];
    for name in [header::LOCATION, header::CONTENT_LOCATION] {
      let place = reply.response.headers().get(name);
      let place = place.and_then(|place| place.to_str().ok());
      places.extend(place.and_then(|place| same_host(&plan.address, place)));
    }
    for place in places {
      let rules = &plan.rules.without_query;
      let place = limentin_cache::address(&place, rules);
      plan.cache.purge(&Purge::Address(place));
    }
  }

  fn tell(&mut self, plan: &Plan, how: How, reply: &mut Reply) {
    self.known.cache = Some(how.name());
    if plan.rules.tells {
      let status = format!("{}{}", plan.rules.cache, how.status());
      match HeaderValue::from_str(&status) {
        Ok(status) => {
          reply.response.headers_mut().append("cache-status", status);
        }
        Err(_) => GONE.log("a cache has a name that can't be in a header"),
      }
    }
  }
}

/// The address that a server means with `place`, if it is on the same host.
fn same_host(address: &str, place: &str) -> Option<String> {
  let address: Uri = address.parse().ok()?;
  let host = address.authority()?;
  if place.starts_with('/') && !place.starts_with("//") {
    return Some(format!("{}://{host}{place}", address.scheme_str()?));
  }
  let other: Uri = place.parse().ok()?;
  let is_same = other.authority().map(Authority::host) == Some(host.host());
  let scheme = address.scheme_str()?;
  is_same.then(|| {
    let path = other.path_and_query().map_or("/", PathAndQuery::as_str);
    format!("{scheme}://{host}{path}")
  })
}
