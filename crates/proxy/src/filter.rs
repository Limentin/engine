//! Attacks and bots: where the rules `filter` and `bots` meet the crate `waf`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use http::uri::PathAndQuery;
use http::{HeaderValue, Method, Response, StatusCode, header};
use limentin_base::{Name, Utc};
use limentin_config::{FilterMode, Longer};
use limentin_http::{full, limit_idle, read_ahead};
use limentin_waf::{Check, Counts, Filter, Finding, Head, Part, Verdict, Visitor};
use serde_json::{Value, json};
use tokio::task::spawn_blocking;
use tokio::time::timeout;

use crate::facts::Known;
use crate::reply::{Failure, Reply};
use crate::visit::Visit;

/// A longer request goes to a thread for such work, so that it doesn't keep others waiting.
const SHORT: usize = 4096;

/// What a filter thinks of a request, for rules and logs.
pub struct Filtered {
  pub verdict: Verdict,
  pub score: u32,
  /// Their numbers, with commas in between.
  pub rules: String,
}

/// A request that a filter let through, until its answer is there too.
pub struct Checked<'a> {
  name: &'a Name,
  part: Part<Filter>,
  check: Check,
}

fn head<'a>(known: &'a Known, uri: &'a str) -> Head<'a> {
  Head {
    client: SocketAddr::new(known.client, known.ends.client.port()),
    // WebSockets and sessions have a method of their own in HTTP/2 and HTTP/3.
    method: match &known.method {
      &Method::CONNECT => "GET",
      other => other.as_str(),
    },
    version: known.version,
    uri,
    path: &known.sent_path,
    host: &known.host,
    headers: &known.headers,
  }
}

/// What a filter says about a request that nobody sent.
pub fn imagine(known: &Known, uri: &str, filter: &Filter, mode: FilterMode) -> Check {
  filter.check(&head(known, uri), Some(&[]), mode)
}

/// For the log of a filter, and for one person who looks.
fn line(known: &Known, checked: &Checked) -> Value {
  let check = &checked.check;
  json!({
    "time": Utc::now().stamp(),
    "id": known.request_id(),
    "filter": checked.name.as_str(),
    "result": check.verdict().name(),
    // Of a filter that only watches.
    "would_refuse": check.status.is_some(),
    "score": check.score,
    "client": known.client.to_string(),
    "virtual_server": known.virtual_server.as_ref().map(Name::as_str),
    "route": known.route,
    "method": known.method.as_str(),
    "host": known.host,
    "path": known.sent_path,
    "findings": check.findings,
  })
}

impl<'a> Visit<'a> {
  /// Looks for attacks before the backend gets the request, if a rule wants that.
  pub async fn filter_request(&mut self, is_grpc: bool) -> Result<(), Failure> {
    let Some((name, mode)) = self.filter else {
      return Ok(());
    };
    let Some(part) = self.snapshot.waf.filters.get(name) else {
      return Ok(());
    };
    let config = part.it.config();
    let mode = mode.unwrap_or(config.mode);
    let body = if is_grpc {
      // Its messages come one by one, and none of them is a text that rules can read.
      None
    } else {
      let body = self.read_ahead(config.most_body).await?;
      if body.is_none() && config.longer == Longer::Refuse && mode == FilterMode::Block {
        Counts::add(&part.counts.refused);
        self.note(Verdict::Refused, 0, &[]);
        let text = "the body is longer than what the filter can read";
        return Err(Failure::new(StatusCode::PAYLOAD_TOO_LARGE, text));
      }
      body
    };
    if config.answers.is_some() {
      // Nobody can look into a packed answer. The gateway packs it later.
      self.parts.headers.remove(header::ACCEPT_ENCODING);
    }
    let Some(check) = self.ask_filter(part, body, mode).await else {
      Counts::add(&part.counts.late);
      if mode == FilterMode::Watch {
        self.note(Verdict::Unread, 0, &[]);
        return Ok(());
      }
      let text = "the filter has too much to do";
      return Err(Failure::new(StatusCode::SERVICE_UNAVAILABLE, text));
    };
    let is_wanted = config.answers.is_some();
    let checked = Checked {
      name,
      part: part.clone(),
      check,
    };
    let refused = self.report(&checked);
    if let Some(status) = refused {
      let text = format!(
        "the filter refuses this, ask about {}",
        self.known.request_id()
      );
      return Err(Failure::new(status, text));
    }
    self.checked = is_wanted.then(|| Box::new(checked));
    Ok(())
  }

  /// `None` if it takes too long.
  async fn ask_filter(
    &mut self,
    part: &Part<Filter>,
    body: Option<Bytes>,
    mode: FilterMode,
  ) -> Option<Check> {
    let known = &self.known;
    let uri = self.parts.uri.path_and_query();
    let uri = uri.map_or("/", PathAndQuery::as_str);
    let length = uri.len() + body.as_ref().map_or(0, Bytes::len);
    if length <= SHORT {
      return Some(part.it.check(&head(known, uri), body.as_deref(), mode));
    }
    let head = head(known, uri);
    let (client, version) = (head.client, head.version);
    let (method, uri) = (head.method.to_owned(), uri.to_owned());
    let (path, host) = (head.path.to_owned(), head.host.to_owned());
    let headers = head.headers.clone();
    let filter = Arc::clone(&part.it);
    let places = Arc::clone(&self.snapshot.filtering);
    let work = async move {
      let place = places.acquire_owned().await.ok()?;
      let work = move || {
        let head = Head {
          client,
          method: &method,
          version,
          uri: &uri,
          path: &path,
          host: &host,
          headers: &headers,
        };
        let check = filter.check(&head, body.as_deref(), mode);
        // Also when nobody waits any more, the work takes a place until its end.
        drop(place);
        check
      };
      spawn_blocking(work).await.ok()
    };
    timeout(part.it.config().wait, work).await.ok().flatten()
  }

  fn note(&mut self, verdict: Verdict, score: u32, findings: &[Finding]) {
    let mut rules: Vec<&str> = findings.iter().map(|one| one.rule.as_str()).collect();
    rules.dedup();
    self.known.filtered = Some(Filtered {
      verdict,
      score,
      rules: rules.join(","),
    });
  }

  /// Tells everybody what the filter found. Returns the status if the request ends here.
  fn report(&mut self, checked: &Checked) -> Option<StatusCode> {
    let check = &checked.check;
    let verdict = check.verdict();
    self.note(verdict, check.score, &check.findings);
    let counts = &checked.part.counts;
    counts.note(check, &self.known.sent_path, self.known.client);
    if !check.findings.is_empty() {
      let logs = &self.snapshot.observer.logs;
      logs.found(checked.name, || line(&self.known, checked).to_string());
    }
    let status = check.status.filter(|_| verdict == Verdict::Refused);
    status.map(|status| StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN))
  }

  /// Looks for errors and data that leak out with an answer, if a filter wants that.
  pub async fn filter_answer(&mut self, reply: Reply) -> Result<Reply, Failure> {
    let Some(mut checked) = self.checked.take().filter(|_| !reply.switched) else {
      return Ok(reply);
    };
    let headers = reply.response.headers();
    let kind = headers.get(header::CONTENT_TYPE);
    let kind = kind.and_then(|kind| kind.to_str().ok()).unwrap_or_default();
    let kind = kind.split(';').next().unwrap_or_default().trim();
    let is_text = matches!(
      kind,
      "text/html" | "text/plain" | "text/xml" | "application/json" | "application/xml"
    );
    let is_packed = headers.contains_key(header::CONTENT_ENCODING);
    let Some(most) = checked.part.it.config().answers.map(|one| one.most_body) else {
      return Ok(reply);
    };
    // Of the others, the rules see the status and the headers.
    let most = if is_text && !is_packed && self.known.method != Method::HEAD {
      most
    } else {
      0
    };
    let (parts, mut body) = reply.response.into_parts();
    let mut start = Bytes::new();
    if most > 0 {
      let ahead = read_ahead(limit_idle(body, self.way.idle), most).await;
      let broke_off = |_| Failure::new(StatusCode::BAD_GATEWAY, "the answer broke off");
      let ahead = ahead.map_err(broke_off)?;
      (start, body) = (ahead.start, ahead.body);
    }
    let (status, headers) = (parts.status.as_u16(), parts.headers.clone());
    let before = checked.check.findings.len();
    let filter = Arc::clone(&checked.part.it);
    let mut check = checked.check;
    let place = Arc::clone(&self.snapshot.filtering).acquire_owned().await;
    let work = move || {
      let start = start.get(..most).unwrap_or(&start);
      filter.check_answer(&mut check, (status, &headers), start);
      drop(place);
      check
    };
    // An answer that broke the filter may be what it looks for.
    let check = spawn_blocking(work).await;
    checked.check = check.map_err(|_| held_back())?;
    if checked.check.findings.len() > before && self.report(&checked).is_some() {
      return Err(held_back());
    }
    Ok(Reply {
      response: Response::from_parts(parts, body),
      ..reply
    })
  }

  /// Lets people in, and the bots that are welcome.
  pub fn look_at_visitor(&mut self, name: &Name) -> Result<Option<Reply>, Failure> {
    let Some(part) = self.snapshot.waf.bots.get(name) else {
      return Ok(None);
    };
    let (bots, known) = (&part.it, &mut self.known);
    let header = |name| {
      known
        .headers
        .get(name)
        .and_then(|value| value.to_str().ok())
    };
    let agent = header(header::USER_AGENT).unwrap_or_default();
    let cookie = bots.challenge().and_then(|one| known.cookie(&one.cookie));
    let now = SystemTime::now();
    let visitor = bots.look(agent, known.client, cookie.as_deref(), now);
    part.counts.note_visitor(&visitor);
    match visitor {
      Visitor::Passed => Ok(None),
      Visitor::Known(bot) => {
        known.bot = Some(bot.to_owned());
        Ok(None)
      }
      Visitor::Pretends(bot) => {
        let text = format!("{bot} doesn't come from there");
        Err(Failure::new(StatusCode::FORBIDDEN, text))
      }
      Visitor::Unproven => {
        let wants_page = known.method == Method::GET
          && header(header::ACCEPT).is_some_and(|accept| accept.contains("text/html"));
        let page = bots.page(known.client, now, known.scheme == "https");
        let Some(page) = page.filter(|_| wants_page) else {
          let text = "a browser has to load a page here first";
          return Err(Failure::new(StatusCode::FORBIDDEN, text));
        };
        let mut response = Response::new(full(page));
        *response.status_mut() = StatusCode::FORBIDDEN;
        for (name, value) in [
          (header::CONTENT_TYPE, "text/html; charset=utf-8"),
          (header::CACHE_CONTROL, "no-store"),
        ] {
          let headers = response.headers_mut();
          headers.insert(name, HeaderValue::from_static(value));
        }
        Ok(Some(Reply::own(response)))
      }
    }
  }
}

fn held_back() -> Failure {
  let text = "the filter holds back the answer";
  Failure::new(StatusCode::BAD_GATEWAY, text)
}
