use std::time::Duration;

use http::{Method, StatusCode, header};
use limentin_base::Name;
use limentin_config::{GoTo, Moment, Rule};
use limentin_expression::Found;
use limentin_http::full;

use crate::facts::Answered;
use crate::reply::{Failure, Reply};
use crate::visit::{Visit, drain};

/// From route to route, for one request. More is a circle.
pub const MOST_JUMPS: usize = 10;

/// What a request takes along to every route.
pub struct Start<'a> {
  pool: Option<&'a Name>,
  idle: Duration,
  for_answer: usize,
}

impl<'a> Visit<'a> {
  /// The route or the path that comes next.
  pub fn go_to(&mut self, to: &'a GoTo, found: &Found) -> Result<(), Failure> {
    match to {
      GoTo::Route(name) => self.goes_to = Some(name),
      GoTo::Path(path) => {
        self.goes_to = None;
        self.rewrite(path, found)?;
      }
    }
    Ok(())
  }

  pub fn start(&self) -> Start<'a> {
    Start {
      pool: self.pool,
      idle: self.way.idle,
      for_answer: self.for_answer.len(),
    }
  }

  /// The next route decides about the backend and the answer. All else that rules have done stays,
  /// above all what they took out of the request.
  pub fn start_over(&mut self, start: &Start<'a>) {
    self.pool = start.pool;
    self.way.idle = start.idle;
    self.for_answer.truncate(start.for_answer);
  }

  /// The answer, or nothing if a rule sends the request on to another route because of it. That
  /// happens at most once, so that a page for missing pages can be missing too.
  pub fn stays(
    &mut self,
    lists: [&'a [Rule]; 2],
    reply: Result<Reply, Failure>,
    grpc: bool,
  ) -> Option<Result<Reply, Failure>> {
    let rules = lists.into_iter().flatten();
    let rules = rules.filter(|rule| rule.moment == Moment::Answer);
    let mut jumps = rules
      .filter_map(|rule| Some((rule.when.as_ref()?, rule.jump()?)))
      .peekable();
    if self.has_gone_on || self.way.websocket || jumps.peek().is_none() {
      return Some(reply);
    }
    let reply = reply.unwrap_or_else(|failure| self.blame(failure).into_reply(grpc));
    self.known.answer = Some(Answered {
      status: reply.status,
      headers: reply.response.headers().clone(),
      server: reply.from.as_ref().and_then(|from| from.server.clone()),
    });
    let jump = jumps.find_map(|(when, to)| {
      let mut found = Found::default();
      when.holds(&self.known, &mut found).then_some((to, found))
    });
    let Some((to, found)) = jump else {
      return Some(Ok(reply));
    };
    self.has_gone_on = true;
    if self.go_to(to, &found).is_err() {
      let text = "the server sends the request to a path that can't be one";
      return Some(Err(Failure::new(StatusCode::BAD_GATEWAY, text)));
    }
    if reply.status.is_success() {
      self.extra.hand_on(reply.response.headers());
    }
    // The first one has read the body.
    self.body = full("");
    for name in [
      header::CONTENT_LENGTH,
      header::CONTENT_TYPE,
      header::CONTENT_ENCODING,
      header::EXPECT,
    ] {
      self.parts.headers.remove(name);
    }
    if self.parts.method != Method::HEAD {
      self.parts.method = Method::GET;
    }
    tokio::spawn(drain(reply.response.into_body(), self.way.idle));
    None
  }
}
