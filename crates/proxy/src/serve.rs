use std::sync::{Arc, LazyLock};

use http::uri::PathAndQuery;
use http::{HeaderValue, Method, StatusCode, header};
use http_body_util::BodyExt;
use limentin_base::QuietLog;
use limentin_config::Files;
use limentin_expression::Found as Matched;
use limentin_files::{Found, Question};
use limentin_http::choose_coding;

use crate::reply::{Failure, Reply};
use crate::visit::Visit;

static UNREADABLE: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);

/// What became of a request for a file.
pub enum Served {
  Reply(Reply),
  /// The pool of the route has to answer.
  ByPool,
  /// It goes on at another route.
  Elsewhere,
}

impl<'a> Visit<'a> {
  /// Answers with a file, if there is one.
  pub async fn serve(
    &mut self,
    files: &'a Arc<Files>,
    path: &PathAndQuery,
    has_pool: bool,
    is_stripped: bool,
  ) -> Result<Served, Failure> {
    let method = self.parts.method.clone();
    let is_reading = matches!(method, Method::GET | Method::HEAD) && !self.way.websocket;
    if !is_reading && has_pool {
      return Ok(Served::ByPool);
    }
    if !is_reading && files.otherwise.is_none() {
      return Err(only_files());
    }
    let nothing = || Failure::new(StatusCode::NOT_FOUND, "nothing is served here");
    let folder = self.snapshot.folder(&files.folder).ok_or_else(nothing)?;
    let folder = Arc::clone(folder);
    // The prefix alone is the folder without its slash.
    let is_prefix = is_stripped && path.path() == "/" && !self.known.sent_path.ends_with('/');
    let question = Question {
      method: if is_reading { method } else { Method::HEAD },
      path: if is_prefix { "" } else { path.path() }.to_owned(),
      shown_path: self.known.sent_path.clone(),
      query: path.query().map(str::to_owned),
      headers: self.parts.headers.clone(),
      choose: choose_coding,
      mark: fastrand::u64(..),
    };
    match folder.answer(Arc::clone(files), question).await {
      Found::Answer(answer) if !is_reading && answer.status().is_success() => Err(only_files()),
      Found::Answer(answer) => {
        let answer = answer.map(|body| body.map_err(Into::into).boxed_unsync());
        Ok(Served::Reply(Reply::own(answer)))
      }
      Found::Nothing | Found::Script(_) if has_pool => Ok(Served::ByPool),
      Found::Script(name) => {
        let folder = self.known.path.trim_end_matches('/');
        self.known.path = format!("{folder}/{name}");
        self.is_rewritten = true;
        Ok(Served::Elsewhere)
      }
      Found::Nothing => {
        let to = files.otherwise.as_ref().ok_or_else(nothing)?;
        self.go_to(to, &Matched::default())?;
        Ok(Served::Elsewhere)
      }
      Found::Trouble(error) => {
        UNREADABLE.log(&error);
        let text = "the file can't be read";
        Err(Failure::new(StatusCode::INTERNAL_SERVER_ERROR, text))
      }
    }
  }
}

fn only_files() -> Failure {
  let mut failure = Failure::new(StatusCode::METHOD_NOT_ALLOWED, "these are only files");
  let allow = HeaderValue::from_static("GET, HEAD");
  failure.headers.insert(header::ALLOW, allow);
  failure
}
