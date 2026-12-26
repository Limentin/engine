use std::sync::{Arc, LazyLock};

use http::uri::PathAndQuery;
use http::{HeaderValue, Method, StatusCode, header};
use http_body_util::BodyExt;
use limentin_base::QuietLog;
use limentin_config::Files;
use limentin_files::{Found, Question};
use limentin_http::choose_coding;

use crate::reply::{Failure, Reply};
use crate::visit::Visit;

static UNREADABLE: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);

impl Visit<'_> {
  /// Answers with a file. `None` if a pool has to answer, because there is none.
  pub async fn serve(
    &mut self,
    files: &Arc<Files>,
    path: &PathAndQuery,
    has_pool: bool,
    is_stripped: bool,
  ) -> Result<Option<Reply>, Failure> {
    let method = &self.known.method;
    if !matches!(*method, Method::GET | Method::HEAD) || self.way.websocket {
      if has_pool {
        return Ok(None);
      }
      let mut failure = Failure::new(StatusCode::METHOD_NOT_ALLOWED, "these are only files");
      let allow = HeaderValue::from_static("GET, HEAD");
      failure.headers.insert(header::ALLOW, allow);
      return Err(failure);
    }
    let nothing = || Failure::new(StatusCode::NOT_FOUND, "nothing is served here");
    let folder = self.snapshot.folder(&files.folder).ok_or_else(nothing)?;
    // The prefix alone is the folder without its slash.
    let is_prefix = is_stripped && path.path() == "/" && !self.known.sent_path.ends_with('/');
    let question = Question {
      method: method.clone(),
      path: if is_prefix { "" } else { path.path() }.to_owned(),
      shown_path: self.known.sent_path.clone(),
      query: path.query().map(str::to_owned),
      headers: self.parts.headers.clone(),
      choose: choose_coding,
      mark: fastrand::u64(..),
    };
    match folder.answer(Arc::clone(files), question).await {
      Found::Answer(answer) => {
        let answer = answer.map(|body| body.map_err(Into::into).boxed_unsync());
        Ok(Some(Reply::own(answer)))
      }
      Found::Nothing if has_pool => Ok(None),
      Found::Nothing => Err(nothing()),
      Found::Trouble(error) => {
        UNREADABLE.log(&error);
        let text = "the file can't be read";
        Err(Failure::new(StatusCode::INTERNAL_SERVER_ERROR, text))
      }
    }
  }
}
