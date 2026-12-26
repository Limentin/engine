use bytes::Bytes;
use serde_json::{Value, json};

/// Whose words a provider understands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Speaks {
  /// What `OpenAI` began and most model servers understand too.
  OpenAi,
  /// The Messages API of Anthropic.
  Anthropic,
}

/// What a client wants, by the end of the path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Api {
  Chat,
  Completions,
  Responses,
  Embeddings,
  Messages,
  CountTokens,
  /// Which models there are.
  Models,
}

const ALL: [(&str, Api); 7] = [
  ("/chat/completions", Api::Chat),
  ("/completions", Api::Completions),
  ("/responses", Api::Responses),
  ("/embeddings", Api::Embeddings),
  ("/messages", Api::Messages),
  ("/messages/count_tokens", Api::CountTokens),
  ("/models", Api::Models),
];

impl Api {
  #[must_use]
  pub fn of(path: &str) -> Option<Self> {
    let mut all = ALL.iter();
    all
      .find(|(end, _)| path.ends_with(end))
      .map(|(_, api)| *api)
  }

  /// Below the start of the path that the provider has.
  #[must_use]
  pub fn path(self) -> &'static str {
    let mut all = ALL.iter();
    all.find(|(_, api)| *api == self).map_or("", |(end, _)| end)
  }

  /// Who understands it as it is.
  #[must_use]
  pub fn speaks(self) -> Speaks {
    match self {
      Self::Messages | Self::CountTokens => Speaks::Anthropic,
      _ => Speaks::OpenAi,
    }
  }

  /// A refusal in the words that the programs of this API read.
  #[must_use]
  pub fn refuse(self, status: u16, message: &str) -> Bytes {
    let kind = match status {
      401 => "authentication_error",
      403 => "permission_error",
      404 => "not_found_error",
      413 => "request_too_large",
      429 => "rate_limit_error",
      400..=499 => "invalid_request_error",
      _ => "api_error",
    };
    let body: Value = match self.speaks() {
      Speaks::Anthropic => json!({
        "type": "error",
        "error": { "type": kind, "message": message },
      }),
      Speaks::OpenAi => json!({
        "error": {
          "message": message,
          "type": kind,
          "param": null,
          "code": match status {
            404 => json!("model_not_found"),
            429 => json!("rate_limit_exceeded"),
            _ => Value::Null,
          },
        },
      }),
    };
    body.to_string().into()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_end_of_the_path_says_what_is_wanted() {
    let cases = [
      ("/v1/chat/completions", Some(Api::Chat)),
      ("/v1/completions", Some(Api::Completions)),
      ("/ai/v1/messages", Some(Api::Messages)),
      ("/v1/messages/count_tokens", Some(Api::CountTokens)),
      ("/v1/models", Some(Api::Models)),
      ("/v1/messages/", None),
      ("/v1/files", None),
      ("/", None),
    ];
    for (path, expected) in cases {
      assert_eq!(Api::of(path), expected, "{path}");
    }
  }

  #[test]
  fn a_refusal_speaks_the_language_of_its_api() {
    let read = |api: Api, status| -> Value {
      serde_json::from_slice(&api.refuse(status, "no")).expect("JSON")
    };
    assert_eq!(read(Api::Chat, 404)["error"]["code"], "model_not_found");
    let other = read(Api::Messages, 429);
    assert_eq!(other["type"], "error");
    assert_eq!(other["error"]["type"], "rate_limit_error");
  }
}
