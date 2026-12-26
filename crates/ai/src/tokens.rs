use serde_json::Value;

/// What a request cost its model.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Tokens {
  /// Everything that the model read, also what it had in its cache.
  pub input: u64,
  /// The part of it that was in the cache.
  pub cached: u64,
  pub output: u64,
}

/// For a million tokens, in the currency of the config.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Price {
  pub input: f64,
  pub cached_input: f64,
  pub output: f64,
}

impl Price {
  /// In millionths of the currency.
  #[must_use]
  #[expect(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "nobody uses that many tokens, and prices aren't below zero"
  )]
  pub fn of(&self, tokens: Tokens) -> u64 {
    let fresh = tokens.input.saturating_sub(tokens.cached);
    let cost = fresh as f64 * self.input
      + tokens.cached as f64 * self.cached_input
      + tokens.output as f64 * self.output;
    cost.ceil() as u64
  }
}

/// About how many tokens a text of so many bytes has, for a request whose end nobody saw.
#[must_use]
pub fn estimate(bytes: usize) -> u64 {
  u64::try_from(bytes.div_ceil(4)).unwrap_or(u64::MAX)
}

impl Tokens {
  #[must_use]
  pub fn all(&self) -> u64 {
    self.input.saturating_add(self.output)
  }

  /// Reads what is in an answer, or in one event of it. Each number is the sum until there, so a
  /// later one takes the place of an earlier one. Returns whether there was anything.
  pub fn learn(&mut self, said: &Value) -> bool {
    // The stream of Messages has it in `message` first, the one of Responses in `response`.
    let places = [
      said.get("usage"),
      said.pointer("/message/usage"),
      said.pointer("/response/usage"),
    ];
    let Some(usage) = places.into_iter().flatten().find(|usage| usage.is_object()) else {
      return false;
    };
    let number = |path: &str| usage.pointer(path).and_then(Value::as_u64);
    // Chat and completions.
    if let Some(input) = number("/prompt_tokens") {
      self.input = input;
      self.cached = number("/prompt_tokens_details/cached_tokens").unwrap_or(0);
      self.output = number("/completion_tokens").unwrap_or(0);
      return true;
    }
    if let Some(cached) = number("/input_tokens_details/cached_tokens") {
      self.input = number("/input_tokens").unwrap_or(0);
      self.cached = cached;
      self.output = number("/output_tokens").unwrap_or(0);
      return true;
    }
    // Messages doesn't count the cache in `input_tokens`.
    if let Some(input) = number("/input_tokens") {
      let read = number("/cache_read_input_tokens").unwrap_or(0);
      let written = number("/cache_creation_input_tokens").unwrap_or(0);
      self.input = input.saturating_add(read).saturating_add(written);
      self.cached = read;
    }
    if let Some(output) = number("/output_tokens") {
      self.output = output;
    }
    true
  }
}

#[cfg(test)]
mod tests {
  use serde_json::json;

  use super::*;

  fn of(said: &[Value]) -> Tokens {
    let mut tokens = Tokens::default();
    for one in said {
      tokens.learn(one);
    }
    tokens
  }

  #[test]
  fn every_api_counts_in_its_own_words() {
    let expected = Tokens {
      input: 100,
      cached: 60,
      output: 7,
    };
    let chat = json!({"usage": {"prompt_tokens": 100, "completion_tokens": 7,
      "prompt_tokens_details": {"cached_tokens": 60}}});
    assert_eq!(of(&[json!({"usage": null}), chat]), expected);
    let responses = json!({"type": "response.completed", "response": {"usage": {
      "input_tokens": 100, "input_tokens_details": {"cached_tokens": 60}, "output_tokens": 7}}});
    assert_eq!(of(&[responses]), expected);
    let start = json!({"type": "message_start", "message": {"usage": {"input_tokens": 30,
      "cache_read_input_tokens": 60, "cache_creation_input_tokens": 10, "output_tokens": 1}}});
    let end = json!({"type": "message_delta", "usage": {"output_tokens": 7}});
    assert_eq!(of(&[start, end]), expected);
    assert_eq!(of(&[json!({"usage": "a"}), json!(3)]), Tokens::default());
  }

  #[test]
  fn what_was_in_the_cache_has_its_own_price() {
    let price = Price {
      input: 2.0,
      cached_input: 0.5,
      output: 10.0,
    };
    let tokens = Tokens {
      input: 100,
      cached: 60,
      output: 7,
    };
    assert_eq!(price.of(tokens), 80 + 30 + 70);
  }
}
