//! What to do with a request to a model, before anything is sent.

use std::sync::{Arc, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use limentin_ai::{Api, Blocks, Object, Speaks, estimate};
use limentin_config::{Model, Pattern, Share, Target};
use limentin_expression::{Facts, Found};
use limentin_http::{Body, full};
use limentin_limits::key_of;
use serde_json::{Value, json};

use crate::Service;
use crate::account::{Account, Report};

/// Of an estimate, because pictures are long texts and few tokens.
const MOST_EXPECTED: u64 = 100_000;
/// Of a model. It gets into the logs, whatever a client writes there.
const LONGEST_NAME: usize = 256;

/// A request of a client.
pub struct Asked<'a> {
  pub method: &'a Method,
  pub path: &'a str,
  pub query: Option<&'a str>,
  pub headers: &'a HeaderMap,
  pub body: Bytes,
}

/// A request that somebody will answer.
pub struct Plan {
  pub(crate) api: Api,
  pub(crate) object: Object,
  /// What the client asked for, and what the config calls it.
  pub(crate) model: String,
  pub(crate) label: String,
  pub(crate) query: Option<String>,
  pub(crate) headers: HeaderMap,
  pub(crate) wants_stream: bool,
  pub(crate) wants_usage: bool,
  /// In the order in which they are asked.
  pub(crate) targets: Vec<Target>,
  pub(crate) blocks: Option<Blocks>,
  pub(crate) account: Account,
}

pub fn answer(status: StatusCode, body: impl Into<Bytes>) -> Response<Body> {
  let mut response = Response::new(full(body));
  *response.status_mut() = status;
  let kind = HeaderValue::from_static("application/json");
  response.headers_mut().insert(header::CONTENT_TYPE, kind);
  response
}

pub fn refuse(api: Api, status: StatusCode, message: &str) -> Response<Body> {
  answer(status, api.refuse(status.as_u16(), message))
}

pub fn text_of(name: &Pattern) -> String {
  match name {
    Pattern::Exact(name) => name.clone(),
    Pattern::Start(start) => format!("{start}*"),
  }
}

/// Those of `to` first, one by its share and then the others. `roll` is below [`Share::ALL`].
fn order(model: &Model, mut roll: u32) -> Vec<&Target> {
  let mut to: Vec<&Target> = model.to.iter().collect();
  let first = to.iter().position(|target| {
    let is_it = roll < target.share.0;
    roll = roll.saturating_sub(target.share.0);
    is_it
  });
  let first = to.remove(first.unwrap_or(0));
  let mut rest = to;
  rest.sort_by_key(|target| std::cmp::Reverse(target.share));
  std::iter::once(first)
    .chain(rest)
    .chain(&model.otherwise)
    .collect()
}

/// Whether a provider can answer this, maybe in other words.
fn can_answer(api: Api, target: &Target) -> bool {
  let speaks = if target.provider.speaks_anthropic {
    Speaks::Anthropic
  } else {
    Speaks::OpenAi
  };
  api.speaks() == speaks || api == Api::Chat
}

impl Service {
  /// Reads a request and finds out who can answer it. The report is for the logs, whatever comes
  /// of it.
  ///
  /// # Errors
  /// With the answer, if nobody has to be asked for it.
  pub fn plan(
    self: &Arc<Self>,
    asked: Asked<'_>,
    facts: &impl Facts,
  ) -> (Arc<Report>, Result<Box<Plan>, Response<Body>>) {
    let report = Arc::new(Report::default());
    let plan = self.make(asked, facts, &report);
    (report, plan.map(Box::new))
  }

  fn make(
    self: &Arc<Self>,
    asked: Asked<'_>,
    facts: &impl Facts,
    report: &Arc<Report>,
  ) -> Result<Plan, Response<Body>> {
    let api = Api::of(asked.path).ok_or_else(|| {
      let text = "there is no such thing here. Chats are at /chat/completions or /messages";
      refuse(Api::Chat, StatusCode::NOT_FOUND, text)
    })?;
    if api == Api::Models {
      return Err(self.list(asked.headers, facts));
    }
    if asked.method != Method::POST {
      let mut response = refuse(api, StatusCode::METHOD_NOT_ALLOWED, "this needs a POST");
      let post = HeaderValue::from_static("POST");
      response.headers_mut().insert(header::ALLOW, post);
      return Err(response);
    }
    let bad = |text: &str| refuse(api, StatusCode::BAD_REQUEST, text);
    if asked.headers.contains_key(header::CONTENT_ENCODING) {
      return Err(bad("a packed body can't be read here"));
    }
    let object = Object::parse(&asked.body).map_err(|error| bad(&error))?;
    let name: String = object
      .get("model")
      .ok_or_else(|| bad("model is missing, or is no text"))?;
    if name.len() > LONGEST_NAME {
      return Err(bad("the name of the model is too long"));
    }
    report.asked_for(&name);
    let model = self.find(&name, facts).ok_or_else(|| {
      let text = format!("there is no model {name:?} for you here");
      refuse(api, StatusCode::NOT_FOUND, &text)
    })?;
    let roll = fastrand::u32(..Share::ALL.0);
    let targets: Vec<Target> = order(model, roll)
      .into_iter()
      .filter(|target| can_answer(api, target))
      .cloned()
      .collect();
    if targets.is_empty() {
      let text = format!("the model {name:?} doesn't answer here, ask it at /chat/completions");
      return Err(bad(&text));
    }
    let wants_stream = object.get("stream") == Some(true);
    let options: Option<Value> = object.get("stream_options");
    let wants_usage =
      options.is_some_and(|options| options.get("include_usage") == Some(&true.into()));
    let expected = estimate(asked.body.len()).min(MOST_EXPECTED);
    let counts = api != Api::CountTokens;
    let mut account = Account::new(Arc::clone(self), Arc::clone(report), expected, counts);
    if counts {
      self.enter(api, &mut account, &targets, facts)?;
    }
    Ok(Plan {
      blocks: self.blocks(&object, &targets),
      api,
      object,
      label: model.names.first().map(text_of).unwrap_or_default(),
      model: name,
      query: asked.query.map(str::to_owned),
      headers: asked.headers.clone(),
      wants_stream,
      wants_usage,
      targets,
      account,
    })
  }

  fn find(&self, name: &str, facts: &impl Facts) -> Option<&Model> {
    let mut models = self.config.models.iter();
    models.find(|model| {
      model.names.iter().any(|own| own.fits(name)) && is_for(model.when.as_ref(), facts)
    })
  }

  /// Takes a place in every budget that this is for.
  fn enter(
    &self,
    api: Api,
    account: &mut Account,
    targets: &[Target],
    facts: &impl Facts,
  ) -> Result<(), Response<Body>> {
    let price = targets.first().and_then(|target| target.price);
    #[expect(
      clippy::cast_precision_loss,
      clippy::cast_possible_truncation,
      clippy::cast_sign_loss,
      reason = "it is only an estimate, of a small number"
    )]
    let cost = price.map_or(0, |price| (account.expected as f64 * price.input) as u64);
    for budget in &self.config.budgets {
      if !is_for(budget.when.as_ref(), facts) {
        continue;
      }
      let key = key_of(&budget.by, facts);
      let expected = match budget.most {
        limentin_config::Most::Tokens(_) => account.expected,
        limentin_config::Most::Cost(_) => cost,
      };
      let budgets = &self.kept.budgets;
      match budgets.enter(budget, key, expected, SystemTime::now()) {
        Ok(place) => account.places.push(place),
        Err(over) => {
          let mut counts = self
            .kept
            .over
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
          *counts.entry(over.budget.to_string()).or_default() += 1;
          let text = format!(
            "the budget {} is used up, and there is a new one in {} seconds",
            over.budget, over.seconds
          );
          let mut response = refuse(api, StatusCode::TOO_MANY_REQUESTS, &text);
          let seconds = HeaderValue::from(over.seconds);
          response.headers_mut().insert(header::RETRY_AFTER, seconds);
          return Err(response);
        }
      }
    }
    Ok(())
  }

  /// What a model reads, in its order, for servers that may have read a part of it already.
  fn blocks(&self, object: &Object, targets: &[Target]) -> Option<Blocks> {
    let mut targets = targets.iter();
    let stations = targets.find_map(|target| self.stations.get(&target.provider.name))?;
    let parts = [
      "tools",
      "system",
      "instructions",
      "messages",
      "prompt",
      "input",
    ];
    Some(stations.blocks(parts.iter().filter_map(|name| object.raw(name))))
  }

  /// The models that somebody can ask for, in the words of the API that the client knows.
  fn list(&self, headers: &HeaderMap, facts: &impl Facts) -> Response<Body> {
    let models = self.config.models.iter();
    let models = models.filter(|model| is_for(model.when.as_ref(), facts));
    let mut names: Vec<&String> = Vec::new();
    for name in models.flat_map(|model| &model.names) {
      if let Pattern::Exact(name) = name
        && !names.contains(&name)
      {
        names.push(name);
      }
    }
    let list = if headers.contains_key("anthropic-version") {
      let one = |name: &&String| {
        json!({
          "type": "model",
          "id": name,
          "display_name": name,
          "created_at": "1970-01-01T00:00:00Z",
        })
      };
      json!({
        "data": names.iter().map(one).collect::<Vec<_>>(),
        "has_more": false,
        "first_id": names.first(),
        "last_id": names.last(),
      })
    } else {
      let owner = self.config.name.as_str();
      let one =
        |name: &&String| json!({ "id": name, "object": "model", "created": 0, "owned_by": owner });
      json!({ "object": "list", "data": names.iter().map(one).collect::<Vec<_>>() })
    };
    answer(StatusCode::OK, list.to_string())
  }
}

pub fn is_for(when: Option<&limentin_config::Condition>, facts: &impl Facts) -> bool {
  when.is_none_or(|when| when.holds(facts, &mut Found::default()))
}

/// In seconds since 1970.
pub fn now() -> u64 {
  let now = SystemTime::now().duration_since(UNIX_EPOCH);
  now.unwrap_or_default().as_secs()
}
