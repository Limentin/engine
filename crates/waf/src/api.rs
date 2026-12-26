//! Requests that follow the description of an API, and those that don't.

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Path;

use jsonschema::{Draft, PatternOptions, Registry, Validator};
use limentin_config::FilterField;
use limentin_request::decode;
use regex::Regex;
use serde_json::{Map, Value};

use crate::filter::Head;
use crate::finding::Finding;

/// The address that the file has among the schemas. Nobody else sees it.
const HERE: &str = "limentin:///api";
const LARGEST_FILE: u64 = 32 * 1024 * 1024;
/// References that lead from one to the next.
const MOST_STEPS: usize = 16;
const METHODS: [&str; 8] = [
  "get", "put", "post", "delete", "options", "head", "patch", "trace",
];
/// What a pattern of the file may try for one text.
const MOST_TRIES: usize = 100_000;

pub struct Api {
  below: String,
  only_known_paths: bool,
  /// Those without a placeholder come first.
  paths: Vec<ApiPath>,
}

struct ApiPath {
  /// As the file has it.
  text: String,
  pattern: Regex,
  names: Vec<String>,
  operations: HashMap<String, Operation>,
}

struct Operation {
  parameters: Vec<Parameter>,
  /// Without it, nobody says anything about bodies.
  body: Option<Body>,
}

struct Parameter {
  name: String,
  place: Place,
  required: bool,
  check: Option<Validator>,
  is_list: bool,
  /// Whether each item of a list has its own `name=`.
  repeats: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Place {
  Path,
  Query,
  Header,
  Cookie,
}

struct Body {
  required: bool,
  /// By type, such as `application/json` or `image/*`.
  types: Vec<(String, Option<Validator>)>,
}

/// What is wrong with a request, and the status for it.
pub type Wrong = (Finding, u16);

fn wrong(rule: &str, status: u16, reason: String, field: Option<FilterField>) -> Wrong {
  (Finding::own(rule, reason, field), status)
}

impl Api {
  /// # Errors
  /// Says what is wrong with the file.
  pub fn load(config: &limentin_config::Api) -> Result<Self, String> {
    let file = &config.file;
    let name = file.display();
    let mut document = read(file).map_err(|error| format!("{name}: {error}"))?;
    let version = document.get("openapi").and_then(Value::as_str);
    match version {
      Some(version) if version.starts_with("3.0") => modernize(&mut document, false),
      Some(version) if version.starts_with("3.") => {}
      _ => {
        return Err(format!(
          "{name}: it is no description of an API with OpenAPI 3"
        ));
      }
    }
    let paths = Reader::new(&document).and_then(|reader| reader.paths());
    Ok(Self {
      below: config.below.clone(),
      only_known_paths: config.only_known_paths,
      paths: paths.map_err(|error| format!("{name}: {error}"))?,
    })
  }

  pub fn count(&self) -> usize {
    self.paths.iter().map(|path| path.operations.len()).sum()
  }

  /// `body` is `None` if nobody read it.
  pub fn check(&self, head: &Head, body: Option<&[u8]>) -> Vec<Wrong> {
    let inside = head.path.strip_prefix(self.below.as_str());
    let inside = inside.filter(|rest| rest.starts_with('/') || rest.is_empty());
    let found = inside.and_then(|inside| {
      let inside = if inside.is_empty() { "/" } else { inside };
      let mut paths = self.paths.iter();
      paths.find_map(|path| Some((path, path.pattern.captures(inside)?)))
    });
    let Some((path, captures)) = found else {
      let reason = "The API has no such path".to_owned();
      let is_wrong = self
        .only_known_paths
        .then(|| wrong("api-path", 404, reason, None));
      return is_wrong.into_iter().collect();
    };
    let method = head.method.to_ascii_lowercase();
    let operation = path.operations.get(&method).or_else(|| {
      // Everybody who answers GET answers HEAD too.
      path.operations.get("get").filter(|_| method == "head")
    });
    let Some(operation) = operation else {
      if method == "options" {
        // Browsers ask with it whether they may use the API.
        return Vec::new();
      }
      let reason = format!("The API has no {} at {}", head.method, path.text);
      return vec![wrong("api-method", 405, reason, None)];
    };
    let mut all = Vec::new();
    for parameter in &operation.parameters {
      let values: Vec<Cow<str>> = match parameter.place {
        Place::Path => {
          let mut names = path.names.iter();
          let place = names.position(|name| *name == parameter.name);
          let value = place.and_then(|place| captures.get(place + 1));
          value
            .map(|value| value.as_str().into())
            .into_iter()
            .collect()
        }
        Place::Query => query_values(head.uri, &parameter.name),
        Place::Header => {
          let values = head.headers.get_all(&parameter.name).iter();
          values
            .map(|value| String::from_utf8_lossy(value.as_bytes()))
            .collect()
        }
        Place::Cookie => cookies(head, &parameter.name),
      };
      all.extend(parameter.check(&values));
    }
    if let Some(wanted) = &operation.body {
      all.extend(wanted.check(head, body));
    }
    all
  }
}

impl Parameter {
  fn check(&self, values: &[Cow<str>]) -> Option<Wrong> {
    let field = match self.place {
      Place::Path => None,
      Place::Query => Some(FilterField::Value(self.name.clone())),
      Place::Header => Some(FilterField::Header(self.name.to_ascii_lowercase())),
      Place::Cookie => Some(FilterField::Cookie(self.name.clone())),
    };
    let Some(first) = values.first() else {
      let reason = format!("The parameter {} is missing", self.name);
      let is_wrong = self
        .required
        .then(|| wrong("api-parameter", 400, reason, field));
      return is_wrong;
    };
    let check = self.check.as_ref()?;
    // A text says nothing about its type, so it is good if any type that it can have is good.
    let is_good = if self.is_list {
      let items: Vec<&str> = if self.repeats {
        values.iter().map(AsRef::as_ref).collect()
      } else {
        first.split(',').collect()
      };
      let as_texts = items.iter().map(|item| Value::from(*item)).collect();
      let as_values = items.iter().map(|item| guess(item)).collect();
      check.is_valid(&Value::Array(as_texts)) || check.is_valid(&Value::Array(as_values))
    } else {
      check.is_valid(&Value::from(first.as_ref())) || check.is_valid(&guess(first))
    };
    if is_good {
      return None;
    }
    let reason = format!("The parameter {} is not what the API wants", self.name);
    Some(wrong("api-parameter", 400, reason, field))
  }
}

/// `7` as a number and `true` as a truth value.
fn guess(text: &str) -> Value {
  match serde_json::from_str(text) {
    Ok(value @ (Value::Number(_) | Value::Bool(_))) => value,
    _ => Value::from(text),
  }
}

impl Body {
  fn check(&self, head: &Head, body: Option<&[u8]>) -> Option<Wrong> {
    let kind = head.headers.get(http::header::CONTENT_TYPE);
    let kind = kind.and_then(|kind| kind.to_str().ok()).unwrap_or_default();
    let kind = kind.split(';').next().unwrap_or_default().trim();
    let kind = kind.to_ascii_lowercase();
    if body.is_some_and(<[u8]>::is_empty) {
      let reason = "The API wants a body here".to_owned();
      return self.required.then(|| wrong("api-body", 400, reason, None));
    }
    let family = kind.split('/').next().unwrap_or_default();
    // The most exact one counts.
    let fits = |wanted: &str| self.types.iter().find(|(other, _)| other == wanted);
    let found = fits(&kind)
      .or_else(|| fits(&format!("{family}/*")))
      .or_else(|| fits("*/*"));
    let Some((_, check)) = found else {
      let reason = format!("The API takes no body of the type {kind:?} here");
      return Some(wrong("api-type", 415, reason, None));
    };
    let is_json = kind == "application/json" || kind.ends_with("+json");
    let check = check.as_ref().filter(|_| is_json)?;
    let Ok(value) = serde_json::from_slice::<Value>(body?) else {
      let reason = "The body is not JSON".to_owned();
      return Some(wrong("api-body", 400, reason, None));
    };
    let error = check.iter_errors(&value).next()?;
    let path = error.instance_path().to_string();
    let name = path.trim_matches('/').replace('/', ".");
    let field = Some(name).filter(|name| !name.is_empty());
    let field = field.map(|name| FilterField::Value(format!("json.{name}")));
    // Without the value itself, which may be a secret.
    let reason = format!("The body is not what the API wants: {}", error.masked());
    Some(wrong("api-body", 400, reason, field))
  }
}

fn query_values<'a>(uri: &'a str, name: &str) -> Vec<Cow<'a, str>> {
  let query = uri.split_once('?').map_or("", |(_, query)| query);
  let pairs = query.split('&').filter(|pair| !pair.is_empty());
  pairs
    .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
    .filter(|(other, _)| {
      let other = decode(other);
      // Lists often say so in their name.
      other == name || other.strip_suffix("[]") == Some(name)
    })
    .map(|(_, value)| decode(value))
    .collect()
}

fn cookies<'a>(head: &Head<'a>, name: &str) -> Vec<Cow<'a, str>> {
  let all = head.headers.get_all(http::header::COOKIE).iter();
  let pairs = all
    .filter_map(|value| value.to_str().ok())
    .flat_map(|value| value.split(';'))
    .filter_map(|pair| pair.trim().split_once('='));
  let values = pairs.filter(|(other, _)| *other == name);
  values.map(|(_, value)| value.into()).collect()
}

fn read(file: &Path) -> Result<Value, String> {
  let length = std::fs::metadata(file)
    .map_err(|error| error.to_string())?
    .len();
  if length > LARGEST_FILE {
    return Err("it is too long".to_owned());
  }
  let text = std::fs::read_to_string(file).map_err(|error| error.to_string())?;
  if file.extension().is_some_and(|end| end == "json") {
    return serde_json::from_str(&text).map_err(|error| error.to_string());
  }
  serde_saphyr::from_str(&text).map_err(|error| error.to_string())
}

/// `OpenAPI` 3.0 has a few words of its own, which later became those of everybody else.
/// `is_schema` says whether `value` is a schema and not something around it.
fn modernize(value: &mut Value, is_schema: bool) {
  match value {
    Value::Array(all) => all.iter_mut().for_each(|one| modernize(one, is_schema)),
    Value::Object(all) => {
      if is_schema {
        modernize_schema(all);
      }
      for (name, one) in all {
        match (name.as_str(), is_schema) {
          // Values, whatever they look like.
          ("example" | "examples" | "default" | "enum", _) => {}
          ("schemas", false) | ("properties", true) => {
            let schemas = one.as_object_mut().into_iter().flat_map(Map::values_mut);
            schemas.for_each(|schema| modernize(schema, true));
          }
          ("schema", false) => modernize(one, true),
          _ => modernize(one, is_schema),
        }
      }
    }
    _ => {}
  }
}

fn modernize_schema(schema: &mut Map<String, Value>) {
  if schema.remove("nullable") == Some(Value::Bool(true)) {
    if let Some(Value::String(kind)) = schema.get("type") {
      let kinds = Value::from(vec![kind.clone(), "null".to_owned()]);
      schema.insert("type".to_owned(), kinds);
    }
    if let Some(Value::Array(values)) = schema.get_mut("enum")
      && !values.contains(&Value::Null)
    {
      values.push(Value::Null);
    }
  }
  for (exclusive, limit) in [
    ("exclusiveMinimum", "minimum"),
    ("exclusiveMaximum", "maximum"),
  ] {
    if let Some(Value::Bool(is_exclusive)) = schema.get(exclusive) {
      let is_exclusive = *is_exclusive;
      schema.remove(exclusive);
      if is_exclusive && let Some(limit) = schema.remove(limit) {
        schema.insert(exclusive.to_owned(), limit);
      }
    }
  }
}

/// Reads the parts of the file that are about requests.
struct Reader<'a> {
  document: &'a Value,
  registry: Registry<'a>,
}

type Found<'a> = (String, &'a Value);

impl<'a> Reader<'a> {
  fn new(document: &'a Value) -> Result<Self, String> {
    let registry = Registry::new()
      .draft(Draft::Draft202012)
      .retriever(Nobody)
      .add(HERE, jsonschema::OpenApi::document(document))
      .and_then(jsonschema::RegistryBuilder::prepare);
    Ok(Self {
      document,
      registry: registry.map_err(|error| error.to_string())?,
    })
  }

  fn paths(&self) -> Result<Vec<ApiPath>, String> {
    let paths = self.document.get("paths").and_then(Value::as_object);
    let mut all = Vec::new();
    for (text, item) in paths.ok_or("it has no paths")? {
      let (pointer, item) = self.follow((format!("/paths/{}", step(text)), item))?;
      let (pattern, names) = pattern(text)?;
      let shared = self.parameters(&pointer, item, text)?;
      let mut operations = HashMap::new();
      for method in METHODS {
        let Some(operation) = item.get(method) else {
          continue;
        };
        let at = format!("{pointer}/{method}");
        let mut parameters = self.parameters(&at, operation, text)?;
        let is_new = |one: &Found<'_>, own: &[Found<'_>]| {
          let same = |name| {
            own
              .iter()
              .all(|other| other.1.get("name") != one.1.get(name))
          };
          same("name") || own.iter().all(|other| other.1.get("in") != one.1.get("in"))
        };
        let more: Vec<_> = shared
          .iter()
          .filter(|one| is_new(one, &parameters))
          .cloned()
          .collect();
        parameters.extend(more);
        let parameters = parameters
          .iter()
          .filter_map(|one| self.parameter(one).transpose())
          .collect::<Result<_, _>>()?;
        let body = operation.get("requestBody");
        let body = body.map(|body| self.body(self.follow((format!("{at}/requestBody"), body))?));
        operations.insert(
          method.to_owned(),
          Operation {
            parameters,
            body: body.transpose()?,
          },
        );
      }
      all.push(ApiPath {
        text: text.clone(),
        pattern,
        names,
        operations,
      });
    }
    all.sort_by_key(|path: &ApiPath| path.names.len());
    Ok(all)
  }

  /// Where a reference leads.
  fn follow(&self, (mut pointer, mut value): Found<'a>) -> Result<Found<'a>, String> {
    for _ in 0..MOST_STEPS {
      let Some(Value::String(to)) = value.get("$ref") else {
        return Ok((pointer, value));
      };
      let to = to.strip_prefix('#');
      let to =
        to.ok_or_else(|| format!("{pointer} leads to another file, put it into this one"))?;
      value = self
        .document
        .pointer(to)
        .ok_or_else(|| format!("{pointer} leads to {to}, where nothing is"))?;
      to.clone_into(&mut pointer);
    }
    Err(format!("{pointer} leads in circles"))
  }

  fn parameters(&self, at: &str, item: &'a Value, path: &str) -> Result<Vec<Found<'a>>, String> {
    let list = item.get("parameters").and_then(Value::as_array);
    let list = list.into_iter().flatten().enumerate();
    let follow = |(place, one)| self.follow((format!("{at}/parameters/{place}"), one));
    let all = list.map(follow).collect::<Result<Vec<_>, _>>();
    all.map_err(|error| format!("{path}: {error}"))
  }

  /// `None` for what no server reads from there, or nothing says anything about.
  fn parameter(&self, (at, parameter): &Found<'a>) -> Result<Option<Parameter>, String> {
    let text = |name: &str| parameter.get(name).and_then(Value::as_str);
    let truth = |name: &str| parameter.get(name).and_then(Value::as_bool);
    let name = text("name").ok_or_else(|| format!("{at} has no name"))?;
    let place = match text("in") {
      Some("path") => Place::Path,
      Some("query") => Place::Query,
      Some("header") => Place::Header,
      Some("cookie") => Place::Cookie,
      other => return Err(format!("{at}: in {other:?} is no place for a parameter")),
    };
    let not_here = ["accept", "authorization", "content-type"];
    if place == Place::Header && not_here.contains(&name.to_ascii_lowercase().as_str()) {
      // The standard says so: they are described elsewhere.
      return Ok(None);
    }
    let schema = parameter.get("schema");
    let schema = schema.map(|schema| self.follow((format!("{at}/schema"), schema)));
    let schema = schema.transpose()?;
    let has_type = |wanted: &str| {
      let kind = schema.as_ref().and_then(|(_, schema)| schema.get("type"));
      match kind {
        Some(Value::Array(kinds)) => kinds.iter().any(|kind| kind == wanted),
        kind => kind.is_some_and(|kind| kind == wanted),
      }
    };
    // Whoever writes objects or their own separators into a parameter has many ways to do it.
    let is_plain = matches!(text("style"), None | Some("form" | "simple"));
    let is_checked = schema.is_some() && is_plain && !has_type("object");
    let is_query = place == Place::Query;
    Ok(Some(Parameter {
      name: name.to_owned(),
      place,
      required: truth("required").unwrap_or(false),
      is_list: has_type("array"),
      repeats: is_query && truth("explode").unwrap_or(true),
      check: match schema.filter(|_| is_checked) {
        Some((pointer, _)) => Some(self.validator(&pointer)?),
        None => None,
      },
    }))
  }

  fn body(&self, (at, body): Found<'a>) -> Result<Body, String> {
    let mut types = Vec::new();
    let content = body.get("content").and_then(Value::as_object);
    for (kind, media) in content.into_iter().flatten() {
      let plain = kind.split(';').next().unwrap_or_default().trim();
      let plain = plain.to_ascii_lowercase();
      let is_json = plain == "application/json" || plain.ends_with("+json");
      let check = if is_json && media.get("schema").is_some() {
        Some(self.validator(&format!("{at}/content/{}/schema", step(kind)))?)
      } else {
        None
      };
      types.push((plain, check));
    }
    let required = body.get("required").and_then(Value::as_bool);
    Ok(Body {
      required: required.unwrap_or(false),
      types,
    })
  }

  fn validator(&self, pointer: &str) -> Result<Validator, String> {
    let validator = jsonschema::options()
      .with_draft(Draft::Draft202012)
      .with_registry(&self.registry)
      .with_retriever(Nobody)
      .should_validate_formats(true)
      .with_pattern_options(PatternOptions::fancy_regex().backtrack_limit(MOST_TRIES))
      .build_at(HERE, pointer);
    validator.map_err(|error| format!("{pointer}: {error}"))
  }
}

/// Schemas somewhere else stay there: loading a config asks nobody.
struct Nobody;

impl jsonschema::Retrieve for Nobody {
  fn retrieve(
    &self,
    uri: &jsonschema::Uri<String>,
  ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
    Err(format!("{uri} is in another file, put it into this one").into())
  }
}

/// A name as a step of a JSON pointer.
fn step(name: &str) -> String {
  name.replace('~', "~0").replace('/', "~1")
}

/// `/users/{id}` as a pattern, and its names.
fn pattern(path: &str) -> Result<(Regex, Vec<String>), String> {
  let (mut pattern, mut names, mut rest) = ("^".to_owned(), Vec::new(), path);
  while let Some((before, after)) = rest.split_once('{') {
    let (name, after) = after
      .split_once('}')
      .ok_or_else(|| format!("the path {path} has a {{ without its end"))?;
    pattern.push_str(&regex::escape(before));
    pattern.push_str("([^/]+)");
    names.push(name.to_owned());
    rest = after;
  }
  pattern.push_str(&regex::escape(rest));
  pattern.push('$');
  let pattern = Regex::new(&pattern).map_err(|error| error.to_string())?;
  Ok((pattern, names))
}

#[cfg(test)]
mod tests {
  use std::net::SocketAddr;

  use http::{HeaderMap, HeaderValue, Version};

  use super::*;

  const SHOP: &str = r##"
openapi: 3.0.3
info: { title: Shop, version: "1" }
paths:
  /orders:
    parameters:
      - $ref: "#/components/parameters/Tenant"
    get:
      parameters:
        - { name: limit, in: query, schema: { type: integer, minimum: 1, maximum: 100 } }
        - { name: state, in: query, schema: { type: array, items: { type: string, enum: [open, paid] } } }
        - { name: ids, in: query, explode: false, schema: { type: array, items: { type: integer } } }
      responses: { "200": { description: ok } }
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: { $ref: "#/components/schemas/Order" }
      responses: { "201": { description: ok } }
  /orders/mine:
    get: { responses: { "200": { description: ok } } }
  /orders/{id}:
    get:
      parameters:
        - { name: id, in: path, required: true, schema: { type: string, format: uuid } }
      responses: { "200": { description: ok } }
components:
  parameters:
    Tenant: { name: X-Tenant, in: header, required: true, schema: { type: string, pattern: "^[a-z]+$" } }
  schemas:
    Order:
      type: object
      required: [items]
      additionalProperties: false
      properties:
        note: { type: string, nullable: true, maxLength: 10 }
        items:
          type: array
          items: { $ref: "#/components/schemas/Item" }
    Item:
      type: object
      required: [price]
      properties:
        price: { type: number, minimum: 0, exclusiveMinimum: true }
"##;

  fn load(text: &str, only_known_paths: bool) -> Result<Api, String> {
    let folder = tempfile::tempdir().expect("a folder");
    let file = folder.path().join("api.yaml");
    std::fs::write(&file, text).expect("a file");
    Api::load(&limentin_config::Api {
      file,
      below: "/v1".to_owned(),
      only_known_paths,
    })
  }

  /// The rule and the place of each finding.
  fn check(api: &Api, request: &str, tenant: Option<&str>, body: &str) -> Vec<String> {
    let (method, uri) = request.split_once(' ').expect("a method");
    let mut headers = HeaderMap::new();
    if let Some(tenant) = tenant {
      headers.insert("x-tenant", HeaderValue::from_str(tenant).expect("a value"));
    }
    let kind = if body.starts_with('{') {
      "application/json"
    } else {
      "text/plain"
    };
    headers.insert("content-type", HeaderValue::from_static(kind));
    let head = Head {
      client: SocketAddr::from(([192, 0, 2, 1], 5000)),
      method,
      version: Version::HTTP_11,
      uri,
      path: uri.split('?').next().unwrap_or_default(),
      host: "a.test",
      headers: &headers,
    };
    let all = api.check(&head, Some(body.as_bytes())).into_iter();
    let show = |(finding, status): Wrong| format!("{status} {} {}", finding.rule, finding.place);
    all.map(show).collect()
  }

  #[test]
  fn requests_follow_the_description_or_not() {
    let api = load(SHOP, true).expect("an API");
    assert_eq!(api.count(), 4);
    let id = "GET /v1/orders/0b2f9f0e-93d0-4d1c-9a56-0c7a2d3e4f50";
    for (request, body, wanted) in [
      (
        "GET /v1/orders?limit=5&state=open&state=paid&ids=1,2",
        "",
        "",
      ),
      ("HEAD /v1/orders", "", ""),
      ("OPTIONS /v1/orders", "", ""),
      (
        "GET /v1/orders?limit=0",
        "",
        "400 api-parameter value.limit",
      ),
      (
        "GET /v1/orders?limit=many",
        "",
        "400 api-parameter value.limit",
      ),
      (
        "GET /v1/orders?state=open&state=lost",
        "",
        "400 api-parameter value.state",
      ),
      ("GET /v1/orders?ids=1,x", "", "400 api-parameter value.ids"),
      ("GET /v1/orders/mine", "", ""),
      (id, "", ""),
      ("GET /v1/orders/7", "", "400 api-parameter "),
      ("DELETE /v1/orders", "", "405 api-method "),
      ("GET /v1/other", "", "404 api-path "),
      ("GET /orders", "", "404 api-path "),
      ("GET /v1orders", "", "404 api-path "),
      (
        "POST /v1/orders",
        "{\"items\": [{\"price\": 5}], \"note\": null}",
        "",
      ),
      ("POST /v1/orders", "", "400 api-body "),
      ("POST /v1/orders", "hello", "415 api-type "),
      ("POST /v1/orders", "{\"items\"", "400 api-body "),
      ("POST /v1/orders", "{}", "400 api-body "),
      (
        "POST /v1/orders",
        "{\"items\": [{\"price\": 0}]}",
        "400 api-body value.json.items.0.price",
      ),
      (
        "POST /v1/orders",
        "{\"items\": [], \"note\": \"much too long\"}",
        "400 api-body value.json.note",
      ),
      (
        "POST /v1/orders",
        "{\"items\": [], \"admin\": true}",
        "400 api-body ",
      ),
    ] {
      let found = check(&api, request, Some("acme"), body).join(", ");
      assert_eq!(found, wanted, "{request} {body}");
    }
    let tenant = "400 api-parameter header.x-tenant";
    assert_eq!(check(&api, "GET /v1/orders", None, ""), [tenant]);
    assert_eq!(check(&api, "GET /v1/orders", Some("7"), ""), [tenant]);
  }

  #[test]
  fn other_paths_may_pass() {
    let api = load(SHOP, false).expect("an API");
    assert!(check(&api, "GET /about", None, "").is_empty());
    assert_eq!(check(&api, "DELETE /v1/orders", None, "").len(), 1);
  }

  #[test]
  fn values_stay_out_of_the_reasons() {
    let api = load(SHOP, true).expect("an API");
    let mut headers = HeaderMap::new();
    headers.insert("x-tenant", HeaderValue::from_static("acme"));
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    let head = Head {
      client: SocketAddr::from(([192, 0, 2, 1], 5000)),
      method: "POST",
      version: Version::HTTP_11,
      uri: "/v1/orders",
      path: "/v1/orders",
      host: "a.test",
      headers: &headers,
    };
    let body = b"{\"items\": [], \"note\": \"my-secret-word\"}";
    let all = api.check(&head, Some(body));
    let (finding, _) = all.first().expect("a finding");
    assert!(!finding.reason.contains("secret"), "{}", finding.reason);
  }

  #[test]
  fn says_what_is_wrong_with_a_file() {
    let of_order = "#/components/schemas/Order";
    for (from, to, wanted) in [
      ("openapi: 3.0.3", "swagger: \"2.0\"", "OpenAPI 3"),
      ("paths:", "ways:", "no paths"),
      ("/orders/{id}:", "/orders/{id:", "without its end"),
      (of_order, "#/components/schemas/Bill", "Bill"),
      (of_order, "https://example.com/order.json", "another file"),
      ("maxLength: 10", "maxLength: ten", "integer"),
      ("in: header", "in: trailer", "no place"),
    ] {
      assert!(SHOP.contains(from), "{from}");
      let error = load(&SHOP.replace(from, to), true)
        .err()
        .unwrap_or_default();
      assert!(error.contains(wanted), "{to}: {error}");
    }
  }
}
