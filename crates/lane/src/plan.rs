//! Which requests can take the lane. It is worked out once for each config.

use http::{HeaderName, header};
use limentin_base::Name;
use limentin_config::{
  Action, AnswerBody, Balance, Condition, Config, Field, HeaderChange, Key, LogFormat, Moment,
  Pool, PoolHttp3, REQUEST_ERROR, Route, Rule, Template, VirtualServer,
};

/// What the lane can do for one config.
#[derive(Debug, Default)]
pub struct Plan {
  /// In the order of the config.
  servers: Vec<OfServer>,
  /// Whether a rule or a log asks for headers of the answer.
  pub reads_answer_headers: bool,
  /// The same for the name of the server.
  pub reads_server: bool,
}

#[derive(Debug, Default)]
struct OfServer {
  /// Its rules, and all that counts for each of its routes.
  is_open: bool,
  /// A rule can send a request to any route, so all of them have to be open.
  changes_path: bool,
  /// In the order of the config.
  routes: Vec<bool>,
}

impl Plan {
  #[must_use]
  pub fn new(config: &Config) -> Self {
    if !is_usual(config) {
      return Self::default();
    }
    let of_server = |server: &VirtualServer| OfServer {
      is_open: server.visitor_cookie.is_none() && are_known(config, &server.rules),
      changes_path: server.rules.iter().any(changes_path),
      routes: server
        .routes
        .iter()
        .map(|route| is_open(config, server, route))
        .collect(),
    };
    let servers = config.virtual_servers.iter();
    let rules = servers.flat_map(|server| {
      let of_routes = server.routes.iter().flat_map(|route| &route.rules);
      server.rules.iter().chain(of_routes)
    });
    let fields: Vec<&Field> = fields_of_logs(config)
      .chain(rules.flat_map(fields_of))
      .collect();
    Self {
      servers: config.virtual_servers.iter().map(of_server).collect(),
      reads_answer_headers: fields
        .iter()
        .any(|field| matches!(field, Field::AnswerHeader(_))),
      reads_server: fields.contains(&&Field::Server),
    }
  }

  /// Whether a request for this virtual server can stay. `route` is where it goes if no rule changes
  /// that.
  #[must_use]
  pub fn takes(&self, config: &Config, server: &VirtualServer, route: Option<&Route>) -> bool {
    let mut servers = config.virtual_servers.iter().zip(&self.servers);
    let found = servers.find(|(one, _)| std::ptr::eq(*one, server));
    let Some((_, plan)) = found.filter(|(_, plan)| plan.is_open) else {
      return false;
    };
    if plan.changes_path {
      return plan.routes.iter().all(|is_open| *is_open);
    }
    let Some(route) = route else {
      return true;
    };
    let mut routes = server.routes.iter().zip(&plan.routes);
    let found = routes.find(|(one, _)| std::ptr::eq(*one, route));
    found.is_some_and(|(_, is_open)| *is_open)
  }
}

/// What a request can't leave behind in the lane, whatever its virtual server is.
fn is_usual(config: &Config) -> bool {
  let tables = config.tables.iter().map(|table| &table.by);
  let splits = config.splits.iter().map(|split| &split.by);
  let counters = config.counters.iter().map(|counter| &counter.by);
  let limiters = config.limiters.iter().map(|limiter| &limiter.by);
  let keys = tables.chain(splits).chain(counters).chain(limiters);
  config.traces.is_none()
    && keys.flat_map(Template::fields).all(is_known)
    && fields_of_logs(config).all(is_known)
}

fn fields_of_logs(config: &Config) -> impl Iterator<Item = &Field> {
  let errors = config.error_logs.iter().flat_map(|log| {
    let when = log.when.iter().flat_map(Condition::fields);
    when.chain(&REQUEST_ERROR)
  });
  let access = config.access_logs.iter().flat_map(|log| {
    let file = log.file.iter().flat_map(Template::fields);
    let when = log.when.iter().flat_map(Condition::fields);
    let sessions = log.sessions.iter().flat_map(|one| one.by.fields());
    let format: Box<dyn Iterator<Item = &Field>> = match &log.format {
      LogFormat::Line(line) => Box::new(line.fields()),
      LogFormat::Json(values) => Box::new(values.iter().flat_map(|(_, value)| value.fields())),
    };
    file.chain(when).chain(sessions).chain(format)
  });
  access.chain(errors)
}

/// Everything else is either there or can't be, because what would bring it isn't in the lane.
fn is_known(field: &Field) -> bool {
  !matches!(field, Field::Token(_) | Field::TraceId | Field::Json(_))
}

fn template(action: &Action) -> Option<&Template> {
  match action {
    Action::Header(change) | Action::AnswerHeader(change) => change.value(),
    Action::Rewrite(to) | Action::Redirect(to, _) => Some(to),
    Action::Answer(answer) => match &answer.body {
      AnswerBody::Text(text) => Some(text),
      AnswerBody::File(_) => None,
    },
    _ => None,
  }
}

fn fields_of(rule: &Rule) -> impl Iterator<Item = &Field> {
  let when = rule.when.iter().flat_map(Condition::fields);
  let templates = rule.actions.iter().filter_map(template);
  when.chain(templates.flat_map(Template::fields))
}

fn changes_path(rule: &Rule) -> bool {
  let mut actions = rule.actions.iter();
  actions.any(|action| matches!(action, Action::Rewrite(_)))
}

fn are_known(config: &Config, rules: &[Rule]) -> bool {
  let is_known_rule = |rule: &Rule| {
    let of_answer = rule.moment == Moment::Answer;
    rule.moment != Moment::Body
      && fields_of(rule).all(is_known)
      && rule.actions.iter().all(|action| {
        let is_for_answer = matches!(
          action,
          Action::Count(_)
            | Action::AnswerHeader(_)
            | Action::SecurityHeaders(_)
            | Action::FixRedirects
        );
        is_known_action(config, action) && (!of_answer || is_for_answer)
      })
  };
  rules.iter().all(is_known_rule)
}

fn is_known_action(config: &Config, action: &Action) -> bool {
  match action {
    Action::Limit(name) => {
      let mut limiters = config.limiters.iter();
      let limiter = limiters.find(|limiter| limiter.name == *name);
      limiter.is_none_or(|limiter| limiter.bytes_per_second.is_none())
    }
    Action::Pool(name) => is_plain_pool(config, name),
    Action::Header(change) | Action::AnswerHeader(change) => !is_ours(change),
    Action::Answer(answer) => matches!(answer.body, AnswerBody::Text(_)),
    Action::Count(_)
    | Action::Refuse
    | Action::Rewrite(_)
    | Action::Redirect(..)
    | Action::SecurityHeaders(_)
    | Action::FixRedirects => true,
    _ => false,
  }
}

/// A header that says how a message is written, which the lane has to know itself.
fn is_ours(change: &HeaderChange) -> bool {
  let (HeaderChange::Set(name, _) | HeaderChange::Add(name, _) | HeaderChange::Remove(name)) =
    change;
  const OURS: [HeaderName; 7] = [
    header::CONNECTION,
    header::CONTENT_LENGTH,
    header::TRANSFER_ENCODING,
    header::TE,
    header::TRAILER,
    header::UPGRADE,
    header::EXPECT,
  ];
  OURS.contains(name)
}

/// Which file it is has to be known before the rules run, so none of them may change the path.
fn is_open(config: &Config, server: &VirtualServer, route: &Route) -> bool {
  let is_special = route.internal
    || (route.files.is_some()
      && [&server.rules, &route.rules]
        .into_iter()
        .flatten()
        .any(changes_path))
    || route.buffer.request > 0
    || route.buffer.answer > 0
    || route.webtransport.is_some()
    || route.webrtc.is_some()
    || route.mqtt.is_some()
    || route.ai.is_some()
    || route.mcp.is_some()
    || route.dns.is_some()
    || route.admin
    || !stays_as_it_is(server, route);
  let pool = route.pool.as_ref();
  !is_special
    && pool.is_none_or(|pool| is_plain_pool(config, pool))
    && are_known(config, &route.rules)
}

/// Our own answers when something is wrong are shorter than this.
const SHORT: u64 = 256;

/// Nothing is packed in the lane. Many files needn't be, such as images. Which ones is seen once the
/// file is found, so nothing else may answer, and no rule may change what the answer depends on.
fn stays_as_it_is(server: &VirtualServer, route: &Route) -> bool {
  let Some(compression) = server.compression.as_ref().filter(|_| route.compression) else {
    return true;
  };
  let about_the_body = [header::CONTENT_TYPE, header::CONTENT_ENCODING, header::VARY];
  let rules = [&server.rules, &route.rules];
  let mut actions = rules.into_iter().flatten().flat_map(|rule| &rule.actions);
  let matters = |action: &Action| match action {
    Action::Pool(_) | Action::Answer(_) => true,
    Action::AnswerHeader(
      HeaderChange::Set(name, _) | HeaderChange::Add(name, _) | HeaderChange::Remove(name),
    ) => about_the_body.contains(name),
    _ => false,
  };
  route.files.is_some() && compression.min_bytes >= SHORT && !actions.any(matters)
}

fn is_plain_pool(config: &Config, name: &Name) -> bool {
  let mut pools = config.pools.iter();
  pools.find(|pool| pool.name == *name).is_some_and(is_plain)
}

fn is_plain(pool: &Pool) -> bool {
  let needs_headers = match &pool.balance {
    Balance::Hash(by) => !matches!(by, Key::Client | Key::Path),
    Balance::HashText(text) => !text.fields().all(is_known),
    _ => false,
  };
  !needs_headers
    && pool.sticky.is_none()
    && pool.send_proxy_protocol.is_none()
    && pool.retry.statuses.is_empty()
    && !pool.http2
    && pool.http3 == PoolHttp3::Off
    && pool.picker.is_none()
    && pool.fastcgi.is_none()
}
