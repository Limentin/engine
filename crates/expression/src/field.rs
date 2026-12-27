use limentin_base::Name;

use crate::{ExpressionError, wrong};

/// One thing that a rule can ask about.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Field {
  Method,
  Host,
  /// Cleaned up: `%61` is `a`, and `//` is `/`.
  Path,
  /// The path before any rule changed it.
  SentPath,
  /// The names of the config for the virtual server and the route that took the request.
  VirtualServer,
  Route,
  /// All of it, without the `?`.
  Query,
  /// The same with a `?` or a `&` in front, or nothing if there is none.
  WithQuery,
  AndQuery,
  /// Path and query as they came, before any rule changed them.
  SentTarget,
  /// `http` or `https`.
  Scheme,
  /// `1.1` or `2`.
  Version,
  /// `http`, `tcp`, `udp`, or `webrtc` for the end of a call.
  Protocol,
  /// The address of the client, behind trusted proxies the one that they name.
  Client,
  /// Of the address that the client connected to.
  Port,
  RequestId,
  /// The same for the whole way of a request through several programs.
  TraceId,
  /// The value of the cookie that tells the visitors of a virtual server apart.
  Visitor,
  /// The private connection of a cloud (AWS, Azure or Google) through which the client came.
  PrivateLink,
  /// Who signed in with a password.
  User,
  /// The first value of one header of the request, by its lowercase name.
  Header(String),
  /// One value of the query, decoded.
  QueryValue(String),
  Cookie(String),
  TlsVersion,
  /// The host that the client asked for in the handshake.
  TlsHost,
  /// What both sides want to speak inside TLS, such as `h2`. When a stream passes TLS through,
  /// everything that the client offers.
  TlsAlpn,
  /// `yes` when the keys are safe from a quantum computer.
  TlsPostQuantum,
  /// Of the certificate of the client.
  TlsClientSubject,
  TlsClientSerial,
  /// The common name of its certificate, such as `ann`.
  TlsClientName,
  /// In UTC.
  Time(TimePart),
  /// What a table of the config says about this request.
  Table(Name),
  /// Which part of a split this request belongs to.
  Split(Name),
  /// A number that stays the same for one request, from 0 to 4294967295.
  Random,
  /// How often something happened, counted by the config's `[[counters]]`.
  Counter(Name),
  /// A value of the body, for requests with JSON.
  Json(Vec<String>),
  /// A value of the token in `Authorization`. Nobody checked its signature.
  Token(Vec<String>),
  /// What an identity provider said about who signed in.
  Identity(Vec<String>),
  /// Of the API key.
  ApiPlan,
  /// The name of a bot that is welcome.
  Bot,
  /// What a filter for attacks thinks of it: `clean`, `found`, `refused` or `unread`.
  FilterResult,
  /// Its points, and the rules that found something.
  FilterScore,
  FilterRules,
  /// Of the answer.
  Status,
  /// One header of the answer.
  AnswerHeader(String),
  /// The address of the server that answered.
  Server,
  /// What a cache did: `hit`, `miss` and so on.
  Cache,
  /// Milliseconds until its answer began.
  ServerTime,
  /// Milliseconds until the client had everything.
  Duration,
  /// Of the body that the client got.
  BytesSent,
  /// What the client sent, for streams, `WebTransport` sessions and calls only.
  BytesReceived,
  /// `yes`, or `no` if the answer broke off.
  Finished,
  /// Of a `WebTransport` session: streams and datagrams that went through, datagrams that didn't,
  /// and why it ended.
  SessionStreams,
  SessionDatagrams,
  SessionLost,
  SessionEnd,
  /// Of what goes through a forward proxy: the port that the client wants to reach, and why it may
  /// not.
  DestinationPort,
  Refusal,
  /// Of a device that speaks MQTT: its own name, the version, the group of the config whose rights
  /// it has, and why it left.
  MqttClient,
  MqttVersion,
  MqttGroup,
  MqttEnd,
  /// Of a request to an AI model: what the client asked for, the model and the provider that
  /// answered, what it read (and had in its cache) and wrote, what that costs, and the
  /// milliseconds until its first word.
  AiModel,
  AiTarget,
  AiProvider,
  AiInput,
  AiCached,
  AiOutput,
  AiCost,
  AiFirstWord,
  /// Of a message to an MCP server, and of its tool, prompt or resource.
  McpMethod,
  McpName,
  /// Of a DNS question: the name in small letters, the kind of record, and whom it is for, which is
  /// the client or the network that a resolver names. Then the code of the answer, and where the
  /// answer came from.
  DnsName,
  DnsType,
  DnsClient,
  DnsAnswer,
  DnsFrom,
  /// Of a `WebRTC` call: which one it was, the media packets that came, didn't come, or came after
  /// a later one, the most uneven stream, the way there and back to the client and to the server,
  /// and why it ended.
  CallId,
  CallPackets,
  CallLost,
  CallLate,
  CallJitter,
  CallClientTime,
  CallServerTime,
  CallEnd,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TimePart {
  /// 0 to 23.
  Hour,
  Minute,
  /// `mon` to `sun`.
  Weekday,
  /// `2026-12-26`.
  Date,
  /// `2026-12-26T09:30:00.123Z`.
  Stamp,
  /// Seconds since 1970: `1766741400.123`.
  Unix,
}

/// When something is known.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Moment {
  /// The head of the request is there.
  Request,
  /// Its body is there too, which means waiting for it.
  Body,
  /// The backend has answered.
  Answer,
  /// The client has everything.
  End,
}

/// Those that need nothing more than their name.
const PLAIN: [(&str, Field); 80] = [
  ("bot", Field::Bot),
  ("filter.result", Field::FilterResult),
  ("filter.score", Field::FilterScore),
  ("filter.rules", Field::FilterRules),
  ("api_key.plan", Field::ApiPlan),
  ("random", Field::Random),
  ("method", Field::Method),
  ("host", Field::Host),
  ("path", Field::Path),
  ("sent_path", Field::SentPath),
  ("virtual_server", Field::VirtualServer),
  ("route", Field::Route),
  ("trace_id", Field::TraceId),
  ("visitor", Field::Visitor),
  ("private_link", Field::PrivateLink),
  ("cache", Field::Cache),
  ("server_ms", Field::ServerTime),
  ("duration_ms", Field::Duration),
  ("bytes_sent", Field::BytesSent),
  ("bytes_received", Field::BytesReceived),
  ("finished", Field::Finished),
  ("session.streams", Field::SessionStreams),
  ("session.datagrams", Field::SessionDatagrams),
  ("session.lost", Field::SessionLost),
  ("session.end", Field::SessionEnd),
  ("destination.port", Field::DestinationPort),
  ("refusal", Field::Refusal),
  ("mqtt.client", Field::MqttClient),
  ("mqtt.version", Field::MqttVersion),
  ("mqtt.group", Field::MqttGroup),
  ("mqtt.end", Field::MqttEnd),
  ("ai.model", Field::AiModel),
  ("ai.target", Field::AiTarget),
  ("ai.provider", Field::AiProvider),
  ("ai.tokens_in", Field::AiInput),
  ("ai.tokens_cached", Field::AiCached),
  ("ai.tokens_out", Field::AiOutput),
  ("ai.cost", Field::AiCost),
  ("ai.first_word_ms", Field::AiFirstWord),
  ("mcp.method", Field::McpMethod),
  ("mcp.name", Field::McpName),
  ("dns.name", Field::DnsName),
  ("dns.type", Field::DnsType),
  ("dns.client", Field::DnsClient),
  ("dns.answer", Field::DnsAnswer),
  ("dns.from", Field::DnsFrom),
  ("call.id", Field::CallId),
  ("call.packets", Field::CallPackets),
  ("call.lost", Field::CallLost),
  ("call.late", Field::CallLate),
  ("call.jitter_ms", Field::CallJitter),
  ("call.client_ms", Field::CallClientTime),
  ("call.server_ms", Field::CallServerTime),
  ("call.end", Field::CallEnd),
  ("query", Field::Query),
  ("with_query", Field::WithQuery),
  ("and_query", Field::AndQuery),
  ("sent_target", Field::SentTarget),
  ("scheme", Field::Scheme),
  ("version", Field::Version),
  ("protocol", Field::Protocol),
  ("client", Field::Client),
  ("port", Field::Port),
  ("request_id", Field::RequestId),
  ("user", Field::User),
  ("status", Field::Status),
  ("server", Field::Server),
  ("tls.version", Field::TlsVersion),
  ("tls.host", Field::TlsHost),
  ("tls.alpn", Field::TlsAlpn),
  ("tls.post_quantum", Field::TlsPostQuantum),
  ("tls.client_subject", Field::TlsClientSubject),
  ("tls.client_serial", Field::TlsClientSerial),
  ("tls.client_name", Field::TlsClientName),
  ("time.hour", Field::Time(TimePart::Hour)),
  ("time.minute", Field::Time(TimePart::Minute)),
  ("time.weekday", Field::Time(TimePart::Weekday)),
  ("time.stamp", Field::Time(TimePart::Stamp)),
  ("time.date", Field::Time(TimePart::Date)),
  ("time.unix", Field::Time(TimePart::Unix)),
];

const KNOWN: &str = "method, host, path, sent_path, sent_target, virtual_server, route, query, with_query, and_query, scheme, version, protocol, client, port, request_id, trace_id, random, \
visitor, private_link, user, status, cache, server, server_ms, duration_ms, bytes_sent, bytes_received, finished, session.streams, session.datagrams, session.lost, session.end, destination.port, refusal, mqtt.client, mqtt.version, mqtt.group, mqtt.end, ai.model, ai.target, ai.provider, ai.tokens_in, ai.tokens_cached, ai.tokens_out, ai.cost, ai.first_word_ms, mcp.method, mcp.name, dns.name, dns.type, dns.client, dns.answer, dns.from, call.id, call.packets, call.lost, call.late, call.jitter_ms, call.client_ms, call.server_ms, call.end, header.x, query.x, cookie.x, answer.x, json.x, token.x, identity.x, api_key.plan, bot, filter.result, filter.score, filter.rules, table.x, split.x, counter.x, \
tls.version, tls.host, tls.alpn, tls.post_quantum, tls.client_subject, tls.client_serial, tls.client_name, time.hour, \
time.minute, time.weekday, time.date, time.unix and time.stamp";

impl Field {
  /// Whether it is a piece of an address, with the encoding that it came with. All others can have
  /// any letters in them.
  #[must_use]
  pub(crate) fn is_of_address(&self) -> bool {
    matches!(
      self,
      Self::Path
        | Self::SentPath
        | Self::Query
        | Self::WithQuery
        | Self::AndQuery
        | Self::SentTarget
    )
  }

  pub(crate) fn parse(text: &str) -> Result<Self, ExpressionError> {
    let named = |name: &str| {
      Name::try_from(name).map_err(|error| ExpressionError(format!("{text}: {error}")))
    };
    let steps = |path: &str| path.split('.').map(str::to_owned).collect();
    if let Some((_, field)) = PLAIN.iter().find(|(name, _)| *name == text) {
      return Ok(field.clone());
    }
    let field = match text.split_once('.') {
      None => return wrong(format!("there is no {text:?}, only {KNOWN}")),
      Some((_, "")) => return wrong(format!("{text:?} needs a name after the dot")),
      Some(("header", name)) => Self::Header(name.to_ascii_lowercase()),
      Some(("answer", name)) => Self::AnswerHeader(name.to_ascii_lowercase()),
      Some(("query", name)) => Self::QueryValue(name.to_owned()),
      Some(("cookie", name)) => Self::Cookie(name.to_owned()),
      Some(("json", path)) => Self::Json(steps(path)),
      Some(("token", path)) => Self::Token(steps(path)),
      Some(("identity", path)) => Self::Identity(steps(path)),
      Some(("table", name)) => Self::Table(named(name)?),
      Some(("split", name)) => Self::Split(named(name)?),
      Some(("counter", name)) => Self::Counter(named(name)?),
      Some(_) => return wrong(format!("there is no {text:?}, only {KNOWN}")),
    };
    Ok(field)
  }

  /// As it is written in a rule.
  #[must_use]
  pub fn name(&self) -> String {
    let path = |start: &str, path: &[String]| format!("{start}.{}", path.join("."));
    let plain = match self {
      Self::Header(name) => return format!("header.{name}"),
      Self::AnswerHeader(name) => return format!("answer.{name}"),
      Self::QueryValue(name) => return format!("query.{name}"),
      Self::Cookie(name) => return format!("cookie.{name}"),
      Self::Table(name) => return format!("table.{name}"),
      Self::Split(name) => return format!("split.{name}"),
      Self::Counter(name) => return format!("counter.{name}"),
      Self::Json(steps) => return path("json", steps),
      Self::Token(steps) => return path("token", steps),
      Self::Identity(steps) => return path("identity", steps),
      other => PLAIN.iter().find(|(_, field)| field == other),
    };
    plain.map_or("?", |(name, _)| *name).to_owned()
  }

  /// Whether its value always is a number.
  #[must_use]
  pub fn is_number(&self) -> bool {
    matches!(
      self,
      Self::Port
        | Self::DestinationPort
        | Self::Status
        | Self::ServerTime
        | Self::Duration
        | Self::BytesSent
        | Self::BytesReceived
        | Self::SessionStreams
        | Self::SessionDatagrams
        | Self::SessionLost
        | Self::CallPackets
        | Self::CallLost
        | Self::CallLate
        | Self::CallJitter
        | Self::CallClientTime
        | Self::CallServerTime
        | Self::FilterScore
        | Self::AiInput
        | Self::AiCached
        | Self::AiOutput
        | Self::AiCost
        | Self::AiFirstWord
        | Self::Counter(_)
        | Self::Random
    )
  }

  /// Whether a TCP connection or a UDP session can have it too, and not only a request. Tables,
  /// splits and counters depend on their keys, which the config checks.
  #[must_use]
  pub fn is_for_streams(&self) -> bool {
    matches!(
      self,
      Self::VirtualServer
        | Self::Protocol
        | Self::Client
        | Self::Port
        | Self::RequestId
        | Self::Random
        | Self::PrivateLink
        | Self::TlsVersion
        | Self::TlsHost
        | Self::TlsAlpn
        | Self::TlsPostQuantum
        | Self::TlsClientSubject
        | Self::TlsClientSerial
        | Self::TlsClientName
        | Self::Time(_)
        | Self::Table(_)
        | Self::Split(_)
        | Self::Counter(_)
        | Self::Status
        | Self::Server
        | Self::ServerTime
        | Self::Duration
        | Self::BytesSent
        | Self::BytesReceived
        | Self::Finished
    )
  }

  /// The same for what goes through a forward proxy.
  #[must_use]
  pub fn is_for_forward_proxies(&self) -> bool {
    self.is_for_streams()
      || matches!(
        self,
        Self::Host | Self::User | Self::DestinationPort | Self::Refusal
      )
  }

  /// The same for a device that speaks MQTT.
  #[must_use]
  pub fn is_for_mqtt(&self) -> bool {
    self.is_for_streams()
      || matches!(
        self,
        Self::User
          | Self::Token(_)
          | Self::Refusal
          | Self::MqttClient
          | Self::MqttVersion
          | Self::MqttGroup
          | Self::MqttEnd
      )
  }

  /// Whether it is compared with networks, not with words.
  pub(crate) fn is_address(&self) -> bool {
    matches!(self, Self::Client | Self::DnsClient)
  }

  /// The same for a DNS question.
  #[must_use]
  pub fn is_for_dns(&self) -> bool {
    self.is_for_streams()
      || matches!(
        self,
        Self::DnsName | Self::DnsType | Self::DnsClient | Self::DnsAnswer | Self::DnsFrom
      )
  }

  /// When its value is known. Tables, splits and counters have a key of their own, which the config
  /// keeps to what is known from the start.
  #[must_use]
  pub fn moment(&self) -> Moment {
    match self {
      Self::Status
      | Self::AnswerHeader(_)
      | Self::Server
      | Self::Cache
      | Self::ServerTime
      | Self::FilterResult
      | Self::FilterScore
      | Self::Refusal
      | Self::AiModel
      | Self::AiTarget
      | Self::AiProvider
      | Self::McpMethod
      | Self::McpName
      | Self::DnsAnswer
      | Self::DnsFrom
      | Self::FilterRules => Moment::Answer,
      Self::Duration
      | Self::BytesSent
      | Self::BytesReceived
      | Self::Finished
      | Self::MqttEnd
      | Self::AiInput
      | Self::AiCached
      | Self::AiOutput
      | Self::AiCost
      | Self::AiFirstWord
      | Self::SessionStreams
      | Self::SessionDatagrams
      | Self::SessionLost
      | Self::SessionEnd
      | Self::CallId
      | Self::CallPackets
      | Self::CallLost
      | Self::CallLate
      | Self::CallJitter
      | Self::CallClientTime
      | Self::CallServerTime
      | Self::CallEnd => Moment::End,
      Self::Json(_) => Moment::Body,
      _ => Moment::Request,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_guide_and_the_message_name_every_value() {
    let guide = include_str!("../../../guide/values.md");
    for (name, _) in PLAIN {
      assert!(
        guide.contains(&format!("`{name}`")),
        "the guide has no {name}"
      );
      let is_said = KNOWN
        .replace(" and ", ", ")
        .split(", ")
        .any(|known| known == name);
      assert!(is_said, "the message has no {name}");
    }
  }
}
