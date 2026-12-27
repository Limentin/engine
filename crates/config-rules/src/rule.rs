use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use http::{HeaderName, HeaderValue, StatusCode};
use limentin_base::Name;
use limentin_expression::{Condition, Moment, Network, RegularExpression, Template};

use crate::access::{Cors, Origin, SecurityHeaders, SignedLink};
use crate::cache::Caching;
use crate::filter::FilterMode;

/// What to do with some requests. Rules run in their order, and every one whose condition is true
/// takes part, until one gives an answer or is the last.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rule {
  /// Where it is, for people: `virtual server shop: rule 2`.
  pub place: String,
  /// Without it: always.
  pub when: Option<Condition>,
  /// When it can run. A rule about the answer runs once the backend has answered.
  pub moment: Moment,
  /// In the order in which they are done.
  pub actions: Vec<Action>,
  /// No rule after this one, except those about the answer.
  pub last: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
  /// Counts the request with a limiter, which may refuse it.
  Limit(Name),
  Password(Password),
  Ask(Ask),
  Cors(Arc<Cors>),
  /// Refuses what the forms and scripts of other websites send, except for these.
  Csrf(Vec<Origin>),
  /// Wants a good token of this name.
  Token(Name),
  /// Wants somebody who signed in. With `true`, everybody may pass, and it only looks who it is.
  SignIn(Name, bool),
  ApiKey(Name),
  SignedLink(SignedLink),
  /// Shows these to the backend.
  Credentials(Name),
  SecurityHeaders(Arc<SecurityHeaders>),
  /// Lets in people, and the bots that this names.
  Bots(Name),
  /// Looks for attacks before the backend gets the request. The last one that a request meets
  /// counts, and `None` means that nothing looks.
  Filter(Option<(Name, Option<FilterMode>)>),
  /// Adds one to a counter.
  Count(Name),
  /// The headers that the backend gets. Conditions still see those that the client sent.
  Header(HeaderChange),
  /// The path and maybe the query.
  Rewrite(Template),
  Pool(Name),
  Timeouts(Timeouts),
  Plugin(Name),
  /// The answer may come from there, and may be kept there.
  Cache(Arc<Caching>),
  CopyTo(Copy),
  Fault(Fault),
  /// The headers that the client gets.
  AnswerHeader(HeaderChange),
  /// Turns redirects of the backend to itself into redirects to the gateway.
  FixRedirects,
  Cookies(CookieChange),
  Redirect(Template, StatusCode),
  /// The gateway answers itself, instead of a backend or of what a backend said.
  Answer(Answer),
  /// The answer comes from this path of a pool, whatever the backend said.
  Fetch(Fetch),
  /// Another route takes the request.
  GoTo(GoTo),
  /// Closes the connection of a request or a stream without a word.
  Refuse,
}

impl Rule {
  /// Where the request goes on, if this is the rule for it.
  #[must_use]
  pub fn jump(&self) -> Option<&GoTo> {
    match self.actions.last() {
      Some(Action::GoTo(to)) => Some(to),
      _ => None,
    }
  }
}

/// Where a request starts over in its virtual server.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GoTo {
  /// At the route with this name. The path stays as it is.
  Route(Name),
  /// At the route for this path, which the backend gets then.
  Path(Template),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HeaderChange {
  Set(HeaderName, Template),
  Add(HeaderName, Template),
  Remove(HeaderName),
}

/// How long a client waits at most until an answer begins. What takes longer gets status 504.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timeouts {
  /// From the arrival of the request on, with all tries.
  pub answer: Option<Duration>,
  /// For each server that is asked.
  pub one_try: Option<Duration>,
}

/// Asks the client for a name and a password.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Password {
  /// Lines of `name:hash`, as `htpasswd` writes them.
  pub file: PathBuf,
  /// What the client is told it signs in to.
  pub realm: HeaderValue,
}

/// Asks another service whether the request may pass.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ask {
  pub pool: Name,
  pub path: Template,
  /// Headers of its answer that the backend gets.
  pub copy_headers: Vec<HeaderName>,
}

/// Another pool gets the same request, and nobody waits for its answer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Copy {
  pub pool: Name,
  pub share: Share,
}

/// Something bad on purpose, to see what clients make of it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Fault {
  pub share: Share,
  pub delay: Duration,
  pub status: Option<StatusCode>,
}

/// A part of all requests, in hundredths of a percent.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Share(pub u32);

impl Share {
  pub const ALL: Self = Self(10_000);
}

/// What changes in the cookies that a backend sets.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CookieChange {
  /// Empty: the cookie is only for the host that sets it.
  pub domain: Option<String>,
  pub path: Option<String>,
  pub secure: bool,
  pub http_only: bool,
  /// `Strict`, `Lax` or `None`.
  pub same_site: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Answer {
  /// Without it, the one of the answer that this one replaces.
  pub status: Option<StatusCode>,
  pub content_type: HeaderValue,
  pub body: AnswerBody,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AnswerBody {
  Text(Template),
  File(PathBuf),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Fetch {
  pub pool: Name,
  pub path: Template,
  /// Without it, the status stays the one that the backend gave.
  pub status: Option<StatusCode>,
}

/// A way to pack an answer.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Coding {
  Gzip,
  Brotli,
  Zstd,
}

impl Coding {
  /// As in the header `Content-Encoding`.
  #[must_use]
  pub fn name(self) -> &'static str {
    match self {
      Self::Gzip => "gzip",
      Self::Brotli => "br",
      Self::Zstd => "zstd",
    }
  }

  #[must_use]
  pub fn parse(name: &str) -> Option<Self> {
    let mut all = [Self::Gzip, Self::Brotli, Self::Zstd].into_iter();
    all.find(|coding| coding.name().eq_ignore_ascii_case(name))
  }
}

/// How hard the gateway tries, for each way to pack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Levels {
  pub zstd: u8,
  pub brotli: u8,
  pub gzip: u8,
}

/// Packing happens while the client waits, so none of these is the hardest level.
/// `bench/README.md` in the workspace says what each one costs.
impl Default for Levels {
  fn default() -> Self {
    Self {
      zstd: 3,
      brotli: 5,
      gzip: 5,
    }
  }
}

impl Levels {
  #[must_use]
  pub fn of(self, coding: Coding) -> u8 {
    match coding {
      Coding::Zstd => self.zstd,
      Coding::Brotli => self.brotli,
      Coding::Gzip => self.gzip,
    }
  }
}

/// Which answers of a virtual server are packed on their way to the client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Compression {
  /// The first one wins, if the client likes several of them just as much.
  pub codings: Vec<Coding>,
  pub levels: Levels,
  pub min_bytes: u64,
  /// Such as `text/html`.
  pub types: Vec<String>,
  /// Also what is only for one user. When such an answer repeats a part of the request, its length
  /// can give away a secret next to it, letter by letter (the attack named BREACH).
  pub private: bool,
  /// Unpacks what a backend packed if the client can't.
  pub unpack: bool,
}

/// What the gateway keeps of the bodies of one route.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Buffering {
  /// Waits for this much of a request before a backend gets it. Longer ones go on from there.
  pub request: usize,
  /// Of an answer, for each client that is slower than the backend.
  pub answer: usize,
  /// The same, once there is no more room in memory.
  pub answer_on_disk: u64,
}

/// Looks up a value: `table.name` in rules.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Table {
  pub name: Name,
  /// What is looked up.
  pub by: Template,
  pub kind: TableKind,
  pub entries: Vec<(String, String)>,
  /// Asked in this order when no entry fits.
  pub patterns: Vec<(RegularExpression, String)>,
  /// More entries, or the whole database for places.
  pub file: Option<PathBuf>,
  /// When nothing fits.
  pub default: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TableKind {
  Text {
    /// Whether `A` and `a` are the same key.
    ignore_case: bool,
  },
  /// Entries such as `100-199`. Both ends belong to it.
  Range,
  /// Networks. The narrowest one wins.
  Network,
  /// A MaxMind database, and the path to a value in it, such as `country.iso_code`.
  Place(Vec<String>),
}

/// Gives every request one of several values, always the same one for the same key: `split.name`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Split {
  pub name: Name,
  pub by: Template,
  /// Each with its size compared with the others. Together at least 1.
  pub parts: Vec<(String, u32)>,
}

/// Counts something for each key: `counter.name`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Counter {
  pub name: Name,
  pub by: Template,
  /// Only what happened within this time counts.
  pub window: Duration,
  /// Keys to remember. When there are more, the oldest are forgotten.
  pub entries: usize,
}

/// How much each key may do. An empty key has no limit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Limiter {
  pub name: Name,
  pub by: Template,
  pub rate: Option<Rate>,
  /// Requests at the same time.
  pub concurrent: Option<usize>,
  /// Of all answers together.
  pub bytes_per_second: Option<u64>,
  /// For those that are refused.
  pub status: StatusCode,
  /// Only says in the log whom it would refuse.
  pub dry_run: bool,
  pub entries: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rate {
  pub requests: u32,
  pub per: Duration,
  /// That may come at once on top.
  pub burst: u32,
}

impl TableKind {
  /// Whether a table of this kind can have this key.
  ///
  /// # Errors
  /// Says why not.
  pub fn check(&self, key: &str) -> Result<(), String> {
    match self {
      Self::Text { .. } => Ok(()),
      Self::Range => read_range(key)
        .map(|_| ())
        .ok_or_else(|| format!("{key:?} is no range, write for example 100-199")),
      Self::Network => Network::parse(key)
        .map(|_| ())
        .ok_or_else(|| format!("{key:?} is no network, write for example 10.0.0.0/8")),
      Self::Place(_) => Err("places can't be changed one by one".to_owned()),
    }
  }
}

/// `100-199`, or one number.
#[must_use]
pub fn read_range(text: &str) -> Option<(u64, u64)> {
  let (from, to) = text.split_once('-').unwrap_or((text, text));
  let (from, to) = (from.trim().parse().ok()?, to.trim().parse().ok()?);
  (from <= to).then_some((from, to))
}

impl HeaderChange {
  #[must_use]
  pub fn value(&self) -> Option<&Template> {
    match self {
      Self::Set(_, value) | Self::Add(_, value) => Some(value),
      Self::Remove(_) => None,
    }
  }
}

/// Where lines go.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum LogTarget {
  /// The error output, like everything else that the gateway says.
  Console,
  File(PathBuf),
  /// One for each request, whose name is this template.
  Files(String),
  /// Over UDP.
  Syslog(SocketAddr),
  /// Such as `/dev/log`.
  SyslogSocket(PathBuf),
}
