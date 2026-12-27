//! The part of the config about rules, and about what they use: tables, limiters, caches, files,
//! plugins, filters, and who may come in. `limentin-config` checks everything else.

pub mod access;
pub mod basics;
pub mod cache;
pub mod check_plugin;
pub mod check_rule;
pub mod files;
pub mod filter;
pub mod plugin;
pub mod rule;

use limentin_config_file::{
  self as file, access as file_access, filter as file_filter, rule as file_rule,
};

pub use access::{
  Algorithm, ApiKeys, Cors, CredentialKind, Credentials, Issuer, Origin, Period, Quota,
  SecurityHeaders, SignIn, SignedLink, TokenKeys, Tokens,
};
pub use basics::ConfigError;
pub use cache::{Cache, Caching, Disk};
pub use files::Files;
pub use filter::{
  AnswerCheck, Api, Attacks, Bots, Challenge, Exception, Filter, FilterField, FilterMode, KnownBot,
  Longer, RuleChoice,
};
pub use limentin_expression::{Condition, Field, Moment, Network, RegularExpression, Template};
pub use plugin::{Plugin, PluginFile, PluginKind, PluginService};
pub use rule::{
  Action, Answer, AnswerBody, Ask, Buffering, Coding, Compression, CookieChange, Copy, Counter,
  Fault, Fetch, GoTo, HeaderChange, Levels, Limiter, LogTarget, Password, Rate, Rule, Share, Split,
  Table, TableKind, Timeouts, read_range,
};
