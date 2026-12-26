use std::path::PathBuf;
use std::time::Duration;

use limentin_base::Name;
use limentin_expression::Template;

/// Code of somebody else that takes part in requests and connections.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plugin {
  pub name: Name,
  pub kind: PluginKind,
  /// As JSON.
  pub settings: String,
  /// What it may know about a request, filled in for each of them.
  pub facts: Vec<(String, Template)>,
  /// Whether a request goes on as if there were no plugin when it fails.
  pub pass_on_failure: bool,
  /// How long one step may take, with everything that it waits for.
  pub wait: Duration,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PluginKind {
  File(PluginFile),
  Service(PluginService),
}

/// A WebAssembly component.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginFile {
  pub file: PathBuf,
  /// Those who may sign it. Empty: nobody has to.
  pub signers: Vec<PathBuf>,
  /// Files that it can read, by the names that it knows them under.
  pub files: Vec<(String, PathBuf)>,
  /// That it can ask or choose.
  pub pools: Vec<Name>,
  /// How long one step may compute.
  pub cpu: Duration,
  /// In bytes, for each copy.
  pub memory: usize,
  /// The most copies at the same time.
  pub instances: usize,
  /// After this many requests, a new copy takes the place of an old one.
  pub requests_per_instance: u32,
  pub table_entries: usize,
}

/// A service that is asked over HTTP instead.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginService {
  pub pool: Name,
  pub path: String,
  pub on_request: bool,
  pub on_answer: bool,
  /// The longest body that it gets. 0: it gets none.
  pub body: usize,
}
