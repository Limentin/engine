use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use http::HeaderValue;
use limentin_expression::Moment;

use crate::Coding;
use crate::basics::{Result, wrong};
use crate::check_rule::Names;
use crate::file::{FilesTable, TextOr};
use crate::rule::GoTo;

/// A folder whose files a route serves.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Files {
  pub folder: PathBuf,
  /// What a client gets that asks for a folder: the first of these that is there.
  pub index: Vec<String>,
  /// What a path may leave out at its end, such as `.html`.
  pub endings: Vec<String>,
  /// A path in the folder that is served when nothing is at the one that the client wants.
  pub fallback: Option<String>,
  /// Where a request goes instead when nothing is there.
  pub otherwise: Option<GoTo>,
  /// Packed copies that may lie next to a file, such as `app.js.br`.
  pub packed: Vec<Coding>,
  /// Whether clients may see what is in a folder without an index.
  pub listing: bool,
  /// Whether files count whose names begin with a dot, and the sources of PHP scripts.
  pub hidden: bool,
  /// What types of text say about their letters.
  pub charset: Option<String>,
  /// By the end of the name, in lowercase. They count more than the usual ones.
  pub types: BTreeMap<String, HeaderValue>,
}

impl Files {
  /// Whether a file is a script, whose source is nobody's business.
  #[must_use]
  pub fn is_source(name: &str) -> bool {
    let Some((_, ending)) = name.rsplit_once('.') else {
      return false;
    };
    let ending = ending.to_ascii_lowercase();
    let version = ending.strip_prefix("php");
    version.is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_digit()))
      || ending == "phtml"
      || ending == "phar"
  }
}

/// Turns what the file says into something that can be served.
pub fn check_files(known: &Names, place: &str, written: TextOr<FilesTable>) -> Result<Arc<Files>> {
  let written = match written {
    TextOr::Text(folder) => FilesTable::of(folder),
    TextOr::Table(table) => table,
  };
  let what = format!("{place}: files");
  if written.folder.is_empty() {
    return wrong(format!("{what}: it needs a folder"));
  }
  let is_name = |name: &String| !name.is_empty() && !name.contains('/') && name != "..";
  let index = written.index.0;
  if let Some(name) = index.iter().find(|name| !is_name(name)) {
    return wrong(format!("{what}: index {name:?} is not the name of a file"));
  }
  if let Some(path) = written.fallback.as_ref()
    && (!path.starts_with('/') || path.split('/').any(|step| step == ".."))
  {
    return wrong(format!(
      "{what}: fallback {path:?} is not a path in the folder: it starts with a slash"
    ));
  }
  if let Some(path) = written
    .fallback
    .as_ref()
    .filter(|path| Files::is_source(path))
  {
    return wrong(format!(
      "{what}: fallback {path:?} is a script, and nobody gets its source: write it as otherwise"
    ));
  }
  let is_ending = |end: &&String| end.starts_with('.') && end.len() > 1 && !end.contains('/');
  if let Some(end) = written.endings.iter().find(|end| !is_ending(end)) {
    return wrong(format!("{what}: {end:?} is no ending such as .html"));
  }
  let otherwise = written.otherwise.as_ref();
  let otherwise = otherwise
    .map(|to| known.go_to(&format!("{what}: otherwise"), to))
    .transpose()?;
  if let Some(GoTo::Path(path)) = &otherwise
    && (path.uses_found() || known.moment(path.fields()) != Moment::Request)
  {
    return wrong(format!(
      "{what}: otherwise can only use what is known when the request comes"
    ));
  }
  if otherwise.is_some() && written.fallback.is_some() {
    return wrong(format!(
      "{what}: it can have a fallback or an otherwise, not both"
    ));
  }
  let mut packed = Vec::new();
  for name in &written.packed {
    match Coding::parse(name) {
      Some(coding) => packed.push(coding),
      None => return wrong(format!("{what}: packed {name:?} is not br, gzip or zstd")),
    }
  }
  let mut types = BTreeMap::new();
  for (end, kind) in written.types {
    let end = end.trim_start_matches('.').to_ascii_lowercase();
    match HeaderValue::from_str(&kind) {
      Ok(kind) if kind.to_str().is_ok_and(|kind| kind.contains('/')) => types.insert(end, kind),
      _ => return wrong(format!("{what}: {kind:?} is not a type such as text/html")),
    };
  }
  let is_word = |text: &String| text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
  if !is_word(&written.charset) {
    return wrong(format!("{what}: charset {:?} is none", written.charset));
  }
  Ok(Arc::new(Files {
    folder: written.folder.into(),
    index,
    endings: written.endings,
    fallback: written.fallback,
    otherwise,
    packed,
    listing: written.listing,
    hidden: written.hidden,
    charset: Some(written.charset).filter(|charset| !charset.is_empty()),
    types,
  }))
}
