use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use http::HeaderValue;

use crate::Coding;
use crate::basics::{Result, wrong};
use crate::file::{FilesTable, TextOr};

/// A folder whose files a route serves.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Files {
  pub folder: PathBuf,
  /// What a client gets that asks for a folder: the first of these that is there.
  pub index: Vec<String>,
  /// A path in the folder that is served when nothing is at the one that the client wants.
  pub fallback: Option<String>,
  /// Packed copies that may lie next to a file, such as `app.js.br`.
  pub packed: Vec<Coding>,
  /// Whether clients may see what is in a folder without an index.
  pub listing: bool,
  /// Whether files count whose names begin with a dot.
  pub hidden: bool,
  /// What types of text say about their letters.
  pub charset: Option<String>,
  /// By the end of the name, in lowercase. They count more than the usual ones.
  pub types: BTreeMap<String, HeaderValue>,
}

/// Turns what the file says into something that can be served.
pub fn check_files(place: &str, written: TextOr<FilesTable>) -> Result<Arc<Files>> {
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
    fallback: written.fallback,
    packed,
    listing: written.listing,
    hidden: written.hidden,
    charset: Some(written.charset).filter(|charset| !charset.is_empty()),
    types,
  }))
}
