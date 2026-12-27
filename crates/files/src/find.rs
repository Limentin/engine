use std::ffi::OsStr;
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cap_std::fs::{Dir, Metadata};
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use limentin_config::{Coding, Files as Config};

use crate::body::FileBody;
use crate::page::{OpenFile, Page};
use crate::{Question, listing};

/// The place in the folder for a path of an address. `None` if it can't be any, or may not be seen.
fn place(path: &str, hidden: bool) -> Option<PathBuf> {
  let mut place = PathBuf::new();
  for step in path.split('/').filter(|step| !step.is_empty()) {
    let step = decode(step)?;
    let is_step = !step.contains(&b'/') && !step.contains(&0) && step != b"." && step != b"..";
    let is_hidden = step.starts_with(b".") && step != b".well-known";
    if !is_step || (is_hidden && !hidden) {
      return None;
    }
    place.push(OsStr::from_bytes(&step));
  }
  if place.as_os_str().is_empty() {
    place.push(".");
  }
  Some(place)
}

fn decode(step: &str) -> Option<Vec<u8>> {
  let mut parts = step.split('%');
  let mut bytes = parts.next()?.as_bytes().to_vec();
  for part in parts {
    let (code, rest) = part.split_at_checked(2)?;
    bytes.push(u8::from_str_radix(code, 16).ok()?);
    bytes.extend_from_slice(rest.as_bytes());
  }
  Some(bytes)
}

/// Whether an error only means that there is nothing. A link that leads out of the folder is
/// refused with `PermissionDenied`, and nobody has to know that it is there.
fn is_missing(error: &io::Error) -> bool {
  matches!(
    error.kind(),
    ErrorKind::NotFound
      | ErrorKind::NotADirectory
      | ErrorKind::PermissionDenied
      | ErrorKind::InvalidFilename
      | ErrorKind::InvalidInput
  )
}

/// `None` if nothing is there, or something that is no file and no folder.
fn about(dir: &Dir, place: &Path) -> io::Result<Option<Metadata>> {
  match dir.metadata(place) {
    Ok(about) if about.is_file() || about.is_dir() => Ok(Some(about)),
    Ok(_) => Ok(None),
    Err(error) if is_missing(&error) => Ok(None),
    Err(error) => Err(error),
  }
}

/// What is at a path.
pub enum At {
  File(Arc<Page>),
  Nothing,
  /// A folder whose index is this script.
  Script(String),
  /// A folder that the client asked for without its slash. The links of its page would lead to other
  /// places.
  Folder,
  /// A folder without an index, whose list may be seen.
  List(PathBuf),
  Trouble(String),
}

pub fn look(config: &Config, dir: &Dir, path: &str) -> At {
  let found = try_look(config, dir, path);
  let found = found.and_then(|found| match (&config.fallback, found) {
    (Some(fallback), At::Nothing) => {
      let Some(place) = place(fallback, true) else {
        return Ok(At::Nothing);
      };
      let is_file = about(dir, &place)?.is_some_and(|about| about.is_file());
      match is_file {
        true => open(config, dir, &place),
        false => Ok(At::Nothing),
      }
    }
    (_, found) => Ok(found),
  });
  found.unwrap_or_else(|error| {
    let folder = config.folder.display();
    At::Trouble(format!("{folder}{path}: {error}"))
  })
}

fn try_look(config: &Config, dir: &Dir, path: &str) -> io::Result<At> {
  let Some(place) = place(path, config.hidden) else {
    return Ok(At::Nothing);
  };
  let is_folder_wanted = path.ends_with('/');
  let found = about(dir, &place)?;
  let is_file = found.as_ref().is_some_and(Metadata::is_file);
  if is_file && !is_folder_wanted {
    return open(config, dir, &place);
  }
  if !is_folder_wanted {
    for ending in &config.endings {
      let mut longer = place.as_os_str().to_owned();
      longer.push(ending);
      let longer = PathBuf::from(longer);
      if about(dir, &longer)?.is_some_and(|about| about.is_file()) {
        return open(config, dir, &longer);
      }
    }
  }
  if is_file || found.is_none() {
    return Ok(At::Nothing);
  }
  let mut index = None;
  for name in &config.index {
    let file = place.join(name);
    if about(dir, &file)?.is_some_and(|about| about.is_file()) {
      index = Some((file, name));
      break;
    }
  }
  if index.is_none() && !config.listing {
    return Ok(At::Nothing);
  }
  if !is_folder_wanted {
    return Ok(At::Folder);
  }
  if let Some((index, name)) = index {
    if Config::is_source(name) && !config.hidden {
      return Ok(At::Script(name.clone()));
    }
    return open(config, dir, &index);
  }
  Ok(At::List(place))
}

/// The list of a folder.
pub fn list(
  dir: &Dir,
  place: &Path,
  hidden: bool,
  question: &Question,
) -> io::Result<Response<FileBody>> {
  let entries = listing::read(dir, place, hidden)?;
  let accept = question.headers.get(header::ACCEPT);
  let accept = accept.and_then(|value| value.to_str().ok());
  let is_json = accept.is_some_and(|kinds| kinds.trim().starts_with("application/json"));
  let (kind, text) = if is_json {
    ("application/json", listing::json(&entries))
  } else {
    let shown = decode(&question.shown_path).unwrap_or_default();
    let shown = String::from_utf8_lossy(&shown);
    ("text/html; charset=utf-8", listing::html(&shown, &entries))
  };
  let mut answer = Response::new(FileBody::of_bytes(text));
  let headers = answer.headers_mut();
  headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
  headers.insert(header::VARY, HeaderValue::from_static("Accept"));
  Ok(answer)
}

pub fn go_to_folder(question: &Question) -> Response<FileBody> {
  let mut answer = Response::new(FileBody::default());
  *answer.status_mut() = StatusCode::MOVED_PERMANENTLY;
  // Two slashes at the start would name another host.
  let path = question.shown_path.trim_start_matches('/');
  let query = question.query.as_ref();
  let query = query.map_or_else(String::new, |query| format!("?{query}"));
  if let Ok(to) = HeaderValue::from_str(&format!("/{path}/{query}")) {
    answer.headers_mut().insert(header::LOCATION, to);
  }
  answer
}

/// Which packed copies of a file there are.
fn packed_copies(config: &Config, dir: &Dir, file: &Path) -> io::Result<Vec<(Coding, PathBuf)>> {
  let mut copies = Vec::new();
  for coding in &config.packed {
    let end = match coding {
      Coding::Gzip => ".gz",
      Coding::Brotli => ".br",
      Coding::Zstd => ".zst",
    };
    let mut packed = file.as_os_str().to_owned();
    packed.push(end);
    let packed = PathBuf::from(packed);
    if about(dir, &packed)?.is_some_and(|about| about.is_file()) {
      copies.push((*coding, packed));
    }
  }
  Ok(copies)
}

fn content_type(config: &Config, file: &Path) -> Option<HeaderValue> {
  let end = file.extension().and_then(OsStr::to_str)?;
  let end = end.to_ascii_lowercase();
  if let Some(kind) = config.types.get(&end) {
    return Some(kind.clone());
  }
  let kind = mime_guess::from_ext(&end).first_raw()?;
  let is_text = kind.starts_with("text/")
    || matches!(
      kind,
      "application/javascript" | "application/json" | "application/xml" | "image/svg+xml"
    );
  match &config.charset {
    Some(charset) if is_text => HeaderValue::from_str(&format!("{kind}; charset={charset}")).ok(),
    _ => Some(HeaderValue::from_static(kind)),
  }
}

fn open(config: &Config, dir: &Dir, file: &Path) -> io::Result<At> {
  if !config.hidden && Config::is_source(&file.to_string_lossy()) {
    return Ok(At::Nothing);
  }
  let mut headers = HeaderMap::new();
  let kind = content_type(config, file);
  let kind = kind.unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"));
  headers.insert(header::CONTENT_TYPE, kind);
  let copies = packed_copies(config, dir, file)?;
  if !copies.is_empty() {
    headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
  }
  let mut packed = Vec::new();
  for (coding, copy) in copies {
    let mut headers = headers.clone();
    let name = HeaderValue::from_static(coding.name());
    headers.insert(header::CONTENT_ENCODING, name);
    packed.push((coding, Arc::new(OpenFile::open(dir, &copy, headers)?)));
  }
  let plain = Arc::new(OpenFile::open(dir, file, headers)?);
  Ok(At::File(Arc::new(Page::new(plain, packed))))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_path_stays_in_the_folder() {
    let is = |path: &str, wanted: &str| {
      assert_eq!(place(path, false), Some(PathBuf::from(wanted)), "{path}");
    };
    is("/", ".");
    is("/a//b%20c/", "a/b c");
    is("/a..b", "a..b");
    is("/.well-known/x", ".well-known/x");
    for path in [
      "/../a",
      "/a/..",
      "/a/%2e%2E",
      "/a%2Fb",
      "/a%2f..%2fb",
      "/.",
      "/a%00",
      "/.git/config",
      "/a/.env",
      "/%2Eenv",
      "/a%",
      "/a%z0",
      "/%é",
    ] {
      assert_eq!(place(path, false), None, "{path}");
    }
    assert_eq!(place("/.env", true), Some(PathBuf::from(".env")));
    assert_eq!(place("/..", true), None);
  }
}
