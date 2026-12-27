use std::ffi::OsStr;
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cap_std::fs::{Dir, Metadata};
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use limentin_config::{Coding, Files as Config};
use limentin_request::fit_to_request;

use crate::body::FileBody;
use crate::{Found, Question, listing};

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
fn look(dir: &Dir, place: &Path) -> io::Result<Option<Metadata>> {
  match dir.metadata(place) {
    Ok(about) if about.is_file() || about.is_dir() => Ok(Some(about)),
    Ok(_) => Ok(None),
    Err(error) if is_missing(&error) => Ok(None),
    Err(error) => Err(error),
  }
}

pub fn answer(config: &Config, dir: &Dir, question: &Question) -> Found {
  let found = try_answer(config, dir, question);
  let found = found.and_then(|found| match (&config.fallback, found) {
    (Some(fallback), Found::Nothing) => {
      let Some(place) = place(fallback, true) else {
        return Ok(Found::Nothing);
      };
      let is_file = look(dir, &place)?.is_some_and(|about| about.is_file());
      match is_file {
        true => send(config, dir, &place, question),
        false => Ok(Found::Nothing),
      }
    }
    (_, found) => Ok(found),
  });
  found.unwrap_or_else(|error| {
    let folder = config.folder.display();
    Found::Trouble(format!("{folder}{}: {error}", question.path))
  })
}

fn try_answer(config: &Config, dir: &Dir, question: &Question) -> io::Result<Found> {
  let Some(place) = place(&question.path, config.hidden) else {
    return Ok(Found::Nothing);
  };
  let is_folder_wanted = question.path.ends_with('/');
  let about = look(dir, &place)?;
  let is_file = about.as_ref().is_some_and(Metadata::is_file);
  if is_file && !is_folder_wanted {
    return send(config, dir, &place, question);
  }
  if !is_folder_wanted {
    for ending in &config.endings {
      let mut longer = place.as_os_str().to_owned();
      longer.push(ending);
      let longer = PathBuf::from(longer);
      if look(dir, &longer)?.is_some_and(|about| about.is_file()) {
        return send(config, dir, &longer, question);
      }
    }
  }
  if is_file || about.is_none() {
    return Ok(Found::Nothing);
  }
  let mut index = None;
  for name in &config.index {
    let file = place.join(name);
    if look(dir, &file)?.is_some_and(|about| about.is_file()) {
      index = Some((file, name));
      break;
    }
  }
  if index.is_none() && !config.listing {
    return Ok(Found::Nothing);
  }
  // A rule may have taken the slash away.
  if !is_folder_wanted && !question.shown_path.ends_with('/') {
    // Or the links of the page would lead to other places.
    return Ok(Found::Answer(go_to_folder(question)));
  }
  if let Some((index, name)) = index {
    if Config::is_source(name) && !config.hidden {
      return Ok(Found::Script(name.clone()));
    }
    return send(config, dir, &index, question);
  }
  let entries = listing::read(dir, &place, config.hidden)?;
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
  Ok(Found::Answer(answer))
}

fn go_to_folder(question: &Question) -> Response<FileBody> {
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
    if look(dir, &packed)?.is_some_and(|about| about.is_file()) {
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

fn send(config: &Config, dir: &Dir, file: &Path, question: &Question) -> io::Result<Found> {
  if !config.hidden && Config::is_source(&file.to_string_lossy()) {
    return Ok(Found::Nothing);
  }
  let mut headers = HeaderMap::new();
  let kind = content_type(config, file);
  let kind = kind.unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"));
  headers.insert(header::CONTENT_TYPE, kind);
  let mut name = file.to_owned();
  let copies = packed_copies(config, dir, file)?;
  if !copies.is_empty() {
    headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    let offered: Vec<Coding> = copies.iter().map(|(coding, _)| *coding).collect();
    let chosen = (question.choose)(&question.headers, &offered);
    let mut copies = copies.into_iter();
    if let Some((coding, packed)) = copies.find(|(coding, _)| Some(*coding) == chosen) {
      name = packed;
      let coding = HeaderValue::from_static(coding.name());
      headers.insert(header::CONTENT_ENCODING, coding);
    }
  }
  let opened = dir.open(&name)?;
  // Of the file that is open, whatever has its name now.
  let about = opened.metadata()?;
  let changed = about.modified()?.into_std();
  let since = changed.duration_since(UNIX_EPOCH).unwrap_or_default();
  if let Ok(tag) = HeaderValue::from_str(&mark(since, about.len())) {
    headers.insert(header::ETAG, tag);
  }
  let changed = whole_second(changed);
  if let Ok(changed) = HeaderValue::from_str(&httpdate::fmt_http_date(changed)) {
    headers.insert(header::LAST_MODIFIED, changed);
  }
  let asked = &question.headers;
  let (status, pieces) = fit_to_request(asked, &mut headers, about.len(), question.mark);
  let body = if question.method == Method::HEAD {
    let length = headers.get(header::CONTENT_LENGTH);
    let length = length.and_then(|length| length.to_str().ok()?.parse().ok());
    FileBody::unread(length.unwrap_or(0))
  } else {
    FileBody::of_file(opened.into_std(), pieces)?
  };
  let mut answer = Response::new(body);
  *answer.status_mut() = status;
  *answer.headers_mut() = headers;
  Ok(Found::Answer(answer))
}

/// The same as in NGINX for files with a whole second, as they come out of archives. Then clients
/// needn't load them again after a move. The rest of the second tells quick changes apart.
fn mark(since: Duration, length: u64) -> String {
  match since.subsec_nanos() {
    0 => format!("\"{:x}-{length:x}\"", since.as_secs()),
    rest => format!("\"{:x}.{rest:x}-{length:x}\"", since.as_secs()),
  }
}

/// Dates before 1970 can't be written, and a file from the future was changed now.
fn whole_second(time: SystemTime) -> SystemTime {
  let since = time.min(SystemTime::now()).duration_since(UNIX_EPOCH);
  UNIX_EPOCH + Duration::from_secs(since.unwrap_or_default().as_secs())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_mark_changes_with_time_and_length() {
    assert_eq!(mark(Duration::from_secs(255), 16), "\"ff-10\"");
    assert_eq!(mark(Duration::new(255, 10), 16), "\"ff.a-10\"");
  }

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
