//! Which answers are packed on their way to a client, and what then changes in their headers.

use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use limentin_config::{Coding, Compression};

use crate::choose_coding;

const CONTENT_MD5: HeaderName = HeaderName::from_static("content-md5");
const CONTENT_DIGEST: HeaderName = HeaderName::from_static("content-digest");

/// The same for everybody, so there is no secret in them that their length could give away.
const PUBLIC_TYPES: [&str; 6] = [
  "application/javascript",
  "application/manifest+json",
  "application/wasm",
  "image/svg+xml",
  "text/css",
  "text/javascript",
];

/// The headers of a message, however they are kept.
pub trait Fields {
  /// Shows all values of a header, until `see` says that it has seen enough.
  fn any(&self, name: &HeaderName, see: &mut dyn FnMut(&[u8]) -> bool) -> bool;

  fn has(&self, name: &HeaderName) -> bool {
    self.any(name, &mut |_| true)
  }
}

/// Headers that may change.
pub trait ChangeFields: Fields {
  fn add(&mut self, name: &HeaderName, value: HeaderValue);
  fn take_out(&mut self, name: &HeaderName);
}

impl Fields for HeaderMap {
  fn any(&self, name: &HeaderName, see: &mut dyn FnMut(&[u8]) -> bool) -> bool {
    self.get_all(name).iter().any(|value| see(value.as_bytes()))
  }
}

impl ChangeFields for HeaderMap {
  fn add(&mut self, name: &HeaderName, value: HeaderValue) {
    self.append(name, value);
  }

  fn take_out(&mut self, name: &HeaderName) {
    self.remove(name);
  }
}

/// What happens to a body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fitting {
  AsItIs,
  /// The same, but another client would get something else.
  AsThisClientLikes,
  Pack(Coding),
  Unpack(Coding),
}

/// An answer and whom it is for.
pub struct Exchange<'a> {
  /// The headers of the request.
  pub wishes: &'a dyn Fields,
  /// Whether it came over TLS.
  pub is_secret: bool,
  pub is_head: bool,
  pub status: StatusCode,
  /// How long the body is, if that is known.
  pub length: Option<u64>,
}

impl Exchange<'_> {
  /// Decides, and changes the headers of the answer.
  pub fn fit(&self, compression: &Compression, answer: &mut dyn ChangeFields) -> Fitting {
    let fitting = self.decide(compression, answer);
    if fitting != Fitting::AsItIs {
      relabel(answer, fitting);
    }
    fitting
  }

  fn decide(&self, compression: &Compression, answer: &dyn Fields) -> Fitting {
    let is_whole = !matches!(
      self.status,
      StatusCode::NO_CONTENT | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
    );
    if !is_whole || self.is_head || lists(answer, &header::CACHE_CONTROL, "no-transform") {
      return Fitting::AsItIs;
    }
    if let Some(packed) = first(answer, &header::CONTENT_ENCODING) {
      let packed = Coding::parse(&packed).filter(|_| compression.unpack);
      return match packed {
        None => Fitting::AsItIs,
        Some(packed) if self.choose(&[packed]).is_some() => Fitting::AsThisClientLikes,
        Some(packed) => Fitting::Unpack(packed),
      };
    }
    let is_short = self
      .length
      .is_some_and(|length| length < compression.min_bytes);
    if is_short || !self.is_packable(compression, answer) {
      return Fitting::AsItIs;
    }
    let coding = self.choose(&compression.codings);
    coding.map_or(Fitting::AsThisClientLikes, Fitting::Pack)
  }

  fn choose(&self, offered: &[Coding]) -> Option<Coding> {
    choose_coding(self.wishes, offered)
  }

  fn is_packable(&self, compression: &Compression, answer: &dyn Fields) -> bool {
    let Some(kind) = first(answer, &header::CONTENT_TYPE) else {
      return false;
    };
    let kind = kind.split(';').next().unwrap_or_default().trim();
    let is = |other: &str| other.eq_ignore_ascii_case(kind);
    if !compression.types.iter().any(|other| is(other)) {
      return false;
    }
    let is_private = || {
      let mut names = [header::AUTHORIZATION, header::COOKIE].into_iter();
      names.any(|name| self.wishes.has(&name)) || answer.has(&header::SET_COOKIE)
    };
    // Without TLS there is nothing left to protect.
    compression.private
      || !self.is_secret
      || PUBLIC_TYPES.iter().any(|other| is(other))
      || !is_private()
  }
}

fn relabel(answer: &mut dyn ChangeFields, fitting: Fitting) {
  if !lists(answer, &header::VARY, "accept-encoding") && !lists(answer, &header::VARY, "*") {
    answer.add(&header::VARY, HeaderValue::from_static("Accept-Encoding"));
  }
  match fitting {
    Fitting::AsItIs | Fitting::AsThisClientLikes => return,
    Fitting::Pack(coding) => {
      let name = HeaderValue::from_static(coding.name());
      answer.add(&header::CONTENT_ENCODING, name);
    }
    Fitting::Unpack(_) => answer.take_out(&header::CONTENT_ENCODING),
  }
  for name in [
    header::CONTENT_LENGTH,
    header::ACCEPT_RANGES,
    CONTENT_MD5,
    CONTENT_DIGEST,
  ] {
    answer.take_out(&name);
  }
  // It no longer is the same byte for byte.
  if let Some(tag) = first(answer, &header::ETAG)
    && !tag.starts_with("W/")
    && let Ok(tag) = HeaderValue::from_str(&format!("W/{tag}"))
  {
    answer.take_out(&header::ETAG);
    answer.add(&header::ETAG, tag);
  }
}

/// The first value of a header, if it is text.
fn first(fields: &dyn Fields, name: &HeaderName) -> Option<String> {
  let mut found = None;
  fields.any(name, &mut |value| {
    found = std::str::from_utf8(value).ok().map(str::to_owned);
    true
  });
  found
}

/// Whether a header with a list has this entry.
fn lists(fields: &dyn Fields, name: &HeaderName, wanted: &str) -> bool {
  fields.any(name, &mut |value| {
    let mut entries = value.split(|byte| *byte == b',');
    entries.any(|entry| entry.trim_ascii().eq_ignore_ascii_case(wanted.as_bytes()))
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  use limentin_config::Levels;

  fn compression() -> Compression {
    Compression {
      codings: vec![Coding::Zstd, Coding::Gzip],
      levels: Levels::default(),
      min_bytes: 100,
      types: vec!["text/html".to_owned(), "text/css".to_owned()],
      private: false,
      unpack: false,
    }
  }

  fn headers(all: &[(&'static str, &'static str)]) -> HeaderMap {
    let all = all.iter().map(|(name, value)| {
      let name = HeaderName::from_static(name);
      (name, HeaderValue::from_static(value))
    });
    all.collect()
  }

  fn fit(
    compression: &Compression,
    status: u16,
    length: Option<u64>,
    wishes: &[(&'static str, &'static str)],
    answer: &mut HeaderMap,
  ) -> Fitting {
    let asked = Exchange {
      wishes: &headers(wishes),
      is_secret: true,
      is_head: false,
      status: StatusCode::from_u16(status).expect("a status"),
      length,
    };
    asked.fit(compression, answer)
  }

  const WISH: (&str, &str) = ("accept-encoding", "gzip, zstd");

  #[test]
  fn a_packed_answer_says_what_it_is() {
    let mut answer = headers(&[
      ("content-type", "text/html; charset=utf-8"),
      ("content-length", "5000"),
      ("accept-ranges", "bytes"),
      ("content-md5", "x"),
      ("etag", "\"a\""),
    ]);
    let done = fit(&compression(), 200, Some(5000), &[WISH], &mut answer);
    assert_eq!(done, Fitting::Pack(Coding::Zstd));
    let wanted = headers(&[
      ("content-type", "text/html; charset=utf-8"),
      ("vary", "Accept-Encoding"),
      ("content-encoding", "zstd"),
      ("etag", "W/\"a\""),
    ]);
    assert_eq!(answer, wanted);
  }

  #[test]
  fn what_is_not_worth_it_stays() {
    let html = ("content-type", "text/html");
    for (status, length, answer) in [
      (200, Some(99), vec![html]),
      (206, Some(5000), vec![html]),
      (304, None, vec![html]),
      (200, None, vec![]),
      (200, None, vec![("content-type", "image/png")]),
      (200, None, vec![html, ("content-encoding", "br")]),
      (
        200,
        None,
        vec![html, ("cache-control", "public, No-Transform")],
      ),
    ] {
      let mut after = headers(&answer);
      let done = fit(&compression(), status, length, &[WISH], &mut after);
      assert_eq!(done, Fitting::AsItIs, "{answer:?}");
      assert_eq!(after, headers(&answer));
    }
    let mut after = headers(&[html]);
    let done = fit(&compression(), 200, None, &[], &mut after);
    assert_eq!(done, Fitting::AsThisClientLikes);
    assert_eq!(after["vary"], "Accept-Encoding");
  }

  #[test]
  fn what_is_only_for_one_user_keeps_its_length_to_itself() {
    let (html, cookie) = (("content-type", "text/html"), ("cookie", "a=b"));
    let mut all = compression();
    let plain = fit(&all, 200, None, &[WISH, cookie], &mut headers(&[html]));
    assert_eq!(plain, Fitting::AsItIs);
    let sets = &mut headers(&[html, ("set-cookie", "a=b")]);
    assert_eq!(fit(&all, 200, None, &[WISH], sets), Fitting::AsItIs);
    let css = &mut headers(&[("content-type", "text/css")]);
    let public = fit(&all, 200, None, &[WISH, cookie], css);
    assert_eq!(public, Fitting::Pack(Coding::Zstd));
    all.private = true;
    let packed = fit(&all, 200, None, &[WISH, cookie], &mut headers(&[html]));
    assert_eq!(packed, Fitting::Pack(Coding::Zstd));
  }

  #[test]
  fn a_client_that_can_not_unpack_gets_it_unpacked() {
    let mut all = compression();
    all.unpack = true;
    let packed = [("content-encoding", "br"), ("content-length", "9")];
    let mut answer = headers(&packed);
    let done = fit(&all, 200, Some(9), &[WISH], &mut answer);
    assert_eq!(done, Fitting::Unpack(Coding::Brotli));
    assert_eq!(answer, headers(&[("vary", "Accept-Encoding")]));
    let br = [("accept-encoding", "br")];
    let done = fit(&all, 200, Some(9), &br, &mut headers(&packed));
    assert_eq!(done, Fitting::AsThisClientLikes);
  }
}
