//! For `fuzz/`: what reads the bytes of strangers, and what has to be true whatever they are.

use http::Method;

use crate::chunks::Chunks;
use crate::head::{Ends, Read, read_answer, read_request, room};

/// Reads the bytes as a request and as an answer, whole and cut at `cut`.
pub fn try_heads(bytes: &[u8], cut: usize) {
  let begin = bytes.get(..cut).unwrap_or(bytes);
  let (mut headers, mut early) = (room(), room());
  if let Read::Whole(request) = read_request(bytes, &mut headers) {
    assert!(request.size <= bytes.len(), "longer than what is there");
    let named = |name: &str| {
      let headers = request.headers.iter();
      headers
        .filter(|header| header.name.eq_ignore_ascii_case(name))
        .count()
    };
    assert_eq!(named("host"), 1, "one host");
    assert_eq!(named("transfer-encoding"), 0, "no body of unknown length");
    assert!(named("content-length") <= 1, "one length");
    let is_early = matches!(read_request(begin, &mut early), Read::Whole(_));
    assert!(!is_early || begin.len() >= request.size, "whole too early");
  }
  for method in [Method::GET, Method::HEAD] {
    let mut headers = room();
    if let Ok(Some(answer)) = read_answer(bytes, &mut headers, &method) {
      assert!(answer.size <= bytes.len(), "longer than what is there");
      assert!(method == Method::GET || answer.ends == Ends::AtOnce, "HEAD");
    }
  }
}

/// Unpacks a body, whole and in two pieces. Both have to give the same.
pub fn try_chunks(bytes: &[u8], cut: usize) {
  let unpack = |pieces: &[&[u8]]| {
    let (mut chunks, mut body) = (Chunks::new(), Vec::new());
    for piece in pieces {
      let mut piece = piece.to_vec();
      let length = chunks.unpack(&mut piece).ok()?;
      body.extend_from_slice(piece.get(..length)?);
    }
    Some((body, chunks.is_over()))
  };
  let (first, second) = bytes.split_at(cut.min(bytes.len()));
  let (whole, cut) = (unpack(&[bytes]), unpack(&[first, second]));
  assert_eq!(whole, cut, "it depends on how it is cut");
}
