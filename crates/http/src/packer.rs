//! Packs bytes with gzip, Brotli or zstd, a piece at a time. What it needs for that is large, and a
//! thread uses it again and again.

use std::cell::RefCell;
use std::io;

use brotli::enc::StandardAlloc;
use brotli::enc::encode::{BrotliEncoderOperation, BrotliEncoderStateStruct};
use flate2::{Compress, FlushCompress, Status};
use limentin_config::Coding;
use zstd::zstd_safe::zstd_sys::ZSTD_EndDirective;
use zstd::zstd_safe::{CCtx, CParameter, InBuffer, OutBuffer, ResetDirective, get_error_name};

/// How far back something may be that comes again: 512 KB. It says how much memory packing takes,
/// also for the client.
const WINDOW: u32 = 19;
/// The same for gzip, which can't look back any further than 32 KB.
const GZIP_WINDOW: u8 = 15;
/// What each thread keeps for the next answers.
const MOST_KEPT: usize = 8;

thread_local! {
  static KEPT: RefCell<Vec<Again>> = const { RefCell::new(Vec::new()) };
}

/// What comes after a piece.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum After {
  More,
  /// Nothing for a while, so all that came before has to go out.
  Pause,
  End,
}

/// What a step has done.
#[derive(Clone, Copy, Debug)]
pub struct Step {
  /// So much is in the room now.
  pub written: usize,
  /// Whether all that was asked for has happened. Otherwise it needs more room.
  pub is_done: bool,
}

enum Coder {
  Gzip(Compress),
  Brotli(Box<BrotliEncoderStateStruct<StandardAlloc>>),
  Zstd(CCtx<'static>),
}

/// What can pack another answer.
struct Again {
  coder: Coder,
  coding: Coding,
  level: u8,
}

pub struct Packer {
  /// There until it is dropped.
  again: Option<Again>,
}

fn wrong(code: usize) -> io::Error {
  io::Error::other(get_error_name(code))
}

fn new_coder(coding: Coding, level: u8) -> io::Result<Coder> {
  Ok(match coding {
    Coding::Gzip => {
      let level = flate2::Compression::new(level.into());
      Coder::Gzip(Compress::new_gzip(level, GZIP_WINDOW))
    }
    Coding::Brotli => {
      let mut coder = BrotliEncoderStateStruct::new(StandardAlloc::default());
      coder.params.quality = level.into();
      Coder::Brotli(Box::new(coder))
    }
    Coding::Zstd => {
      let mut coder = CCtx::try_create().ok_or(io::ErrorKind::OutOfMemory)?;
      for parameter in [
        CParameter::CompressionLevel(level.into()),
        CParameter::WindowLog(WINDOW),
      ] {
        coder.set_parameter(parameter).map_err(wrong)?;
      }
      Coder::Zstd(coder)
    }
  })
}

fn take(coding: Coding, level: u8) -> Option<Again> {
  let take = |kept: &RefCell<Vec<Again>>| {
    let mut kept = kept.borrow_mut();
    let is_it = |one: &Again| one.coding == coding && one.level == level;
    let place = kept.iter().rposition(is_it)?;
    Some(kept.swap_remove(place))
  };
  KEPT.try_with(take).ok().flatten()
}

impl Packer {
  /// `length` is that of the whole text, if it is known. It has to be right.
  ///
  /// # Errors
  /// When there is no memory for it.
  pub fn new(coding: Coding, level: u8, length: Option<u64>) -> io::Result<Self> {
    let mut coder = match take(coding, level) {
      Some(again) => again.coder,
      None => new_coder(coding, level)?,
    };
    match &mut coder {
      Coder::Gzip(coder) => coder.reset(),
      Coder::Brotli(coder) => {
        // Short texts need less memory, and then it is ready sooner. From level 5 on, it has another
        // way for windows below 128 KB, which takes a hundred times as long to begin.
        let least = if level < 5 { 10 } else { 17 };
        let needed = length.map_or(WINDOW, |length| 64 - (length + 15).leading_zeros());
        coder.params.lgwin = i32::try_from(needed.clamp(least, WINDOW)).unwrap_or_default();
        let length = length.and_then(|length| usize::try_from(length).ok());
        coder.params.size_hint = length.unwrap_or(0);
      }
      Coder::Zstd(coder) => {
        coder.reset(ResetDirective::SessionOnly).map_err(wrong)?;
        coder.set_pledged_src_size(length).map_err(wrong)?;
      }
    }
    let again = Again {
      coder,
      coding,
      level,
    };
    Ok(Self { again: Some(again) })
  }

  /// Packs the start of `input`, takes it off and writes to `room`, which mustn't be empty. Call it
  /// again, with the same `after`, until it is done.
  ///
  /// # Errors
  /// When the text isn't as long as was said.
  pub fn step(&mut self, input: &mut &[u8], room: &mut [u8], after: After) -> io::Result<Step> {
    let Some(again) = &mut self.again else {
      return Err(io::ErrorKind::BrokenPipe.into());
    };
    let (read, step) = match &mut again.coder {
      Coder::Gzip(coder) => {
        let flush = match after {
          After::More => FlushCompress::None,
          After::Pause => FlushCompress::Sync,
          After::End => FlushCompress::Finish,
        };
        let before = (coder.total_in(), coder.total_out());
        let status = coder
          .compress(input, room, flush)
          .map_err(io::Error::other)?;
        let count = |now: u64, before: u64| usize::try_from(now - before).unwrap_or(0);
        let read = count(coder.total_in(), before.0);
        let written = count(coder.total_out(), before.1);
        let is_done = match after {
          After::End => status == Status::StreamEnd,
          _ => read == input.len() && written < room.len(),
        };
        (read, Step { written, is_done })
      }
      Coder::Brotli(coder) => {
        let operation = match after {
          After::More => BrotliEncoderOperation::BROTLI_OPERATION_PROCESS,
          After::Pause => BrotliEncoderOperation::BROTLI_OPERATION_FLUSH,
          After::End => BrotliEncoderOperation::BROTLI_OPERATION_FINISH,
        };
        let (mut left, mut read) = (input.len(), 0);
        let (mut space, mut written) = (room.len(), 0);
        let is_good = coder.compress_stream(
          operation,
          &mut left,
          input,
          &mut read,
          &mut space,
          room,
          &mut written,
          &mut None,
          &mut |_, _, _, _| (),
        );
        if !is_good {
          return Err(io::Error::other("Brotli can't go on"));
        }
        let is_done = match after {
          After::End => coder.is_finished(),
          _ => left == 0 && !coder.has_more_output(),
        };
        (read, Step { written, is_done })
      }
      Coder::Zstd(coder) => {
        let directive = match after {
          After::More => ZSTD_EndDirective::ZSTD_e_continue,
          After::Pause => ZSTD_EndDirective::ZSTD_e_flush,
          After::End => ZSTD_EndDirective::ZSTD_e_end,
        };
        let mut from = InBuffer::around(input);
        let mut to = OutBuffer::around(room);
        let left = coder.compress_stream2(&mut to, &mut from, directive);
        let left = left.map_err(wrong)?;
        let (read, written) = (from.pos(), to.pos());
        let is_done = read == input.len() && (after == After::More || left == 0);
        (read, Step { written, is_done })
      }
    };
    *input = input.get(read..).unwrap_or_default();
    Ok(step)
  }
}

impl Drop for Packer {
  fn drop(&mut self) {
    let Some(again) = self.again.take() else {
      return;
    };
    // Brotli can't start again. While a thread ends, there is nothing to keep it in.
    if !matches!(again.coder, Coder::Brotli(_)) {
      let _ = KEPT.try_with(|kept| {
        let mut kept = kept.borrow_mut();
        if kept.len() >= MOST_KEPT {
          kept.remove(0);
        }
        kept.push(again);
      });
    }
  }
}

/// Packs a whole text at once.
///
/// # Errors
/// When there is no memory for it.
pub fn pack_all(text: &[u8], coding: Coding, level: u8) -> io::Result<Vec<u8>> {
  let mut packer = Packer::new(coding, level, Some(text.len() as u64))?;
  let (mut left, mut packed) = (text, vec![0; text.len() / 4 + 1024]);
  let mut end = 0;
  loop {
    let room = packed.get_mut(end..).unwrap_or_default();
    let step = packer.step(&mut left, room, After::End)?;
    end += step.written;
    if step.is_done {
      packed.truncate(end);
      packed.shrink_to_fit();
      return Ok(packed);
    }
    if end == packed.len() {
      packed.resize(end * 2, 0);
    }
  }
}
