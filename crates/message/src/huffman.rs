//! The code that squeezes texts in the heads of HTTP/2 (RFC 7541, appendix B). We only read it: what
//! we send is sent as it is, because the few bytes that it saves cost more time than they are worth.

/// The code of each byte.
const CODES: [u32; 256] = [
  0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
  0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
  0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
  0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8, 0x3f9,
  0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18, 0x0, 0x1,
  0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc, 0x1ffa,
  0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b,
  0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc,
  0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a,
  0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd,
  0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9,
  0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf, 0xffffec,
  0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3, 0x7fffe4, 0x1fffdc,
  0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda, 0x1fffdd, 0xfffe9,
  0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0,
  0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed,
  0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5,
  0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8,
  0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed,
  0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2, 0x1fffe4,
  0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5, 0xfffec, 0xfffff3,
  0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3, 0x3fffea, 0x3fffeb, 0x1ffffee,
  0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb, 0x7ffffe6, 0x3ffffec, 0x3ffffed,
  0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed,
  0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];
/// How long each of them is, in bits.
const LENGTHS: [u8; 256] = [
  13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
  28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5,
  6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
  7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6,
  7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23,
  23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22,
  22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22,
  23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27,
  27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25,
  24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

/// The code that says that a text is over. It must not come.
const END: u32 = 0x3fff_ffff;
const END_LENGTH: u8 = 30;

/// Where reading goes on after four more bits.
#[derive(Clone, Copy)]
struct Turn {
  /// The number of the next place, or `NOWHERE`.
  to: u16,
  /// What was read completely on the way there.
  byte: Option<u8>,
}

const NOWHERE: u16 = u16::MAX;
/// Marks a leaf of the tree, which is a byte.
const LEAF: u16 = 0x8000;
const THE_END: u16 = LEAF | 256;

/// The places are the inner knots of a tree. A bit says whether to go left or right.
#[expect(
  clippy::indexing_slicing,
  reason = "the compiler works it out, and stops when an index is wrong"
)]
const fn tree() -> [[u16; 2]; 256] {
  let mut tree = [[NOWHERE; 2]; 256];
  let (mut used, mut number) = (1, 0);
  while number <= 256 {
    let (code, length) = if number == 256 {
      (END, END_LENGTH)
    } else {
      (CODES[number as usize], LENGTHS[number as usize])
    };
    let (mut knot, mut left) = (0, length);
    while left > 0 {
      left -= 1;
      let bit = (code >> left & 1) as usize;
      if left == 0 {
        tree[knot][bit] = LEAF | number;
      } else {
        if tree[knot][bit] == NOWHERE {
          tree[knot][bit] = used;
          used += 1;
        }
        knot = tree[knot][bit] as usize;
      }
    }
    number += 1;
  }
  tree
}

#[expect(
  clippy::indexing_slicing,
  reason = "the compiler works it out, and stops when an index is wrong"
)]
const fn turns() -> [[Turn; 16]; 256] {
  let tree = tree();
  let mut turns = [[Turn {
    to: NOWHERE,
    byte: None,
  }; 16]; 256];
  let mut from = 0;
  while from < 256 {
    let mut bits = 0;
    while bits < 16 {
      let (mut knot, mut byte, mut left) = (from as u16, None, 4);
      while left > 0 && knot != NOWHERE {
        left -= 1;
        let next = tree[knot as usize][bits >> left & 1];
        knot = if next == THE_END {
          NOWHERE
        } else if next & LEAF != 0 {
          byte = Some((next & 0xff) as u8);
          0
        } else {
          next
        };
      }
      turns[from][bits] = Turn { to: knot, byte };
      bits += 1;
    }
    from += 1;
  }
  turns
}

/// Whether a text may be over at this place: after less than eight ones of the next code.
#[expect(
  clippy::indexing_slicing,
  reason = "the compiler works it out, and stops when an index is wrong"
)]
const fn ends() -> [bool; 256] {
  let tree = tree();
  let mut ends = [false; 256];
  let (mut knot, mut bits) = (0, 0);
  while bits < 8 {
    ends[knot] = true;
    knot = tree[knot][1] as usize;
    bits += 1;
  }
  ends
}

static TURNS: [[Turn; 16]; 256] = turns();
static ENDS: [bool; 256] = ends();

/// Puts the text behind `to`. `None`: it isn't in this code.
#[must_use]
pub fn read(bytes: &[u8], to: &mut Vec<u8>) -> Option<()> {
  let mut place = 0_usize;
  for byte in bytes {
    for bits in [byte >> 4, byte & 15] {
      let turn = TURNS.get(place)?.get(usize::from(bits))?;
      if let Some(byte) = turn.byte {
        to.push(byte);
      }
      place = usize::from(turn.to);
    }
  }
  ENDS.get(place).copied().unwrap_or(false).then_some(())
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The other direction, to have something to read.
  fn write(text: &[u8]) -> Vec<u8> {
    let (mut bits, mut count, mut bytes) = (0_u64, 0, Vec::new());
    for byte in text {
      let number = usize::from(*byte);
      let (code, length) = (CODES.get(number), LENGTHS.get(number));
      let (code, length) = (code.expect("a code"), length.expect("a length"));
      bits = bits << length | u64::from(*code);
      count += u32::from(*length);
      while count >= 8 {
        count -= 8;
        bytes.push((bits >> count & 0xff) as u8);
      }
    }
    if count > 0 {
      bytes.push((bits << (8 - count) & 0xff) as u8 | 0xff >> count);
    }
    bytes
  }

  fn read_all(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut to = Vec::new();
    read(bytes, &mut to).map(|()| to)
  }

  #[test]
  fn reads_the_example_of_the_standard() {
    let bytes = [
      0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    ];
    assert_eq!(read_all(&bytes).as_deref(), Some(&b"www.example.com"[..]));
  }

  #[test]
  fn reads_every_byte_again() {
    let all: Vec<u8> = (0..=255).collect();
    assert_eq!(read_all(&write(&all)), Some(all.clone()));
    for byte in all {
      assert_eq!(read_all(&write(&[byte])), Some(vec![byte]));
    }
    assert_eq!(read_all(&[]), Some(vec![]));
  }

  #[test]
  fn refuses_a_text_that_does_not_end_as_it_has_to() {
    // `0` is five zeros, so three ones have to follow.
    assert_eq!(read_all(&[0b0000_0111]).as_deref(), Some(&b"0"[..]));
    assert_eq!(read_all(&[0b0000_0110]), None);
    // A whole byte of ones is too long.
    assert_eq!(read_all(&[0b0000_0111, 0xff]), None);
    // The code for the end.
    assert_eq!(read_all(&[0xff, 0xff, 0xff, 0xfc]), None);
  }
}
