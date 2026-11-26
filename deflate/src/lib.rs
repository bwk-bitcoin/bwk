//! Raw deflate streams (RFC 1951).
//!
//! A stream is a run of blocks, the last one flagged in its header: `BlockType` draws
//! a block. A fixed or dynamic block holds a run of tokens, each a literal byte or a
//! match that copies `length` bytes (3 to 258) from `distance` bytes back (1 to
//! 32768): `Token` in `deflate` gives an example. A match can copy from earlier
//! blocks: the window carries over a block boundary, only the codes change.
//!
//! The tokens are written as symbols of two alphabets, each with its own Huffman code.
//! A fixed or dynamic block has both codes; its type only says where they come from.
//! Each alphabet and each block type has its own module:
//!
//! ```text
//!                 literal_length                   distance
//!                 literal, length, end of block    distance of a match
//! fixed           FIXED_TREES.literals to read,    FIXED_TREES.distances to read,
//!                 FIXED_LITERAL_CODES to write     FIXED_DISTANCE_CODES to write
//!                 the same in every fixed block, given by RFC 1951
//! dynamic         dynamic::read_codes reads both, dynamic::Dynamic writes both
//!                 chosen for the block and sent at its start
//! ```
//!
//! Sharing one code between literals and lengths is what tells the decoder which token
//! comes next, with no flag bit:
//!
//! ```text
//!                       literal/length symbol
//!          /                     |                       \
//!     0 to 255                  256                   257 to 285
//!   write the byte         end the block    length = base + extra bits, then
//!                                           distance symbol + its extra bits,
//!                                           copy length bytes from distance back
//! ```
//!
//! `fixed` takes a fixed block apart bit by bit, and `LENGTH_BASE` in `literal_length`
//! a match with extra bits.

mod bits;
pub mod deflate;
mod distance;
mod dynamic;
mod fixed;
mod huffman;
pub mod inflate;
mod literal_length;
#[cfg(any(test, feature = "test"))]
pub mod test_data;

use crate::{distance::DISTANCE_SYMBOLS, huffman::Huffman, literal_length::LITERAL_SYMBOLS};

/// The two trees a fixed or dynamic block codes its tokens with: one for literals,
/// lengths and the end of block, one for the distances of matches.
pub struct Trees<const LITERAL_BITS: usize, const DISTANCE_BITS: usize> {
    pub literals: Huffman<LITERAL_SYMBOLS, LITERAL_BITS>,
    pub distances: Huffman<DISTANCE_SYMBOLS, DISTANCE_BITS>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("deflate stream ends before its last block")]
    TruncatedDeflate,
    #[error("bytes after the last block of the deflate stream")]
    TrailingDeflateData,
    #[error("invalid deflate block")]
    InvalidDeflateBlock,
    #[error("invalid deflate code")]
    InvalidDeflateCode,
    #[error("deflate distance is out of range")]
    InvalidDeflateDistance,
    #[error("inflated payload exceeds {0} bytes")]
    InflatedTooLarge(usize),
}

/// Type of a block, the 2-bit `BTYPE` of its header.
///
/// A block starts with a 3-bit header, `BFINAL` then `BTYPE`. `BFINAL` is set on the
/// last block of the stream, and the body that follows depends on `BTYPE`:
///
/// ```text
/// +--------+--------+----------------------------------------------------------+
/// | BFINAL | BTYPE  | body                                                     |
/// | 1 bit  | 2 bits |                                                          |
/// +--------+--------+----------------------------------------------------------+
///
/// BTYPE 00, stored:  padding to the next byte, LEN (2 bytes), NLEN (!LEN, 2 bytes),
///                    then LEN bytes as they are
/// BTYPE 01, fixed:   tokens in the codes RFC 1951 fixes, then end of block
/// BTYPE 10, dynamic: the code lengths of the block's own two codes, then tokens in
///                    those codes, then end of block
/// BTYPE 11:          invalid
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockType {
    Stored = 0,
    Fixed = 1,
    Dynamic = 2,
}

impl BlockType {
    fn from_bits(bits: usize) -> Result<Self, Error> {
        match bits {
            0 => Ok(Self::Stored),
            1 => Ok(Self::Fixed),
            2 => Ok(Self::Dynamic),
            _ => Err(Error::InvalidDeflateBlock),
        }
    }
}
