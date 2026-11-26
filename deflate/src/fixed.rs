//! The codes of a fixed block (RFC 1951 section 3.2.6).
//!
//! `abcabcabc` compresses to one fixed block of 6 bytes. The reader takes the bits of
//! each byte from its lowest, so with each byte written lowest bit first, the bits read
//! left to right:
//!
//! ```text
//! 4B       4C       4A       86       20       00
//! 11010010 00110010 01010010 01100001 00000100 00000000
//!
//! 1      | 10    | 10010001 | 10010010 | 10010011 | 0000100 | 00010    | 0000000 | 00
//! BFINAL   BTYPE   lit/len    lit/len    lit/len    lit/len   distance   lit/len   pad
//! last     fixed   'a'        'b'        'c'        L6        D3         end
//! ```
//!
//! `BFINAL` and `BTYPE` are numbers, read lowest bit first: `10` is `01`, a fixed
//! block. The other fields are Huffman codes, not numbers: a symbol's code is 7, 8 or 9
//! bits in the literal/length code and 5 in the distance code. The reader takes a code
//! one bit at a time, walking down a tree from its root, 0 to the left and 1 to the
//! right, until it reaches a symbol: that is where the code ends. No code is the start
//! of another, so this is never ambiguous, and a code may cross a byte boundary, as
//! `'c'` does.
//!
//! Which tree the reader walks is never written in the bits: a distance code follows
//! each length, every other code is a literal/length code.
//!
//! The part of the literal/length tree around the codes `abcabcabc` uses; an edge such
//! as `000` stands for three 0 edges in a row:
//!
//! ```text
//! literal/length tree
//!                  /\                     label     symbol   code
//!                 0  1                    end       256      0000000
//!               /      \                  L6        260      0000100
//!           000        00100              L7        261      0000101
//!            /            \               'a'       97       10010001
//!           /\            /\              'b'       98       10010010
//!          0  1          0  1             'c'       99       10010011
//!         00  0          1   \
//!        end  /\        'a'   /\
//!            0  1            0  1
//!            L6 L7          'b' 'c'
//! ```
//!
//! A length is optionally followed by its extra bits, then always followed by a
//! distance and its optional extra bits, read with the distance tree:
//!
//! ```text
//! length code | length extra bits | distance code | distance extra bits
//! 7 or 8 bits | 0 to 5 bits       | 5 bits        | 0 to 13 bits
//! ```
//!
//! A symbol that stands for a range of values, from `L11-12` and from `D5-6`, has
//! extra bits: a number, read lowest bit first, that picks the value in the range. The
//! others, such as `L6` and `D3`, have none. In a fixed block every distance code is 5
//! bits, the distance symbol's number, highest bit first; the symbol is not the
//! distance (`DISTANCE_BASE` in `distance`). The part of the tree around
//! `abcabcabc`'s `D3`, with the last distance symbol, 29:
//!
//! ```text
//! distance tree
//!              /\                 label          symbol   code    extra bits
//!             0  1                D1             0        00000   0
//!            /    \               D2             1        00001   0
//!           0      1101           D3             2        00010   0
//!          /       D24577-32768   D4             3        00011   0
//!         /\                      D5-6           4        00100   1
//!        0  1                     D7-8           5        00101   1
//!       /   00                    D9-12          6        00110   2
//!      /\   D5-6                  D13-16         7        00111   2
//!     0  1                        D17-24         8        01000   3
//!    /    \                       ...
//!   /\    /\                      D16385-24576   28       11100   13
//!  0  1  0  1                     D24577-32768   29       11101   13
//!  D1 D2 D3 D4                    unused         30       11110
//!                                 unused         31       11111
//! ```
//!
//! In `abcabcabc`, the match reads two codes, each in its own tree:
//!
//! ```text
//! 0000100                    | 00010
//! in the literal/length tree | in the distance tree
//! L6, symbol 260             | D3, symbol 2
//! length 6, LENGTH_BASE[3]   | distance 3, DISTANCE_BASE[2]
//! no extra bits              | no extra bits
//! ```
//!
//! The match copies 6 bytes from 3 back, one byte at a time, so each copied byte is the
//! one 3 before it, even one the copy just wrote:
//!
//! ```text
//! before the match   abc
//! after the match    abcabcabc
//!                       ^^^^^^ copied
//! ```

use crate::{
    distance::DISTANCE_SYMBOLS,
    huffman::{codes, Code, Huffman},
    literal_length::LITERAL_SYMBOLS,
    Trees,
};

/// Code lengths of the literal/length code and of the distance code of a fixed block.
///
/// A fixed block sends no code: both sides use these lengths, which give these codes,
/// read first bit first:
///
/// ```text
/// literal/length  bits  codes
/// 0 to 143        8     00110000 to 10111111
/// 144 to 255      9     110010000 to 111111111
/// 256 to 279      7     0000000 to 0010111
/// 280 to 287      8     11000000 to 11000111
///
/// distance        bits  codes
/// 0 to 31         5     00000 to 11111, the symbol itself
/// ```
///
/// Within a range the codes count up with the symbol: symbol `n` of 0 to 143 has code
/// `00110000 + n`, so `a` (97) is 48 + 97 = 145 = `10010001`, and the end of the block
/// (256), first of 256 to 279, is `0000000`.
pub const fn fixed_lengths() -> (
    [u8; LITERAL_SYMBOLS],  /* literal/length */
    [u8; DISTANCE_SYMBOLS], /* distance */
) {
    let mut literals = [8; LITERAL_SYMBOLS];
    let mut symbol = 144;
    while symbol < 256 {
        literals[symbol] = 9;
        symbol += 1;
    }
    while symbol < 280 {
        literals[symbol] = 7;
        symbol += 1;
    }
    (literals, [5; DISTANCE_SYMBOLS])
}

/// The trees of a fixed block (RFC 1951 section 3.2.6), built at compile time, so
/// lengths that are not a complete code would fail the build.
pub const FIXED_TREES: Trees<9, 5> = Trees {
    literals: match Huffman::new(&fixed_lengths().0, false) {
        Ok(code) => code,
        Err(_) => panic!("the fixed literal/length code is incomplete"),
    },
    distances: match Huffman::new(&fixed_lengths().1, false) {
        Ok(code) => code,
        Err(_) => panic!("the fixed distance code is incomplete"),
    },
};
/// Codes of the literal/length symbols of a fixed block, to write them, built at
/// compile time.
pub const FIXED_LITERAL_CODES: [Code; LITERAL_SYMBOLS] = codes(&fixed_lengths().0);
/// Codes of the distance symbols of a fixed block, to write them, built at compile
/// time.
pub const FIXED_DISTANCE_CODES: [Code; LITERAL_SYMBOLS] = codes(&fixed_lengths().1);
