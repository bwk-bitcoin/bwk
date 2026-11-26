//! The trees of a dynamic block (RFC 1951 section 3.2.7).
//!
//! Each part below first says what is true of every dynamic block, then shows it on one
//! example: `bbbbabccbdbaddbdacaaaccd`, which compresses to one dynamic block of 22
//! bytes. The reader takes the bits of each byte from its lowest, so with each byte
//! written lowest bit first, the bits read left to right:
//!
//! ```text
//! 0D       C1       01       01       00       00
//! 10110000 10000011 10000000 10000000 00000000 00000000
//!
//! 08       83       B0       AC       1C       FA
//! 00010000 11000001 00001101 00110101 00111000 01011111
//!
//! 67       D0       6D       8F       E9       1A
//! 11100110 00001011 10110110 11110001 10010111 01011000
//!
//! B5       10       D0       0E
//! 10101101 00001000 00001011 01110000
//! ```
//!
//! A fixed block decodes its data with two trees every reader already has, the
//! literal/length tree and the distance tree (`fixed`). A dynamic block sends its own
//! two trees, made for its data, before that data.
//!
//! A tree is sent as the code length of each symbol. A symbol's code is the bits of its
//! path in the tree, from the root to its leaf, 0 to the left and 1 to the right, and
//! its code length is the number of those bits: in the example, `'b'`, at `110`, has a
//! code length of 3. A symbol with no leaf has a code length of 0. The code lengths, in
//! symbol order, are all a reader needs to rebuild the tree (`Huffman` in `huffman`).
//!
//! Those code lengths are themselves Huffman coded, with a third tree, the code length
//! tree (the RFC's code length code), sent first as plain 3-bit code lengths. So every
//! dynamic block is, in this order:
//!
//! ```text
//! HEADER | CL_TREE | LL_TREE | D_TREE | DATA
//! ```
//!
//! - `HEADER`: 5 numbers, `BFINAL` (1 bit), `BTYPE` (2 bits), `HLIT` (5 bits), `HDIST`
//!   (5 bits) and `HCLEN` (4 bits).
//! - `CL_TREE`: the code length tree, `HCLEN + 4` fields `CL[n]`, the code length of
//!   symbol `n`, each a 3-bit number, in the order of [`CODE_LENGTH_ORDER`]. Not
//!   Huffman coded: it is the first tree, there is none yet to read it with.
//! - `LL_TREE`: the literal/length tree, `HLIT + 257` fields `LL[n]`, the code length
//!   of symbol `n`, each a code of `CL_TREE`, which can also stand for a run of them.
//! - `D_TREE`: the distance tree, `HDIST + 1` fields `D[n]`, the code length of symbol
//!   `n`, likewise; a run may start in `LL_TREE` and end in `D_TREE`.
//! - `DATA`: the data, codes of `LL_TREE` and `D_TREE`.
//!
//! `HEADER`:
//!
//! Its fields are numbers, read lowest bit first:
//!
//! - `BFINAL`: 1 if this is the last block of the stream.
//! - `BTYPE`: the block type, `10` for dynamic ([`crate::BlockType`]).
//! - `HLIT`: the number of `LL[n]` fields in `LL_TREE`, minus 257: 257 to 286 fields. Every
//!   block has the 256 bytes and the end of block, so 257 is the fewest.
//! - `HDIST`: the number of `D[n]` fields in `D_TREE`, minus 1: 1 to 32 fields.
//! - `HCLEN`: the number of `CL[n]` fields in `CL_TREE`, minus 4: 4 to 19 fields.
//!
//! A symbol past the last field sent has a code length of 0: no code. So `HLIT`,
//! `HDIST` and `HCLEN` let a block leave out the zeros that end each tree, in
//! [`CODE_LENGTH_ORDER`] for `CL_TREE`.
//!
//! In the example:
//!
//! ```text
//! 1      | 01      | 10000 | 10000 | 0111
//! BFINAL   BTYPE     HLIT    HDIST   HCLEN
//! last     dynamic   1       1       14
//! ```
//!
//! `BTYPE` `01` is `10`, a dynamic block. `HLIT` `10000` is 1, so `LL_TREE` has 1 + 257
//! = 258 fields, for symbols 0 to 257; `HDIST` is 1, so `D_TREE` has 1 + 1 = 2 fields;
//! `HCLEN` `0111` is 14, so `CL_TREE` has 14 + 4 = 18 fields.
//!
//! `CL_TREE`:
//!
//! `CL_TREE` has its own alphabet, of 19 symbols, limited to what `LL_TREE` and
//! `D_TREE` hold: code lengths, 0 to 15 ([`MAX_BITS`]), and their runs. A code length
//! array usually has long runs: most blocks leave many of the 256 bytes unused, and an
//! unused symbol has a code length of 0.
//!
//! ```text
//! symbol    meaning                                  extra bits
//! 0 to 15   a code length of that value              0
//! 16        the previous code length, 3 to 6 times   2
//! 17        3 to 10 zeros                            3
//! 18        11 to 138 zeros                          7
//! ```
//!
//! A `CL[n]` is 3 bits, so a code of `CL_TREE` is at most 7 bits long
//! ([`MAX_CODE_LENGTH_BITS`]), which 19 symbols never need to exceed. `CL_TREE` thus
//! takes at most 19 x 3 = 57 bits, fewer when `HCLEN` stops early.
//!
//! The fields of `CL_TREE` are not sent in symbol order but in a fixed order every
//! reader knows, [`CODE_LENGTH_ORDER`]: the n-th field sent is the code length of the
//! symbol under n.
//!
//! ```text
//! field sent   0   1   2   3   4   5   6   7   8   9   10  11  12  13  14  15  16  17  18
//! symbol       16  17  18  0   8   7   9   6   10  5   11  4   12  3   13  2   14  1   15
//! ```
//!
//! The symbols most blocks use come first: the runs, 16 to 18, then the code lengths
//! around 8. The rarest, 2, 14, 1 and 15, come last, so the last fields are mostly 0
//! and `HCLEN` lets a block stop before them. The reader then builds the tree from the
//! code lengths, as `Huffman` explains.
//!
//! In the example, `CL_TREE` has 18 fields, so `CL[15]`, the 19th, is not sent and is
//! 0: symbol 15 has no code.
//!
//! The 18 fields sent:
//!
//! ```text
//! 000    | 000    | 010    | 000   | 000   | 000   | 000   | 000   | 000
//! CL[16]   CL[17]   CL[18]   CL[0]   CL[8]   CL[7]   CL[9]   CL[6]   CL[10]
//! 0        0        2        0       0       0       0       0       0
//!
//! 000   | 000    | 010   | 000    | 110   | 000    | 010   | 000    | 110
//! CL[5]   CL[11]   CL[4]   CL[12]   CL[3]   CL[13]   CL[2]   CL[14]   CL[1]
//! 0       0        2       0        3       0        2       0        3
//! ```
//!
//! Put back in symbol order, with the unsent `CL[15]` at 0:
//!
//! ```text
//! symbol        0   1   2   3   4   5   6   7   8   9   10  11  12  13  14  15  16  17  18
//! code length   0   3   2   3   2   0   0   0   0   0   0   0   0   0   0   0   0   0   2
//! ```
//!
//! So in the example, symbols 2, 4 and 18 have 2-bit codes, 1 and 3 have 3-bit codes,
//! and the others none, which gives this code length tree:
//!
//! ```text
//!           /\            symbol   meaning                    code
//!          0  1           1        a code length of 1         110
//!        /      \         2        a code length of 2         00
//!      /\        /\       3        a code length of 3         111
//!     0  1      0  1      4        a code length of 4         01
//!     2  4     18   \     18       11 to 138 zeros, then      10
//!                   /\             7 extra bits
//!                  0  1
//!                  1  3
//! ```
//!
//! `LL_TREE` and `D_TREE`:
//!
//! The fields of `LL_TREE`, then those of `D_TREE`, are sent one after the other, in
//! symbol order, each a code of `CL_TREE`. A code of symbol 16, 17 or 18 is followed
//! by its extra bits, a number read lowest bit first, and gives several fields at once.
//! The reader then builds each tree from its code lengths, as `Huffman` explains.
//!
//! In the example, `LL_TREE` has 258 fields and `D_TREE` 2. The rows are: the bits, a
//! code of `CL_TREE` then its extra bits, the `CL_TREE` symbol it decodes to, the
//! fields it gives, their value, and the label of the symbol each field is the code
//! length of. Symbol 18 with the extra bits 86 stands for 11 + 86 = 97 zeros:
//!
//! ```text
//! 10 0110101  | 00     | 111    | 00     | 00
//! 18 + 86       2        3        2        2
//! LL[0..=96]    LL[97]   LL[98]   LL[99]   LL[100]
//! 0             2        3        2        2
//!               'a'      'b'      'c'      'd'
//!
//! 10 1111111    | 10 0110000    | 01      | 01
//! 18 + 127        18 + 6          4         4
//! LL[101..=238]   LL[239..=255]   LL[256]   LL[257]
//! 0               0               4         4
//!                                 end       L3
//!
//! 110    | 110
//! 1        1
//! D[0]     D[1]
//! 1        1
//! D1       D2
//! ```
//!
//! So in the example, in the literal/length tree, `'a'`, `'c'` and `'d'` have 2-bit
//! codes, `'b'` a 3-bit code, and the end of the block and `L3`, a length of 3, 4-bit
//! codes; in the distance tree, `D1` and `D2`, the distances 1 and 2, have 1-bit codes:
//!
//! ```text
//!            /\                 label   symbol   code
//!           0  1                'a'     97       00
//!         /      \              'c'     99       01
//!       /\        /\            'd'     100      10
//!      0  1      0  1           'b'     98       110
//!     'a' 'c'   'd'  \          end     256      1110
//!                    /\         L3      257      1111
//!                   0  1
//!                  'b'  \
//!                       /\
//!                      0  1
//!                    end  L3
//!
//!   /\                          label   symbol   code
//!  0  1                         D1      0        0
//! D1  D2                        D2      1        1
//! ```
//!
//! `DATA`:
//!
//! The data is read with `LL_TREE` and `D_TREE` as a fixed block's is with its trees
//! (`fixed`): literal/length codes, each length followed by its extra bits then a
//! distance code and its extra bits, up to the end of block code. The last block of the
//! stream is padded with 0 bits to the end of its byte.
//!
//! In the example:
//!
//! ```text
//! 110 | 1111 | 0  | 00  | 110 | 01  | 01  | 110 | 10  | 110 | 00  | 10  | 10  | 110
//! 'b'   L3     D1   'a'   'b'   'c'   'c'   'b'   'd'   'b'   'a'   'd'   'd'   'b'
//!
//! 10  | 00  | 01  | 00  | 00  | 00  | 01  | 01  | 10  | 1110 | 000
//! 'd'   'a'   'c'   'a'   'a'   'a'   'c'   'c'   'd'   end    pad
//! ```
//!
//! `L3` then `D1` is a match of 3 bytes from 1 back: after the first `'b'`, it writes
//! `bbb`, each copied byte the one it just wrote. `L3` and `D1` have no extra bits. The
//! block is the last, so it ends with 3 bits of padding to the end of the byte.

use crate::{
    bits::{Reader, Writer},
    huffman::{code_lengths, codes, Huffman, Symbol, MAX_BITS},
    literal_length::{END_OF_BLOCK, LITERAL_SYMBOLS},
    Error, Trees,
};

/// Longest code of the code length tree, in bits: the most a 3-bit `CL[n]` can say.
const MAX_CODE_LENGTH_BITS: usize = 7;

/// Order in which a dynamic block sends the fields `CL[n]` of `CL_TREE`, as the module
/// doc shows: the n-th field sent is the code length of symbol `CODE_LENGTH_ORDER[n]`.
///
/// The symbols most blocks leave unused come last, so that `HCLEN` can stop before
/// them. A symbol whose field is not sent has a code length of 0.
pub const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Reads the literal/length tree and the distance tree a dynamic block starts with
/// (RFC 1951 section 3.2.7). Their code lengths are themselves Huffman coded, with a
/// code length tree sent first.
pub fn read_codes(reader: &mut Reader) -> Result<Trees<MAX_BITS, MAX_BITS>, Error> {
    let literals = reader.take_bits(5)? + 257;
    let distances = reader.take_bits(5)? + 1;
    let code_lengths = reader.take_bits(4)? + 4;
    // RFC 1951 section 3.2.7: HLIT is 257..=286, HDIST is 1..=32 (distance symbols 30
    // and 31 are rejected in `value` if a match ever uses them).
    if literals > LITERAL_SYMBOLS - 2 {
        return Err(Error::InvalidDeflateCode);
    }
    let mut lengths = [0u8; CODE_LENGTH_ORDER.len()];
    for symbol in &CODE_LENGTH_ORDER[..code_lengths] {
        lengths[*symbol] = reader.take_bits(3)? as u8;
    }
    let code = Huffman::<{ CODE_LENGTH_ORDER.len() }, MAX_CODE_LENGTH_BITS>::new(&lengths, false)?;

    let mut lengths: Vec<u8> = Vec::with_capacity(literals + distances);
    while lengths.len() < literals + distances {
        let (length, repeat) = match code.decode(reader)? {
            16 => {
                let previous = lengths.last().ok_or(Error::InvalidDeflateCode)?;
                (*previous, 3 + reader.take_bits(2)?)
            }
            17 => (0, 3 + reader.take_bits(3)?),
            18 => (0, 11 + reader.take_bits(7)?),
            length => (length as u8, 1),
        };
        if repeat > literals + distances - lengths.len() {
            return Err(Error::InvalidDeflateCode);
        }
        lengths.resize(lengths.len() + repeat, length);
    }
    if lengths[END_OF_BLOCK] == 0 {
        return Err(Error::InvalidDeflateCode);
    }
    let (literals, distances) = lengths.split_at(literals);
    Ok(Trees {
        literals: Huffman::new(literals, true)?,
        distances: Huffman::new(distances, true)?,
    })
}

/// The trees of a dynamic block, and the header that describes them at the start of
/// the block (RFC 1951 section 3.2.7).
pub struct Dynamic {
    /// Code lengths of the literal/length tree, up to its last used symbol.
    pub literals: Vec<u8>,
    /// Code lengths of the distance tree, up to its last used symbol.
    pub distances: Vec<u8>,
    /// `literals` then `distances`, encoded as code length tree symbols, each with the
    /// value of its extra bits.
    lengths: Vec<(Symbol, usize /* extra bits */)>,
    /// Code lengths of the code length tree.
    code: Vec<u8>,
    /// Number of `code` lengths the block sends, in [`CODE_LENGTH_ORDER`].
    sent: usize,
}

impl Dynamic {
    /// Chooses the trees of a block that uses literal/length symbol `n`
    /// `literal_counts[n]` times and distance symbol `n` `distance_counts[n]` times, and
    /// prepares what the block sends of them, as the module doc reads it:
    ///
    /// 1. the code lengths of each tree, by [`code_lengths`], [`MAX_BITS`] at most;
    /// 2. each tree cut after its last symbol with a code, which `HLIT` and `HDIST` then
    ///    send: `LL_TREE` keeps 257 fields at least, `D_TREE` 1;
    /// 3. the fields of `LL_TREE` then those of `D_TREE`, as one list, turned into
    ///    symbols of `CL_TREE` by [`run_lengths`];
    /// 4. the code length tree, by [`code_lengths`] on how often each of these symbols is
    ///    used, [`MAX_CODE_LENGTH_BITS`] at most;
    /// 5. `CL_TREE` cut after its last non-zero field in [`CODE_LENGTH_ORDER`], which
    ///    `HCLEN` then sends: 4 fields at least.
    ///
    /// The module doc's example, `bbbbabccbdbaddbdacaaaccd`, is cut into `'b'`, `L3 D1`
    /// then 20 literals, which gives:
    ///
    /// ```text
    /// 1. label   symbol   used   code length
    ///    'a'     97       6      2
    ///    'b'     98       5      3
    ///    'c'     99       5      2
    ///    'd'     100      5      2
    ///    end     256      1      4
    ///    L3      257      1      4
    ///    D1      0        1      1
    ///    D2      1        0      1, as a code needs two symbols
    ///
    /// 2. LL_TREE: up to L3, symbol 257, so 258 fields: HLIT 1
    ///    D_TREE:  up to D2, symbol 1, so 2 fields: HDIST 1
    ///
    /// 3. 18 + 86, 2, 3, 2, 2, 18 + 127, 18 + 6, 4, 4, 1, 1
    ///
    /// 4. symbol   used   code length
    ///    1        2      3
    ///    2        3      2
    ///    3        1      3
    ///    4        2      2
    ///    18       3      2
    ///
    /// 5. the last non-zero field is CL[1], the 18th sent, so 18 fields: HCLEN 14
    /// ```
    pub fn new(literal_counts: &[u32], distance_counts: &[u32]) -> Self {
        let mut literals = code_lengths(literal_counts, MAX_BITS);
        literals.truncate(used(&literals).max(END_OF_BLOCK + 1));
        let mut distances = code_lengths(distance_counts, MAX_BITS);
        distances.truncate(used(&distances).max(1));

        let mut lengths = Vec::new();
        run_lengths(&literals, &mut lengths);
        run_lengths(&distances, &mut lengths);
        let mut counts = [0; CODE_LENGTH_ORDER.len()];
        for (symbol, _) in &lengths {
            counts[*symbol] += 1;
        }
        let code = code_lengths(&counts, MAX_CODE_LENGTH_BITS);
        let ordered: Vec<u8> = CODE_LENGTH_ORDER
            .iter()
            .map(|symbol| code[*symbol])
            .collect();
        Self {
            literals,
            distances,
            lengths,
            sent: used(&ordered).max(4),
            code,
        }
    }

    /// Number of bits [`Dynamic::write`] writes: `HLIT`, `HDIST` and `HCLEN`, 14 bits,
    /// then 3 bits for each field of `CL_TREE`, then the code and extra bits of each
    /// symbol [`run_lengths`] gave. In the example of [`Dynamic::new`], 14 + 18 x 3 + 46
    /// = 114 bits.
    pub fn bits(&self) -> u64 {
        let lengths = self.lengths.iter();
        let lengths = lengths
            .map(|(symbol, _)| u64::from(self.code[*symbol]) + u64::from(repeat_bits(*symbol)));
        5 + 5 + 4 + 3 * self.sent as u64 + lengths.sum::<u64>()
    }

    pub fn write(&self, writer: &mut Writer) {
        writer.put_bits(self.literals.len() - END_OF_BLOCK - 1, 5);
        writer.put_bits(self.distances.len() - 1, 5);
        writer.put_bits(self.sent - 4, 4);
        for symbol in &CODE_LENGTH_ORDER[..self.sent] {
            writer.put_bits(usize::from(self.code[*symbol]), 3);
        }
        let codes = codes(&self.code);
        for (symbol, extra) in &self.lengths {
            writer.put_code(codes[*symbol]);
            writer.put_bits(*extra, repeat_bits(*symbol));
        }
    }
}

/// Encodes `lengths` as symbols of `CL_TREE`, each with the value of its extra bits, and
/// appends them to `symbols`. A run of the same length, from its start, is written as:
///
/// - 11 zeros or more: 18, for 138 of them at most, then what is left as a new run;
/// - 3 to 10 zeros: 17;
/// - 4 or more of another length: the length itself, then 16 for each 3 to 6 more, as
///   long as 3 are left; the 1 or 2 left over are a new run;
/// - anything shorter: each length on its own.
///
/// 16 repeats the length before it, so it can only follow the length itself: a run of
/// 3 non-zero lengths would be the length then 16 for 2 more, which 16 cannot say.
///
/// For example, the extra bits after `+`:
///
/// ```text
/// lengths   8 | 8 8 8 8 8 | 0 0 0  | 9 | 7 | 7
/// symbols   8 | 16 + 2    | 17 + 0 | 9 | 7 | 7
/// meaning   8   5 more 8s   3 zeros  9   7   7
/// ```
///
/// The two 7s are too few for a run, and are written one by one.
fn run_lengths(lengths: &[u8], symbols: &mut Vec<(Symbol, usize /* extra bits */)>) {
    let mut at = 0;
    while at < lengths.len() {
        let length = lengths[at];
        let run = lengths[at..]
            .iter()
            .take_while(|other| **other == length)
            .count();
        at += match (length, run) {
            (0, 11..) => {
                symbols.push((18, run.min(138) - 11));
                run.min(138)
            }
            (0, 3..) => {
                symbols.push((17, run - 3));
                run
            }
            (_, 4..) => {
                symbols.push((usize::from(length), 0));
                let mut rest = run - 1;
                while rest >= 3 {
                    symbols.push((16, rest.min(6) - 3));
                    rest -= rest.min(6);
                }
                run - rest
            }
            _ => {
                symbols.push((usize::from(length), 0));
                1
            }
        };
    }
}

/// Number of extra bits after a symbol of the code length tree.
fn repeat_bits(symbol: Symbol) -> u32 {
    match symbol {
        16 => 2,
        17 => 3,
        18 => 7,
        _ => 0,
    }
}

/// Number of `lengths` up to and including the last non-zero one.
fn used(lengths: &[u8]) -> usize {
    lengths
        .iter()
        .rposition(|length| *length != 0)
        .map_or(0, |last| last + 1)
}

#[cfg(test)]
mod tests {
    use crate::{
        dynamic::{run_lengths, Dynamic},
        huffman::Symbol,
        literal_length::LITERAL_SYMBOLS,
    };

    fn runs(lengths: &[u8]) -> Vec<(Symbol, usize /* extra bits */)> {
        let mut symbols = Vec::new();
        run_lengths(lengths, &mut symbols);
        symbols
    }

    // the example of the `Dynamic::new` doc
    #[test]
    fn writes_the_documented_trees() {
        let mut literal_counts = [0; LITERAL_SYMBOLS];
        for (symbol, count) in [(97, 6), (98, 5), (99, 5), (100, 5), (256, 1), (257, 1)] {
            literal_counts[symbol] = count;
        }
        let dynamic = Dynamic::new(&literal_counts, &[1, 0]);
        assert_eq!(dynamic.literals.len(), 258);
        let coded: Vec<_> = (0..258)
            .filter(|symbol| dynamic.literals[*symbol] != 0)
            .map(|symbol| (symbol, dynamic.literals[symbol]))
            .collect();
        assert_eq!(
            coded,
            [(97, 2), (98, 3), (99, 2), (100, 2), (256, 4), (257, 4)]
        );
        assert_eq!(dynamic.distances, [1, 1]);
        assert_eq!(
            dynamic.lengths,
            [
                (18, 86),
                (2, 0),
                (3, 0),
                (2, 0),
                (2, 0),
                (18, 127),
                (18, 6),
                (4, 0),
                (4, 0),
                (1, 0),
                (1, 0)
            ]
        );
        assert_eq!(&dynamic.code[..5], [0, 3, 2, 3, 2]);
        assert_eq!(dynamic.code[18], 2);
        assert_eq!(dynamic.sent, 18);
        assert_eq!(dynamic.bits(), 114);
    }

    #[test]
    fn run_lengths_repeat_what_they_can() {
        assert_eq!(runs(&[0; 2]), [(0, 0), (0, 0)]);
        assert_eq!(runs(&[0; 3]), [(17, 0)]);
        assert_eq!(runs(&[0; 10]), [(17, 7)]);
        assert_eq!(runs(&[0; 11]), [(18, 0)]);
        assert_eq!(runs(&[0; 138]), [(18, 127)]);
        assert_eq!(runs(&[0; 139]), [(18, 127), (0, 0)]);
        assert_eq!(runs(&[5; 3]), [(5, 0), (5, 0), (5, 0)]);
        assert_eq!(runs(&[5; 7]), [(5, 0), (16, 3)]);
        assert_eq!(runs(&[5; 12]), [(5, 0), (16, 3), (16, 2)]);
        assert_eq!(
            runs(&[8, 8, 8, 8, 8, 8, 0, 0, 0, 9, 7, 7]),
            [(8, 0), (16, 2), (17, 0), (9, 0), (7, 0), (7, 0)]
        );
    }
}
