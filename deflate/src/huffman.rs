use crate::{bits::Reader, literal_length::LITERAL_SYMBOLS, Error};

/// Longest code of a deflate stream, in bits. A code is canonical: its code lengths,
/// one per symbol, are all a reader needs to rebuild it (RFC 1951 section 3.2.2).
pub const MAX_BITS: usize = 15;

/// A symbol of an alphabet: its number, from 0, which indexes the alphabet's tables.
pub type Symbol = usize;

/// Counts the symbols of each code length: index `n` holds the number of symbols with
/// an `n`-bit code, index 0 the number of symbols with no code. With the lengths of
/// symbols A to H in [`Huffman`]'s example:
///
/// ```text
/// lengths   [3, 3, 3, 3, 3, 2, 4, 4]
///
/// index     0  1  2  3  4  5  ...  15
/// counts    0  0  1  5  2  0  ...  0
/// ```
pub const fn length_counts(lengths: &[u8]) -> [u16; MAX_BITS + 1] {
    let mut counts = [0; MAX_BITS + 1];
    let mut symbol = 0;
    while symbol < lengths.len() {
        counts[lengths[symbol] as usize] += 1;
        symbol += 1;
    }
    counts
}

/// Canonical Huffman code (RFC 1951 section 3.2.2), decoded without building its tree.
///
/// The tree of a canonical code can be built from one array: the code length of each
/// symbol, in symbol order. The tree puts the leaves of each level in symbol order, so
/// the lengths are all it takes. Take the RFC's example, symbols A to H (0 to 7):
///
/// ```text
/// symbol   A  B  C  D  E  F  G  H
/// length   3  3  3  3  3  2  4  4
/// ```
///
/// A Huffman code gives its most frequent symbols the shortest codes, so its tree is
/// not balanced: here `F` has 2 bits, and `G` and `H`, the rarest, 4. A level only has
/// room for twice the nodes the level above leaves free, and a level whose leaves take
/// all its room ends the tree. So there are 3 codes of 2 bits at most if longer codes
/// follow: 4 would take the whole level, every symbol then 2 bits, a balanced tree.
///
/// ```text
/// length   room        leaves       left for longer codes
/// 1        2           0            2
/// 2        2 x 2 = 4   1, F         3
/// 3        3 x 2 = 6   5, A to E    1
/// 4        1 x 2 = 2   2, G and H   0
/// ```
///
/// The lengths must take the room exactly: [`Huffman::new`] refuses lengths that ask
/// for more room than there is, or that leave some unused.
///
/// The codes come in three steps:
///
/// ```text
/// 1. count the codes of each length:
///
///    length   2   3   4
///    codes    1   5   2
///
/// 2. find the first code of each length: take the first code of the length before,
///    add how many codes that length has, then append a 0:
///
///    length   first code                    because
///    2        00                            no shorter code: start from 0
///    3        00 + 1 = 01, append 0: 010    one 2-bit code before it, F
///    4        010 + 5 = 111, append 0: 1110 five 3-bit codes before it, A to E
///
/// 3. number each length's codes in symbol order, from its first code:
///
///    symbol  length  code
///    A       3       010
///    B       3       011
///    C       3       100
///    D       3       101
///    E       3       110
///    F       2       00
///    G       4       1110
///    H       4       1111
/// ```
///
/// As a tree, read from the root, 0 to the left and 1 to the right:
///
/// ```text
///             /\
///            0  1
///          /      \
///       /\          /\
///      0  1        0  1
///      F   \      /    \
///          /\    /\     /\
///         0  1  0  1   0  1
///         A  B  C  D   E   \
///                          /\
///                         0  1
///                         G  H
/// ```
///
/// Every canonical code has this shape: on each level, the leaves sit on the left, in
/// symbol order, and the nodes that lead further down on the right. Level 2 is `F`,
/// then three nodes; level 3 is `A` to `E`, then the node of `G` and `H`. So a level is
/// just how many leaves it has and which symbols they are, which is all `Huffman`
/// keeps:
///
/// ```text
/// code length   1   2   3   4
/// counts        0   1   5   2
/// ```
///
/// ```text
/// leaf pos      0   1   2   3   4   5   6   7
/// code length   2 |         3         |   4
/// symbols       F | A   B   C   D   E | G   H
/// symbol index  5 | 0   1   2   3   4 | 6   7
/// ```
///
/// So the `Huffman<8, 4>` of this code, 8 symbols and codes of 4 bits at most, holds:
///
/// ```text
/// counts    [0, 1, 5, 2]
/// symbols   [5, 0, 1, 2, 3, 4, 6, 7]
/// ```
///
/// `counts[n - 1]` is the number of `n`-bit codes. `counts[0]` is 0 here: a 1-bit
/// code would be a leaf right under the root, for a symbol about as frequent as all
/// the others together. `symbols` lists the symbols by code length, then in symbol
/// order: the leaves of the tree level by level, left to right. Its index is the
/// leaf's position, not the symbol, and it stores the symbol's number: `symbols[0]` is
/// 5, `F`.
///
/// `N` is the size of the alphabet and `BITS` the longest code, so that both arrays
/// are exactly the code's size and a code can be a constant.
///
/// `symbols` always has `N` entries, but `counts` only counts the symbols that have a
/// code. A symbol of length 0 has none: it is not counted and has no place in
/// `symbols`. So the sum of `counts` is the number of coded symbols, which is `N` only
/// when every symbol has a code, as in the example and in the fixed codes. A dynamic
/// block often leaves symbols out: one whose data is only `abc`, with no match, codes
/// four literal/length symbols, `'a'`, `'b'`, `'c'` and the end of the block, each with
/// 2 bits. Its `Huffman<288, 15>` holds four 2-bit codes, and leaves the 284 entries
/// of `symbols` past them at 0:
///
/// ```text
/// counts    [0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
/// symbols   [97, 98, 99, 256, 0, 0, ..., 0]
/// ```
///
/// [`Huffman::decode`] never reads past the coded symbols: it stops at the first length
/// whose codes the bits read are among.
pub struct Huffman<const N: usize, const BITS: usize> {
    counts: [u16; BITS],
    symbols: [u16; N],
}

impl<const N: usize, const BITS: usize> Huffman<N, BITS> {
    /// Builds the code from `lengths`, one code length per symbol, at most `BITS`, 0
    /// for a symbol with no code.
    ///
    /// Refuses lengths that no prefix code can have, and lengths that leave some bit
    /// strings unused (an incomplete code). With `lone`, an incomplete code is accepted
    /// if it has no symbol, or a single symbol with a 1-bit code: that is how a block
    /// with no match, or a single distance, writes its distance code.
    ///
    /// A `const fn`, for the codes of a fixed block, so it loops with `while`.
    pub const fn new(lengths: &[u8], lone: bool) -> Result<Self, Error> {
        // indexed by code length, 0 for the symbols with no code
        let all = length_counts(lengths);
        // the codes left unused at each length
        let mut left = 1i32;
        let mut bits = 1;
        while bits <= MAX_BITS {
            if bits > BITS && all[bits] != 0 {
                return Err(Error::InvalidDeflateCode);
            }
            left = (left << 1) - all[bits] as i32;
            if left < 0 {
                return Err(Error::InvalidDeflateCode);
            }
            bits += 1;
        }
        let coded = lengths.len() - all[0] as usize;
        if left > 0 && !(lone && coded == all[1] as usize) {
            return Err(Error::InvalidDeflateCode);
        }
        let mut counts = [0; BITS];
        // where the symbols of each length start in `symbols`
        let mut starts = [0usize; MAX_BITS + 1];
        let mut bits = 1;
        while bits <= BITS {
            counts[bits - 1] = all[bits];
            if bits < MAX_BITS {
                starts[bits + 1] = starts[bits] + all[bits] as usize;
            }
            bits += 1;
        }
        let mut symbols = [0; N];
        let mut symbol = 0;
        while symbol < lengths.len() {
            let length = lengths[symbol] as usize;
            if length != 0 {
                symbols[starts[length]] = symbol as u16;
                starts[length] += 1;
            }
            symbol += 1;
        }
        Ok(Self { counts, symbols })
    }

    /// Reads one symbol, a bit at a time.
    ///
    /// With the code of [`Huffman`]'s example, the bits `000111110` are three codes one
    /// after the other, with nothing between them to say where one ends:
    ///
    /// ```text
    /// 00 | 011 | 1110
    /// F    B     G
    /// ```
    ///
    /// All `decode` has is the two arrays of that code:
    ///
    /// ```text
    /// counts    [0, 1, 5, 2]
    /// symbols   [5, 0, 1, 2, 3, 4, 6, 7]   F, A, B, C, D, E, G, H
    /// ```
    ///
    /// The codes of one length are consecutive numbers, in symbol order:
    ///
    /// ```text
    /// length   codes                       symbols
    /// 1        none
    /// 2        00                          F
    /// 3        010  011  100  101  110     A  B  C  D  E
    /// 4        1110 1111                   G  H
    /// ```
    ///
    /// So the codes of a length are just a range, from `min` to `max`, and the reader
    /// needs no list of them. It reads one bit at a time, the bits read so far making a
    /// number, `value`, and for each length:
    ///
    /// 1. range: `min` is the length's first code, and `max` is `min + count - 1`,
    ///    `count` being its number of codes, from `counts`;
    /// 2. check: if `min <= value <= max`, the bits read are a whole code. Its offset,
    ///    `value - min`, is its place among the codes of that length, so its symbol is
    ///    the one at that place in `symbols`, after the symbols of the shorter codes:
    ///    at `cursor + value - min`, `cursor` being the number of shorter codes;
    /// 3. next length: otherwise, it reads one more bit. No code is the start of
    ///    another, so no longer code starts with a code of this length: they all start
    ///    with `max + 1`, the first pattern of this length that is not a code. The first
    ///    code one bit longer is that pattern followed by a 0, and a 0 bit added at the
    ///    end doubles a number, so the next length's `min` is `(max + 1) * 2`. The 3-bit
    ///    codes end at `110`, 6; `111`, 7, is not a code; so the 4-bit codes start at
    ///    `1110`, (6 + 1) * 2 = 14.
    ///
    /// Reading `000111110` from its first bit, with `min`, `max` and `value` as numbers:
    ///
    /// ```text
    /// bits   length   min   max   value   result
    /// 0      1        no codes            one more bit
    /// 00     2        0     0     0       cursor 0 + offset 0: symbols[0] = F
    /// 0      1        no codes            one more bit
    /// 01     2        0     0     1       past max: one more bit
    /// 011    3        2     6     3       cursor 1 + offset 1: symbols[2] = B
    /// 1      1        no codes            one more bit
    /// 11     2        0     0     3       past max: one more bit
    /// 111    3        2     6     7       past max: one more bit
    /// 1110   4        14    15    14      cursor 6 + offset 0: symbols[6] = G
    /// ```
    pub fn decode(&self, reader: &mut Reader) -> Result<Symbol, Error> {
        let mut value = 0;
        // the first code of this length
        let mut min = 0;
        // where this length's symbols start in `symbols`, after those of shorter codes
        let mut cursor = 0;
        for count in &self.counts {
            let count = usize::from(*count);
            value = (value << 1) | reader.take_bits(1)?;
            if count > 0 {
                let max = min + count - 1;
                if (min..=max).contains(&value) {
                    return Ok(usize::from(self.symbols[cursor + value - min]));
                }
            }
            // (max + 1) * 2, written so that it holds for a length with no code too
            min = (min + count) * 2;
            cursor += count;
        }
        Err(Error::InvalidDeflateCode)
    }
}

/// Huffman code of a symbol. `bits` holds the code bit-reversed, first bit lowest, as
/// it is written: RFC 1951 gives a code as a number whose first bit is the highest.
#[derive(Clone, Copy)]
pub struct Code {
    pub bits: u16,
    pub length: u8,
}

/// Builds the canonical code of each symbol from `lengths` (RFC 1951 section 3.2.2).
/// Codes of one length are consecutive numbers in symbol order, shorter codes first.
///
/// The codes fill an array that fits the largest alphabet, so that the fixed codes can
/// be constants: the entries past `lengths` stay empty. A `const fn`, so it loops with
/// `while`.
pub const fn codes(lengths: &[u8]) -> [Code; LITERAL_SYMBOLS] {
    let mut counts = length_counts(lengths);
    counts[0] = 0;
    // the first code of each length
    let mut next = [0u16; MAX_BITS + 1];
    let mut bits = 1;
    while bits <= MAX_BITS {
        next[bits] = (next[bits - 1] + counts[bits - 1]) << 1;
        bits += 1;
    }
    let mut codes = [Code { bits: 0, length: 0 }; LITERAL_SYMBOLS];
    let mut symbol = 0;
    while symbol < lengths.len() {
        let length = lengths[symbol];
        if length != 0 {
            let code = next[length as usize];
            next[length as usize] += 1;
            codes[symbol] = Code {
                bits: code.reverse_bits() >> (16 - length as u32),
                length,
            };
        }
        symbol += 1;
    }
    codes
}

/// Computes the code lengths of an optimal prefix code with no code longer than `limit`
/// bits, where symbol `n` is used `counts[n]` times. A symbol never used gets length 0.
///
/// Optimal means that the symbols, coded, take the fewest bits: each symbol takes its
/// count times its code length. Huffman's algorithm finds such lengths but may need
/// codes longer than `limit`; the package-merge algorithm, used here, never does.
///
/// Why it works:
///
/// A 1-bit code takes half of all bit strings, a 2-bit code a quarter, and so on. In a
/// complete code, which leaves no bit string unused, these shares add up to 1.
///
/// Give each symbol `limit` coins, worth a half, a quarter, and so on down to the
/// `limit`-th halving, each costing the symbol's count. A symbol with a code of `L` bits
/// takes its `L` largest coins: a half, a quarter, ..., down to its own share of the bit
/// strings, so together they are worth 1 minus that share. Over `n` symbols, the shares
/// add up to 1, so the coins taken add up to `n - 1`, and they cost each symbol's count
/// times its code length: the bits of the coded symbols. So the cheapest coins worth
/// `n - 1` give the optimal code lengths, and as a symbol has `limit` coins, no code is
/// longer than `limit` bits.
///
/// How it finds the cheapest coins:
///
/// It goes from the smallest coins up. Round 0 lists the smallest coin of each used
/// symbol, the cheapest first. Each next round pairs up the list of the round before,
/// first with second, third with fourth and so on, into packages worth twice as much,
/// and drops an odd last item; it then merges these packages with the symbols' coins
/// of that worth, the cheapest first, a coin before a package of the same cost. After
/// `limit - 1` rounds every item is worth a half, so the `2n - 2` cheapest are worth
/// `n - 1`. A symbol's code length is the number of times it appears in them.
///
/// For example, with symbols `A` to `E` used 1, 1, 2, 4 and 8 times and a limit of 4.
/// A package is named after what it holds, then its cost: `CAB4` holds a coin of `C`
/// and the package `AB2`, and costs 4:
///
/// ```text
/// round  worth   items, the cheapest first
/// 0      1/16    A1  B1  C2   D4  E8
/// 1      1/8     A1  B1  C2   AB2  D4   CD6   E8
/// 2      1/4     A1  B1  C2   AB2  D4   CAB4  E8    DCD10
/// 3      1/2     A1  B1  C2   AB2  D4   CAB4  E8    DCAB8  EDCD18
/// ```
///
/// In round 1, `E8` has no pair and is dropped. Round 3 has 9 items: with 5 symbols the
/// 2 x 5 - 2 = 8 cheapest are kept, and `EDCD18` is dropped. In the 8 items kept:
///
/// ```text
/// symbol   appears in                code length
/// A        A1  AB2  CAB4  DCAB8      4
/// B        B1  AB2  CAB4  DCAB8      4
/// C        C2  CAB4  DCAB8           3
/// D        D4  DCAB8                 2
/// E        E8                        1
/// ```
///
/// That is the Huffman code of these counts: a limit of 4 does not cut it. With a limit
/// of 3, round 2 is the last, and its 8 items are all kept. `DCD10` holds `D4` and
/// `CD6`, so `D` appears in it twice: every symbol but `E` then has a 3-bit code, and
/// the coded symbols take 32 bits instead of 30, the price of the limit.
///
/// A code with fewer than two symbols would leave some bit strings unused, so, as zlib
/// does, the first unused symbols then get a code too, as if used once: counts
/// `[0, 5, 0]` give the lengths `[1, 1, 0]`.
pub fn code_lengths(counts: &[u32], limit: usize) -> Vec<u8> {
    let mut leaves: Vec<(u64 /* cost */, Vec<usize> /* symbols */)> = counts
        .iter()
        .enumerate()
        .filter(|(_, count)| **count != 0)
        .map(|(symbol, count)| (u64::from(*count), vec![symbol]))
        .collect();
    for (symbol, count) in counts.iter().enumerate() {
        if leaves.len() < 2 && *count == 0 {
            leaves.push((1, vec![symbol]));
        }
    }
    leaves.sort();
    let mut items = leaves.clone();
    for _ in 1..limit {
        let packages = items
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| (pair[0].0 + pair[1].0, [&pair[0].1[..], &pair[1].1].concat()));
        let mut merged = leaves.clone();
        merged.extend(packages);
        merged.sort_by_key(|(weight, _)| *weight);
        items = merged;
    }
    let mut lengths = vec![0; counts.len()];
    for (_, symbols) in items.iter().take(2 * leaves.len() - 2) {
        for symbol in symbols {
            lengths[*symbol] += 1;
        }
    }
    lengths
}

#[cfg(test)]
mod tests {
    use crate::{huffman::code_lengths, test_data::noise};

    /// Share of the code space the code of `lengths` uses, in units of `2^-limit`: a
    /// complete code sums to `1 << limit`.
    fn kraft(lengths: &[u8], limit: usize) -> usize {
        let coded = lengths.iter().filter(|length| **length != 0);
        coded
            .map(|length| 1 << (limit - usize::from(*length)))
            .sum()
    }

    #[test]
    fn code_lengths_are_those_of_a_huffman_code_when_the_limit_allows() {
        assert_eq!(code_lengths(&[1, 1, 2, 4, 8], 15), [4, 4, 3, 2, 1]);
        assert_eq!(code_lengths(&[0, 5, 0, 5, 5, 5], 15), [0, 2, 0, 2, 2, 2]);
        assert_eq!(code_lengths(&[9, 0, 1], 15), [1, 0, 1]);
    }

    #[test]
    fn code_lengths_are_complete_within_the_limit() {
        // counts that grow like Fibonacci numbers give the longest Huffman codes
        let fibonacci = |symbols: usize| {
            let mut counts = vec![1u32, 1];
            while counts.len() < symbols {
                counts.push(counts[counts.len() - 1] + counts[counts.len() - 2]);
            }
            counts
        };
        let uneven = |symbols: usize| -> Vec<u32> {
            noise(symbols, 3)
                .iter()
                .map(|b| u32::from(*b) * u32::from(*b))
                .collect()
        };
        let cases = [
            (fibonacci(19), 7),
            (fibonacci(30), 15),
            (fibonacci(40), 15),
            (uneven(19), 7),
            (uneven(30), 15),
            (uneven(286), 15),
            (vec![1; 286], 15),
            (vec![1; 19], 7),
            (vec![1; 128], 7),
        ];
        for (counts, limit) in cases {
            let lengths = code_lengths(&counts, limit);
            let case = format!("{} symbols at {limit}", counts.len());
            assert!(
                lengths.iter().all(|length| usize::from(*length) <= limit),
                "{case}"
            );
            assert_eq!(kraft(&lengths, limit), 1 << limit, "{case}");
            for (count, length) in counts.iter().zip(&lengths) {
                assert_eq!(*count == 0, *length == 0, "{case}");
            }
        }
    }

    // the example of the `code_lengths` doc
    #[test]
    fn code_lengths_are_cut_by_the_limit() {
        assert_eq!(code_lengths(&[1, 1, 2, 4, 8], 4), [4, 4, 3, 2, 1]);
        assert_eq!(code_lengths(&[1, 1, 2, 4, 8], 3), [3, 3, 3, 3, 1]);
        assert_eq!(code_lengths(&[0, 5, 0], 15), [1, 1, 0]);
    }

    #[test]
    fn a_code_has_two_symbols_at_least() {
        assert_eq!(code_lengths(&[0, 0, 0, 0], 15), [1, 1, 0, 0]);
        assert_eq!(code_lengths(&[0, 0, 0, 6], 15), [1, 0, 0, 1]);
        assert_eq!(code_lengths(&[6, 0, 0, 0], 15), [1, 1, 0, 0]);
    }
}
