use std::collections::{BTreeMap, BTreeSet};

use crate::{
    bits::Writer,
    distance,
    distance::{DISTANCE_BASE, DISTANCE_EXTRA},
    dynamic::Dynamic,
    fixed::{fixed_lengths, FIXED_DISTANCE_CODES, FIXED_LITERAL_CODES},
    huffman::{codes, Code, Symbol},
    literal_length,
    literal_length::{END_OF_BLOCK, LENGTH_BASE, LENGTH_EXTRA},
    BlockType,
};

/// Window size, in bytes, of a decoder of these streams: zlib's `wbits=10`.
const WINDOW: usize = 1024;
/// Largest distance a match copies from. The window allows 1024, but zlib reserves 262
/// bytes of it for its look-ahead and never writes a longer distance, so no decoder in
/// use is known to have been fed one.
pub const MAX_DISTANCE: usize = WINDOW - 262;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
/// Most earlier positions compared when looking for a match.
const MAX_CANDIDATES: usize = 128;
/// Tokens per block: [`deflate`] cuts a new block after this many, so a payload of fewer
/// tokens is a single block. Each block gets the codes that suit its own tokens. Lazy
/// matching may push one token past the limit.
const BLOCK_TOKENS: usize = 16383;
/// Symbols count a block may use in the literal/length code, then in the distance code.
const LITERAL_SYMBOLS: usize = END_OF_BLOCK + 1 + LENGTH_BASE.len();
const DISTANCE_SYMBOLS: usize = DISTANCE_BASE.len();

/// Compresses `data` into a raw deflate stream (RFC 1951): no zlib header, no checksum.
///
/// A decoder with a 1024-byte window inflates it, like what zlib writes at `wbits=-10`.
/// The output is deterministic: the same `data` always gives the same stream.
pub fn deflate(data: &[u8]) -> Vec<u8> {
    let mut writer = Writer::default();
    let mut matcher = Matcher::new(data);
    let mut tokens = Vec::with_capacity(BLOCK_TOKENS);
    loop {
        let start = matcher.byte_cursor;
        tokens.clear();
        while tokens.len() < BLOCK_TOKENS && !matcher.is_done() {
            matcher.tokenize_next(&mut tokens);
        }
        Block::new(
            &data[start..matcher.byte_cursor],
            &tokens,
            matcher.is_done(),
        )
        .write(&mut writer);
        if matcher.is_done() {
            return writer.finish();
        }
    }
}

/// A literal byte, or a match that copies earlier bytes. Unlike the `<distance, length,
/// next byte>` of LZ77, a match carries no byte: literals and matches simply alternate
/// as the data needs, so `abcabcabc` is three literals and one match, which overlaps
/// the bytes it writes:
///
/// ```text
/// a | b | c | match length 6, distance 3
///             copies abc, then the abc it just wrote
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    Literal(u8),
    Match(Match),
}

/// A copy of earlier bytes: `length` bytes, starting `distance` bytes before the
/// current position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Match {
    /// Number of bytes copied, 3 to 258.
    length: usize,
    /// How far back the copy starts, relative to the current position, 1 to
    /// [`MAX_DISTANCE`]: 1 is the byte just before it. Not an index in the input: at
    /// position 14, a match from position 0 has a distance of 14 - 0 = 14.
    distance: usize,
}

/// Cuts `input` into literal and match tokens, from start to end.
///
/// The matcher walks `input` one position at a time, and at each position looks for
/// an earlier position where the same bytes start: then the bytes here can be written
/// as a copy of those, a match. How it finds one:
///
/// 1. A match is 3 bytes long at least ([`MIN_MATCH`]), so it can only start at an
///    earlier position where the same 3 bytes start as here.
/// 2. `positions` gives, for each sequence of 3 bytes, the set of indexes where it
///    occurred so far, ordered from oldest to newest. Every position the matcher
///    passes is added to it.
/// 3. For each earlier position where the 3 bytes here start too, the matcher compares
///    the bytes from there with the bytes from here, byte by byte, until a byte differs
///    or 258 bytes are equal ([`MAX_MATCH`]). The number of equal bytes is the length
///    of that match.
/// 4. It tries these positions newest first, 128 at most ([`MAX_CANDIDATES`]), and only
///    those at most 762 bytes back ([`MAX_DISTANCE`]). It keeps the longest match;
///    between two of the same length, the nearest.
/// 5. With a match, it writes the match, its length and its distance back, and jumps
///    past the bytes it covers: it searches from none of them, but adds them all to
///    `positions`. With no match, it writes the byte as a literal and moves on by one.
///
/// Before it writes a match, the matcher checks whether starting one byte later gives a
/// longer one (lazy matching, [`Matcher::tokenize_next`]). If so, it writes the current
/// byte as a literal and keeps the longer match, then checks the byte after the same
/// way. A match of 258 bytes cannot be beaten, and is written at once.
///
/// Example:
///
/// ```text
/// position  0  1  2  3  4  5  6  7  8  9  10 11 12 13 14 15 16 17 18 19 20
/// byte      b  c  d  e  f  g  W  a  b  c  d  e  X  a  b  c  d  e  f  g  Z
/// ```
///
/// Positions 0 to 7: none of the 3 bytes starting there was seen before, so there is
/// no match. The matcher writes the literals `b c d e f g W a`, and adds each position
/// to `positions`: `bcd` at 0, `cde` at 1, and so on up to `abc` at 7.
///
/// Position 8, `bcdeX` from here: `bcd` was seen at 0. From 0, `bcdef` and `bcdeX` are
/// equal for 4 bytes, a match of 4 bytes from 8 back. One byte later, at position 9,
/// `cde` was seen at 1, where `cdef` and `cdeX` are equal for 3 bytes: not longer. So
/// the matcher writes `L4 D8` and jumps to 12, adding 8 to 11 to `positions`.
///
/// Position 12, `Xab` from here: never seen before, so it writes the literal `X`.
///
/// Position 13, `abcdefgZ` from here: `abc` was seen at 7, where `abcdeX` and `abcdef`
/// are equal for 5 bytes. One byte later, at position 14, `bcdefgZ` from here: `bcd`
/// was seen at 0 and 8, and the matcher compares from each, newest first:
///
/// ```text
/// positions of bcd: [0, 8]
///
/// from   bytes there   equal to bcdefgZ for
/// 8      bcdeXab...    4 bytes, bcde
/// 0      bcdefgW...    6 bytes, bcdefg: the longest, 14 back
/// ```
///
/// 6 bytes beat 5, so it writes the literal `a` and keeps the match from 14. One more
/// byte later, at position 15, `cde` was seen at 1 and 9, where `cdefgZ` is equal for 5
/// and 3 bytes: not longer than 6. So it writes `L6 D14` and jumps to 20, adding 14 to
/// 19 to `positions`.
///
/// Position 20: only `Z` is left, fewer than 3 bytes, so no match: the literal `Z`.
///
/// So `bcdefgWabcdeXabcdefgZ` becomes:
///
/// ```text
/// b c d e f g W a | L4 D8 | X | a | L6 D14 | Z
/// ```
struct Matcher<'a> {
    input: &'a [u8],
    /// Position of the next byte to tokenize.
    byte_cursor: usize,
    /// For each sequence of 3 bytes, the indexes in `input` where it occurred before
    /// `byte_cursor`, oldest first: where a match for these 3 bytes can start. In the
    /// example, at position 14, `bcd` maps to `[0, 8]`.
    positions: BTreeMap<[u8; MIN_MATCH], BTreeSet<usize>>,
}

impl<'a> Matcher<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            byte_cursor: 0,
            positions: BTreeMap::new(),
        }
    }

    fn is_done(&self) -> bool {
        self.byte_cursor == self.input.len()
    }

    /// Appends the next token, preceded by literals if lazy matching produces any: when
    /// the match found one byte further is longer, that byte is written as a literal
    /// and the longer match is taken.
    fn tokenize_next(&mut self, tokens: &mut Vec<Token>) {
        let mut found = self.longest_match(self.byte_cursor);
        self.add_position(self.byte_cursor);
        while let Some(current) = found {
            if current.length == MAX_MATCH {
                break;
            }
            match self.longest_match(self.byte_cursor + 1) {
                Some(next) if next.length > current.length => {
                    tokens.push(Token::Literal(self.input[self.byte_cursor]));
                    self.byte_cursor += 1;
                    self.add_position(self.byte_cursor);
                    found = Some(next);
                }
                _ => break,
            }
        }
        let Some(found) = found else {
            tokens.push(Token::Literal(self.input[self.byte_cursor]));
            self.byte_cursor += 1;
            return;
        };
        tokens.push(Token::Match(found));
        for at in self.byte_cursor + 1..self.byte_cursor + found.length {
            self.add_position(at);
        }
        self.byte_cursor += found.length;
    }

    /// Finds the longest match for the bytes at `at` among the earlier `positions`.
    /// Among equally long matches, the nearest wins.
    fn longest_match(&self, at: usize) -> Option<Match> {
        let ahead = self.input.get(at..)?;
        let limit = ahead.len().min(MAX_MATCH);
        let earlier = self.positions.get(ahead.first_chunk::<MIN_MATCH>()?)?;
        let mut best: Option<Match> = None;
        for candidate in earlier.iter().rev().take(MAX_CANDIDATES) {
            if at - candidate > MAX_DISTANCE {
                break;
            }
            let length = self.input[*candidate..]
                .iter()
                .zip(&ahead[..limit])
                .take_while(|(earlier, ahead)| earlier == ahead)
                .count();
            if best.is_none_or(|best| length > best.length) {
                best = Some(Match {
                    length,
                    distance: at - candidate,
                });
                if length == limit {
                    break;
                }
            }
        }
        best
    }

    /// Adds `at` to `positions`, so later matches can copy from it.
    fn add_position(&mut self, at: usize) {
        if let Some(bytes) = self.input[at..].first_chunk::<MIN_MATCH>() {
            self.positions.entry(*bytes).or_default().insert(at);
        }
    }
}

/// Code lengths of the literal/length code and of the distance code of a fixed block.
const FIXED_LENGTHS: (
    [u8; literal_length::LITERAL_SYMBOLS], /* literal/length */
    [u8; distance::DISTANCE_SYMBOLS],      /* distance */
) = fixed_lengths();
/// Number of bits the symbols of an alphabet take once coded: symbol `n` is used
/// `counts[n]` times and its code is `lengths[n]` bits long.
fn coded_bits(counts: &[u32], lengths: &[u8]) -> u64 {
    let symbols = counts.iter().zip(lengths);
    symbols
        .map(|(count, length)| u64::from(*count) * u64::from(*length))
        .sum()
}

/// Finds the symbol of a length or distance `value`: the last symbol whose base is at
/// most `value`, as its index in `bases`. The difference goes in the symbol's extra
/// bits. For the match of [`LENGTH_BASE`]'s example, 13 bytes from 14 back, length 13
/// is index 9, symbol 257 + 9 = 266, base 13, with extra bits 0; distance 14 is symbol
/// 7, base 13, with extra bits 1.
fn symbol(bases: &[u16], value: usize) -> Symbol {
    bases.partition_point(|base| usize::from(*base) <= value) - 1
}

/// A run of tokens, written as one block of whichever type takes the fewest bits:
/// stored, fixed or dynamic ([`BlockType`] draws each).
///
/// [`Block::write`] counts the bits of each type, after the 3 header bits all of them
/// have:
///
/// - stored: the padding to the next byte, `LEN` and `NLEN` (32 bits), then the input
///   bytes, 8 bits each. Not possible past 65535 bytes, the most `LEN` can say;
/// - fixed: each token in the fixed trees (`fixed`), with its extra bits, then the end
///   of block;
/// - dynamic: the trees [`Dynamic`] chooses for the tokens, then each token in those
///   trees, with its extra bits, then the end of block.
///
/// Fixed wins a tie with dynamic, and either wins a tie with stored.
///
/// For example, with the inputs of the `fixed` and `dynamic` docs, and 300 random
/// bytes (those of the test `stores_an_incompressible_block_as_is`), each as the first
/// block of a stream:
///
/// ```text
///                   abcabcabc   bbbbabccbdbaddbdacaaaccd   300 random bytes
/// stored            109         229                        2437
/// fixed             43          187                        2529
/// dynamic, trees    122         114                        562
/// dynamic, tokens   13          56                         2219
/// dynamic, total    135         170                        2781
/// written as        fixed       dynamic                    stored
/// ```
///
/// - `abcabcabc` is 4 tokens: `'a'`, `'b'` and `'c'` take 8 bits each in the fixed
///   trees, `L6` 7, `D3` 5 and the end of block 7, 43 bits. Its trees would cost more
///   than they save, and storing it takes 5 bits of padding, 32 then 9 x 8.
/// - `bbbbabccbdbaddbdacaaaccd` is mostly 4 letters, which its own trees code in 2 or 3
///   bits instead of 8: that saves more than the trees cost.
/// - The random bytes repeat nothing, so are 300 literals, and the fixed trees take 9
///   bits for the bytes 144 to 255: the bytes as they are take the fewest bits.
struct Block<'a> {
    /// The input bytes the tokens stand for, which a stored block writes as they are.
    raw: &'a [u8],
    tokens: &'a [Token],
    /// Whether this is the last block of the stream (`BFINAL`).
    block_final: bool,
    /// How often the block uses each literal/length symbol, end of block included.
    literal_counts: [u32; LITERAL_SYMBOLS],
    /// How often the block uses each distance symbol.
    distance_counts: [u32; DISTANCE_SYMBOLS],
    /// Total extra bits of the matches' lengths and distances.
    extra_bits: u64,
}

impl<'a> Block<'a> {
    fn new(raw: &'a [u8], tokens: &'a [Token], block_final: bool) -> Self {
        let mut literal_counts = [0; LITERAL_SYMBOLS];
        let mut distance_counts = [0; DISTANCE_SYMBOLS];
        let mut extra_bits = 0u64;
        literal_counts[END_OF_BLOCK] = 1;
        for token in tokens {
            match token {
                Token::Literal(byte) => literal_counts[usize::from(*byte)] += 1,
                Token::Match(Match { length, distance }) => {
                    let len = symbol(&LENGTH_BASE, *length);
                    let dist = symbol(&DISTANCE_BASE, *distance);
                    literal_counts[END_OF_BLOCK + 1 + len] += 1;
                    distance_counts[dist] += 1;
                    extra_bits += u64::from(LENGTH_EXTRA[len]) + u64::from(DISTANCE_EXTRA[dist]);
                }
            }
        }
        Self {
            raw,
            tokens,
            block_final,
            literal_counts,
            distance_counts,
            extra_bits,
        }
    }

    /// Bits of the tokens and the end of block in the codes of `literals` and
    /// `distances`, extra bits included.
    fn tokens_bits(&self, literals: &[u8], distances: &[u8]) -> u64 {
        coded_bits(&self.literal_counts, literals)
            + coded_bits(&self.distance_counts, distances)
            + self.extra_bits
    }

    /// Bits of a stored block after its header, written from bit `bit_count` of a byte:
    /// padding to the next byte, `LEN` and `NLEN`, then the raw bytes. `None` when the
    /// raw bytes are too many for `LEN`.
    fn stored_bits(&self, bit_count: u32) -> Option<u64> {
        u16::try_from(self.raw.len()).ok().map(|len| {
            let padding = u64::from((8 - (bit_count + 3) % 8) % 8);
            padding + 32 + u64::from(len) * 8
        })
    }

    fn write(&self, writer: &mut Writer) {
        let fixed_bits = self.tokens_bits(&FIXED_LENGTHS.0, &FIXED_LENGTHS.1);
        let dynamic = Dynamic::new(&self.literal_counts, &self.distance_counts);
        let dynamic_bits = dynamic.bits() + self.tokens_bits(&dynamic.literals, &dynamic.distances);
        let stored_bits = self.stored_bits(writer.bit_count);

        writer.put_bits(usize::from(self.block_final), 1);
        if stored_bits.is_some_and(|bits| bits < fixed_bits && bits < dynamic_bits) {
            writer.put_bits(BlockType::Stored as usize, 2);
            self.write_stored(writer);
            return;
        }
        if dynamic_bits < fixed_bits {
            writer.put_bits(BlockType::Dynamic as usize, 2);
            dynamic.write(writer);
            let literals = codes(&dynamic.literals);
            self.write_tokens(writer, &literals, &codes(&dynamic.distances));
        } else {
            writer.put_bits(BlockType::Fixed as usize, 2);
            self.write_tokens(writer, &FIXED_LITERAL_CODES, &FIXED_DISTANCE_CODES);
        }
    }

    /// Writes `LEN`, `NLEN` and the raw bytes, `put_bytes` padding to the next byte first.
    fn write_stored(&self, writer: &mut Writer) {
        let len = self.raw.len() as u16;
        writer.put_bytes(&len.to_le_bytes());
        writer.put_bytes(&(!len).to_le_bytes());
        writer.put_bytes(self.raw);
    }

    /// Writes the tokens then the end of block in the codes of `literals` and
    /// `distances`.
    fn write_tokens(&self, writer: &mut Writer, literals: &[Code], distances: &[Code]) {
        for token in self.tokens {
            match token {
                Token::Literal(byte) => writer.put_code(literals[usize::from(*byte)]),
                Token::Match(Match { length, distance }) => {
                    let index = symbol(&LENGTH_BASE, *length);
                    writer.put_code(literals[END_OF_BLOCK + 1 + index]);
                    let extra = *length - usize::from(LENGTH_BASE[index]);
                    writer.put_bits(extra, u32::from(LENGTH_EXTRA[index]));
                    let index = symbol(&DISTANCE_BASE, *distance);
                    writer.put_code(distances[index]);
                    let extra = *distance - usize::from(DISTANCE_BASE[index]);
                    writer.put_bits(extra, u32::from(DISTANCE_EXTRA[index]));
                }
            }
        }
        writer.put_code(literals[END_OF_BLOCK]);
    }
}

#[cfg(test)]
mod tests {
    use miniz_oxide::inflate::decompress_to_vec;

    use crate::{
        deflate::{
            deflate, symbol, Block, Match, Matcher, Token, BLOCK_TOKENS, FIXED_LENGTHS,
            MAX_DISTANCE, MAX_MATCH, MIN_MATCH,
        },
        distance::DISTANCE_BASE,
        dynamic::Dynamic,
        inflate::inflate,
        literal_length::LENGTH_BASE,
        test_data::{noise, ramp, records},
    };

    const TEXT: &[u8] = b"the quick brown fox jumps over the lazy dog, ";

    fn corpus() -> Vec<Vec<u8>> {
        vec![
            vec![],
            b"a".to_vec(),
            b"ab".to_vec(),
            TEXT.repeat(4),
            vec![7; 5000],
            ramp(700),
            noise(3000, 1),
            records(40),
            records(900),
            // a key that comes back just within the reach of a match, then just beyond
            noise(MAX_DISTANCE, 9).repeat(4),
            noise(MAX_DISTANCE + 1, 9).repeat(4),
            // more tokens than a block takes
            [noise(20_000, 5), ramp(9000), noise(20_000, 5)].concat(),
        ]
    }

    fn tokens(data: &[u8]) -> Vec<Token> {
        let mut matcher = Matcher::new(data);
        let mut tokens = Vec::new();
        while !matcher.is_done() {
            matcher.tokenize_next(&mut tokens);
        }
        tokens
    }

    // inflated with the reach of the compressor as its window: a longer distance fails
    #[test]
    fn inflates_back_within_its_window() {
        for data in corpus() {
            let stream = deflate(&data);
            assert_eq!(
                inflate(&stream, data.len(), MAX_DISTANCE).as_ref(),
                Ok(&data),
                "{} bytes",
                data.len()
            );
        }
    }

    #[test]
    fn every_short_payload_inflates_back() {
        for len in 0..=600 {
            let payloads = [
                ramp(len),
                noise(len, len as u64),
                records(len / 50 + 1)[..len].to_vec(),
                ramp(len / 3 + 1).repeat(3),
            ];
            for data in payloads {
                let stream = deflate(&data);
                assert_eq!(
                    inflate(&stream, data.len(), MAX_DISTANCE),
                    Ok(data),
                    "{len} bytes"
                );
            }
        }
    }

    #[test]
    fn miniz_inflates_it() {
        for data in corpus() {
            assert_eq!(decompress_to_vec(&deflate(&data)).unwrap(), data);
        }
    }

    #[test]
    fn writes_the_shortest_streams_as_zlib_does() {
        assert_eq!(deflate(b""), [0x03, 0x00]);
        assert_eq!(deflate(b"a"), [0x4b, 0x04, 0x00]);
    }

    // the streams the `fixed` and `dynamic` docs take apart, then one whose match has
    // extra bits
    #[test]
    fn writes_the_documented_streams() {
        assert_eq!(deflate(b"abcabcabc"), [0x4b, 0x4c, 0x4a, 0x86, 0x20, 0x00]);
        assert_eq!(
            deflate(b"bbbbabccbdbaddbdacaaaccd"),
            [
                0x0d, 0xc1, 0x01, 0x01, 0x00, 0x00, 0x08, 0x83, 0xb0, 0xac, 0x1c, 0xfa, 0x67, 0xd0,
                0x6d, 0x8f, 0xe9, 0x1a, 0xb5, 0x10, 0xd0, 0x0e,
            ]
        );
        assert_eq!(
            deflate(b"Hello, world! Hello, world!"),
            [
                0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x51, 0x28, 0xcf, 0x2f, 0xca, 0x49, 0x51, 0x54,
                0x40, 0xe1, 0x01, 0x00,
            ]
        );
    }

    // the tokens the `Matcher` doc steps through
    #[test]
    fn cuts_the_documented_tokens() {
        let expected = [
            &b"bcdefgWa".map(Token::Literal)[..],
            &[Token::Match(Match {
                length: 4,
                distance: 8,
            })],
            &b"Xa".map(Token::Literal),
            &[
                Token::Match(Match {
                    length: 6,
                    distance: 14,
                }),
                Token::Literal(b'Z'),
            ],
        ]
        .concat();
        assert_eq!(tokens(b"bcdefgWabcdeXabcdefgZ"), expected);
    }

    // the examples of the `Block` doc: stored, fixed, dynamic tree and token bits
    #[test]
    fn counts_the_documented_block_bits() {
        let cases = [
            (b"abcabcabc".to_vec(), [109, 43, 122, 13]),
            (b"bbbbabccbdbaddbdacaaaccd".to_vec(), [229, 187, 114, 56]),
            (noise(300, 1), [2437, 2529, 562, 2219]),
        ];
        for (data, bits) in cases {
            let tokens = tokens(&data);
            let block = Block::new(&data, &tokens, true);
            let dynamic = Dynamic::new(&block.literal_counts, &block.distance_counts);
            assert_eq!(
                [
                    block.stored_bits(0).unwrap(),
                    block.tokens_bits(&FIXED_LENGTHS.0, &FIXED_LENGTHS.1),
                    dynamic.bits(),
                    block.tokens_bits(&dynamic.literals, &dynamic.distances),
                ],
                bits
            );
        }
    }

    // the example of the `symbol` doc
    #[test]
    fn finds_the_documented_symbols() {
        assert_eq!(symbol(&LENGTH_BASE, 13), 9);
        assert_eq!(symbol(&DISTANCE_BASE, 14), 7);
    }

    #[test]
    fn stores_an_incompressible_block_as_is() {
        let data = noise(300, 1);
        let stream = deflate(&data);
        assert_eq!(stream.len(), data.len() + 5);
        assert_eq!(stream[0], 0x01);
        assert_eq!(u16::from_le_bytes([stream[1], stream[2]]), 300);
        assert_eq!(u16::from_le_bytes([stream[3], stream[4]]), !300u16);
        assert_eq!(&stream[5..], &data[..]);
        assert_eq!(inflate(&stream, data.len(), MAX_DISTANCE), Ok(data));
    }

    // the lengths of what zlib writes at its level 9, with a window of 1024 bytes
    #[test]
    fn compresses_about_as_well_as_zlib() {
        let cases = [
            (TEXT.repeat(4), 49),
            (TEXT.repeat(200), 169),
            (vec![7; 5000], 22),
            (ramp(600), 278),
            (records(5), 221),
            (records(40), 1559),
            (records(900), 33479),
        ];
        for (data, zlib_len) in cases {
            let len = deflate(&data).len();
            assert!(
                len <= zlib_len * 101 / 100 + 2,
                "{} bytes to {len}, zlib to {zlib_len}",
                data.len()
            );
        }
    }

    #[test]
    fn matches_are_of_a_legal_length_and_within_reach() {
        for data in corpus() {
            let mut replayed = Vec::new();
            for token in tokens(&data) {
                match token {
                    Token::Literal(byte) => replayed.push(byte),
                    Token::Match(Match { length, distance }) => {
                        assert!((MIN_MATCH..=MAX_MATCH).contains(&length));
                        assert!((1..=MAX_DISTANCE.min(replayed.len())).contains(&distance));
                        for _ in 0..length {
                            replayed.push(replayed[replayed.len() - distance]);
                        }
                    }
                }
            }
            assert_eq!(replayed, data);
        }
    }

    #[test]
    fn a_key_within_reach_is_matched_and_one_beyond_is_not() {
        let within = tokens(&noise(MAX_DISTANCE, 9).repeat(2));
        assert!(within.contains(&Token::Match(Match {
            length: MAX_MATCH,
            distance: MAX_DISTANCE,
        })));
        let beyond = tokens(&noise(MAX_DISTANCE + 1, 9).repeat(2));
        assert!(beyond
            .iter()
            .all(|token| matches!(token, Token::Literal(_))));
    }

    #[test]
    fn a_long_payload_takes_several_blocks() {
        let data = [noise(20_000, 5), ramp(9000), noise(20_000, 5)].concat();
        assert!(tokens(&data).len() > 2 * BLOCK_TOKENS);
    }
}
