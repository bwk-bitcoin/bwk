//! The literal/length alphabet (RFC 1951 section 3.2.5): the symbols a fixed or dynamic
//! block writes for its literals, the lengths of its matches and its end.
//!
//! An alphabet is a numbered list of symbols, counted from 0: symbol `n` is index `n`
//! in its tables. A symbol is not a byte, its alphabet gives it its meaning.

/// Symbols count of the literal/length alphabet:
///
/// ```text
/// symbol       meaning
/// 0 to 255     the literal byte of that value
/// 256          the end of the block (END_OF_BLOCK)
/// 257 to 285   a match length (LENGTH_BASE), then a symbol of the distance alphabet
/// 286, 287     never used, but they take part in the fixed code
/// ```
///
/// Sharing one alphabet between literals and lengths is what tells a reader which
/// token comes next, with no flag bit: it reads one symbol, and that symbol says. For
/// instance, `abcabcabc` is these symbols, one after another:
///
/// ```text
/// symbol  alphabet         the reader
/// 97      literal/length   writes the byte 'a'
/// 98      literal/length   writes the byte 'b'
/// 99      literal/length   writes the byte 'c'
/// 260     literal/length   a length: 6, then reads a distance symbol
/// 2       distance         a distance: 3, so copies 6 bytes from 3 back, abcabc
/// 256     literal/length   ends the block
/// ```
///
/// How each symbol is then written as bits depends on the block: `fixed` and `dynamic`.
pub const LITERAL_SYMBOLS: usize = 288;
/// The literal/length symbol that ends a block.
pub const END_OF_BLOCK: usize = 256;

/// Smallest length of each length symbol: symbol `257 + n` has base `LENGTH_BASE[n]`
/// and `LENGTH_EXTRA[n]` extra bits. The length symbols start at 257 in their alphabet,
/// so their tables start at index 0 with symbol 257: symbol 260 is index 3, base 6.
///
/// A match copies 3 to 258 bytes: 256 lengths, too many to give each its own symbol.
/// So a length symbol stands for a range of lengths, and the extra bits written right
/// after its code pick the length in that range: the length is the symbol's base plus
/// the number in its extra bits. The extra bits are a plain number, lowest bit first,
/// not Huffman coded. Short lengths, the most common, get a symbol each; then a range
/// doubles every 4 symbols, and its extra bits grow by one:
///
/// ```text
/// symbol extra length       symbol extra length       symbol extra length
/// 257    0     3            267    1     15-16        277    4     67-82
/// 258    0     4            268    1     17-18        278    4     83-98
/// 259    0     5            269    2     19-22        279    4     99-114
/// 260    0     6            270    2     23-26        280    4     115-130
/// 261    0     7            271    2     27-30        281    5     131-162
/// 262    0     8            272    2     31-34        282    5     163-194
/// 263    0     9            273    3     35-42        283    5     195-226
/// 264    0     10           274    3     43-50        284    5     227-257
/// 265    1     11-12        275    3     51-58        285    0     258
/// 266    1     13-14        276    3     59-66
/// ```
///
/// Symbol 284 could reach 258 with its 5 extra bits, but 258, the longest match, has a
/// symbol of its own, 285, with no extra bits.
///
/// To write a length, take the last symbol whose base is at most the length, write the
/// symbol's code, then `length - base` in the symbol's extra bits. To read one, read
/// the symbol, then its extra bits, and add them to its base. The distance comes right
/// after, written and read the same way (`DISTANCE_BASE` in `distance`). For instance,
/// a match of 13 bytes from 14 back:
///
/// ```text
/// field                 value   so
/// length symbol         266     lengths 13 to 14, 1 extra bit
/// length extra bits     0       length 13 + 0 = 13
/// distance symbol       7       distances 13 to 16, 2 extra bits
/// distance extra bits   1       distance 13 + 1 = 14
/// ```
pub const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
/// Extra bits count of each length symbol, see [`LENGTH_BASE`].
pub const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
