//! The distance alphabet (RFC 1951 section 3.2.5): the symbol a match writes for its
//! distance, right after its length (`literal_length`).

/// Symbols count of the distance alphabet: symbols 0 to 29 are distances
/// ([`DISTANCE_BASE`]), 30 and 31 are never used but take part in the fixed code.
pub const DISTANCE_SYMBOLS: usize = 32;

/// Smallest distance of each distance symbol: symbol `n` has base `DISTANCE_BASE[n]`
/// and `DISTANCE_EXTRA[n]` extra bits. The distance alphabet starts at symbol 0, so
/// symbol `n` is index `n`: symbol 2 is index 2, base 3. The extra bits are written and
/// read as those of a length (`LENGTH_BASE` in `literal_length`). A match copies from
/// 1 to 32768 bytes back, and a range doubles every 2 symbols:
///
/// ```text
/// symbol extra distance     symbol extra distance     symbol extra distance
/// 0      0     1            10     4     33-48        20     9     1025-1536
/// 1      0     2            11     4     49-64        21     9     1537-2048
/// 2      0     3            12     5     65-96        22     10    2049-3072
/// 3      0     4            13     5     97-128       23     10    3073-4096
/// 4      1     5-6          14     6     129-192      24     11    4097-6144
/// 5      1     7-8          15     6     193-256      25     11    6145-8192
/// 6      2     9-12         16     7     257-384      26     12    8193-12288
/// 7      2     13-16        17     7     385-512      27     12    12289-16384
/// 8      3     17-24        18     8     513-768      28     13    16385-24576
/// 9      3     25-32        19     8     769-1024     29     13    24577-32768
/// ```
pub const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
/// Extra bits count of each distance symbol, see [`DISTANCE_BASE`].
pub const DISTANCE_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
