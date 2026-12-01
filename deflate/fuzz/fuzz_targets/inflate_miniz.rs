#![no_main]

use bwk_deflate::{
    inflate::{inflate, MAX_DISTANCE},
    Error,
};
use libfuzzer_sys::fuzz_target;
use miniz_oxide::inflate::{
    core::{
        decompress,
        inflate_flags::{
            TINFL_FLAG_STOP_ON_BLOCK_BOUNDARY, TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
        },
        BlockBoundaryState, DecompressorOxide,
    },
    TINFLStatus,
};

const MAX_LEN: usize = 1 << 16;
/// RFC 1951 lets a dynamic block declare up to 32 distance codes, but zlib and miniz
/// refuse more than 30.
const MINIZ_DISTANCE_CODES: u32 = 30;

enum Miniz {
    Inflated { bytes: Vec<u8>, read: usize },
    TooLarge,
    Refused,
    MoreDistanceCodes,
}

/// Inflates `data` with miniz into at most `max_len` bytes, one block at a time, to
/// check each block header for a distance codes count that bwk-deflate accepts and
/// miniz refuses.
fn miniz(data: &[u8], max_len: usize) -> Miniz {
    let mut decompressor = DecompressorOxide::new();
    let mut boundary = BlockBoundaryState::default();
    let mut bytes = vec![0; max_len + 1];
    let (mut read, mut written) = (0, 0);
    loop {
        if distance_codes(&boundary, &data[read..]) > MINIZ_DISTANCE_CODES {
            return Miniz::MoreDistanceCodes;
        }
        let (status, block_read, block_written) = decompress(
            &mut decompressor,
            &data[read..],
            &mut bytes,
            written,
            TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF | TINFL_FLAG_STOP_ON_BLOCK_BOUNDARY,
        );
        read += block_read;
        written += block_written;
        match status {
            TINFLStatus::BlockBoundary => {
                boundary = decompressor
                    .block_boundary_state()
                    .expect("miniz stopped at a block boundary");
            }
            TINFLStatus::Done if written <= max_len => {
                bytes.truncate(written);
                return Miniz::Inflated { bytes, read };
            }
            TINFLStatus::Done | TINFLStatus::HasMoreOutput => return Miniz::TooLarge,
            _ => return Miniz::Refused,
        }
    }
}

/// Distance codes count declared by the block that starts with the bits left in
/// `boundary` followed by `rest`. Returns 0 if the block is not dynamic.
fn distance_codes(boundary: &BlockBoundaryState, rest: &[u8]) -> u32 {
    let next = rest
        .iter()
        .take(2)
        .rev()
        .fold(0, |bits, byte| (bits << 8) | u32::from(*byte));
    let header = u32::from(boundary.bit_buf) | (next << boundary.num_bits);
    let block_type = (header >> 1) & 0b11;
    if block_type != 2 {
        return 0;
    }
    ((header >> 8) & 0b1_1111) + 1
}

fuzz_target!(|data: &[u8]| {
    let inflated = inflate(data, MAX_LEN, MAX_DISTANCE);
    match miniz(data, MAX_LEN) {
        Miniz::Inflated { bytes, read } if read == data.len() => assert_eq!(inflated, Ok(bytes)),
        // miniz stops at the last block and leaves what follows to its caller
        Miniz::Inflated { .. } => assert_eq!(inflated, Err(Error::TrailingDeflateData)),
        // miniz checks a block's codes only as it meets them, so the output may grow
        // past `MAX_LEN` before it finds the stream invalid, where `inflate` refuses it
        // first: a literal/length code with no end of block, for one. Each code takes a
        // bit at least and writes 258 bytes at most, so with room for that much, miniz
        // reaches the end of the stream or the fault.
        Miniz::TooLarge => match miniz(data, data.len() * 8 * 258) {
            Miniz::Refused => assert!(inflated.is_err()),
            Miniz::MoreDistanceCodes => {}
            _ => assert_eq!(inflated, Err(Error::InflatedTooLarge(MAX_LEN))),
        },
        Miniz::Refused => assert!(inflated.is_err()),
        Miniz::MoreDistanceCodes => {}
    }
});
