#![no_main]

use bwk_deflate::{deflate, inflate};
use libfuzzer_sys::fuzz_target;
use miniz_oxide::{deflate::compress_to_vec, inflate::decompress_to_vec};

/// Number of miniz compression levels, 0 to 10.
const MINIZ_LEVELS: u8 = 11;

fuzz_target!(|data: &[u8]| {
    let stream = deflate::deflate(data);
    assert_eq!(
        inflate::inflate(&stream, data.len(), deflate::MAX_DISTANCE).as_deref(),
        Ok(data)
    );
    assert_eq!(decompress_to_vec(&stream).unwrap(), data);

    // miniz writes what this deflate never does, distances up to 32 KiB among them
    let level = data.first().map_or(0, |byte| byte % MINIZ_LEVELS);
    let stream = compress_to_vec(data, level);
    assert_eq!(
        inflate::inflate(&stream, data.len(), inflate::MAX_DISTANCE).as_deref(),
        Ok(data)
    );
});
