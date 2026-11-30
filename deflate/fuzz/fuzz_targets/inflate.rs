#![no_main]

use bwk_deflate::inflate::{inflate, MAX_DISTANCE};
use libfuzzer_sys::fuzz_target;

const MAX_LEN: usize = 1 << 20;

fuzz_target!(|data: &[u8]| {
    let _ = inflate(data, MAX_LEN, MAX_DISTANCE);
});
