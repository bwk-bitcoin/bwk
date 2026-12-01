//! Regression tests for inputs a fuzz target crashed on.

use bwk_deflate::{
    inflate::{inflate, MAX_DISTANCE},
    Error,
};

/// Found by `inflate_miniz`: a stored block that is cut short and whose length goes
/// past `max_len`. miniz copies a stored block byte by byte, so it reports the output
/// too large before it notices the truncation, and `inflate` must report the same.
#[test]
fn inflate_miniz_51f7d91d() {
    let data = include_bytes!("data/inflate_miniz-51f7d91d");
    assert_eq!(
        inflate(data, 1 << 16, MAX_DISTANCE),
        Err(Error::InflatedTooLarge(1 << 16))
    );
}

/// Found by `inflate_miniz`: a dynamic block whose literal/length code gives the end of
/// block no code, after 65352 bytes of output. Such a block can never end, so `inflate`
/// refuses it when it reads its codes, as zlib does. miniz only finds out by decoding, and
/// runs past `max_len` first.
#[test]
fn inflate_miniz_5df4bb35() {
    let data = include_bytes!("data/inflate_miniz-5df4bb35");
    assert_eq!(
        inflate(data, 1 << 16, MAX_DISTANCE),
        Err(Error::InvalidDeflateCode)
    );
}
