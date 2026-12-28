// Each integration binary includes this module and uses a different subset.
#![allow(dead_code)]

#[cfg(feature = "scan")]
use bwk_qr::decoder::{Decoded, Decoder};
use bwk_qr::{config::QrSize, encoder::Encoder, image::Image};

pub const ADDRESS: &str = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
pub const SP_ADDRESS: &str = "sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xc9pkqwv";

pub fn render(text: &str) -> Image {
    let encoder = Encoder::new(QrSize::S125);
    encoder.encode_text(text).unwrap()
}

#[cfg(feature = "scan")]
pub fn assert_round_trip(text: &str) {
    let mut decoder = Decoder::new();
    let decoded = decoder.process(&render(text)).unwrap();
    assert_eq!(decoded, Some(Decoded::Text(text.to_string())));
}

/// `len` pseudo-random bytes, which no compressor shrinks.
pub fn noise(len: usize) -> Vec<u8> {
    let mut state = 1u64;
    (0..len)
        .map(|_| {
            state = (state * 1_103_515_245 + 12_345) & 0x7fff_ffff;
            (state >> 16) as u8
        })
        .collect()
}

/// `image` with every pixel drawn `scale` times larger.
pub fn enlarge(image: &Image, scale: u32) -> Image {
    Image::from_fn(image.side() * scale, |x, y| {
        image.pixel(x / scale, y / scale)
    })
}

/// `image` as a camera out of focus sees it: a Gaussian blur of `sigma` pixels, the edge
/// pixels repeated past the edges.
pub fn blur(image: &Image, sigma: f64) -> Image {
    let radius = (3.0 * sigma).ceil() as i64;
    let weights: Vec<f64> = (-radius..=radius)
        .map(|offset| (-((offset * offset) as f64) / (2.0 * sigma * sigma)).exp())
        .collect();
    let total: f64 = weights.iter().sum();
    let last = i64::from(image.side()) - 1;
    let blur_row = |image: &Image, x: u32, y: u32| {
        let sum: f64 = (-radius..=radius)
            .zip(&weights)
            .map(|(offset, weight)| {
                let column = (i64::from(x) + offset).clamp(0, last) as u32;
                weight * f64::from(image.pixel(column, y))
            })
            .sum();
        (sum / total).round() as u8
    };
    // each pass blurs the rows and swaps the axes, so the second one blurs the columns
    let pass = |image: &Image| Image::from_fn(image.side(), |x, y| blur_row(image, y, x));
    pass(&pass(image))
}
