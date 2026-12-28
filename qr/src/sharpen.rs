//! A sharpened frame, the fallback for a code photographed out of focus.
//!
//! Blur brings the grey of a small module close to that of the modules around it, until
//! quirc reads it as one of them. Pushing each pixel away from the mean of its
//! neighbourhood, an unsharp mask, gives the modules their contrast back.

use crate::{image::Image, threshold::SummedArea};

/// The pixels on each side of the one sharpened, for modules of about 3 to 8 pixels: with
/// a smaller radius the blur of large modules stays, with a larger one small modules are
/// averaged together.
const RADIUS: usize = 4;
/// How many times the difference to the neighbourhood mean is added to a pixel.
const STRENGTH: i64 = 4;

pub fn sharpen(image: &Image) -> Image {
    let sums = SummedArea::new(image);
    Image::from_fn(image.side(), |x, y| {
        let pixel = i64::from(image.pixel(x, y));
        let (sum, count) = sums.around(x as usize, y as usize, RADIUS);
        let mean = (sum / count) as i64;
        (pixel + STRENGTH * (pixel - mean)).clamp(0, 255) as u8
    })
}

#[cfg(test)]
mod tests {
    use crate::{image::Image, sharpen::sharpen};

    #[test]
    fn a_flat_or_empty_image_is_unchanged() {
        for side in [0, 1, 2, 9, 40] {
            for level in [0, 3, 127, 255] {
                let flat = Image::from_fn(side, |_, _| level);
                assert_eq!(sharpen(&flat), flat, "side {side} at {level}");
            }
        }
    }

    #[test]
    fn a_pixel_moves_away_from_its_neighbourhood_mean() {
        // one pixel in a 9 x 9 field at 100, so its neighbourhood is the whole image
        let field =
            |level| Image::from_fn(9, move |x, y| if (x, y) == (4, 4) { level } else { 100 });
        // mean (80 * 100 + 90) / 81 = 99, 90 + 4 * (90 - 99) = 54
        assert_eq!(sharpen(&field(90)).pixel(4, 4), 54);
        // mean (80 * 100 + 110) / 81 = 100, 110 + 4 * (110 - 100) = 150
        assert_eq!(sharpen(&field(110)).pixel(4, 4), 150);
        assert_eq!(sharpen(&field(10)).pixel(4, 4), 0);
        assert_eq!(sharpen(&field(200)).pixel(4, 4), 255);
    }
}
