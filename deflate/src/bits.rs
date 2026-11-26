use crate::Error;

/// Reads bits from `input`, lowest bit of each byte first, as deflate packs them.
///
/// A field of several bits is a number whose first bit read is its lowest. So the
/// fields 5 in 3 bits, 19 in 5 bits, then 2 in 2 bits, pack into 2 bytes, each filled
/// from its lowest bit, with the 6 high bits of the last one left at 0:
///
/// ```text
/// byte      0x9D                      0x02
/// bit       7 6 5 4 3 | 2 1 0         7 6 5 4 3 2 | 1 0
/// value     1 0 0 1 1 | 1 0 1         0 0 0 0 0 0 | 1 0
/// field     19        | 5             unused      | 2
/// ```
///
/// From these 2 bytes, `take_bits(3)` gives 5, `take_bits(5)` 19, then `take_bits(2)`
/// 2. A Huffman code is not such a number: its first bit is its highest, so
/// `Huffman::decode` reads it one bit at a time.
///
/// Whole bytes move from `input` into `bits_buffer` only when it holds fewer bits than
/// asked for, so at most 7 bits, the unread rest of the last byte taken, stay buffered
/// between calls.
pub struct Reader<'a> {
    input: &'a [u8],
    /// Index in `input` of the next byte to take.
    pub byte_cursor: usize,
    /// Buffered bits not handed out yet, the next one lowest.
    bits_buffer: u32,
    /// Number of buffered bits in `bits_buffer`.
    bit_count: u32,
}

impl<'a> Reader<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            byte_cursor: 0,
            bits_buffer: 0,
            bit_count: 0,
        }
    }

    /// Hands out the next `count` bits, at most 16, the first one as the lowest bit of
    /// the result.
    pub fn take_bits(&mut self, count: u32) -> Result<usize, Error> {
        while self.bit_count < count {
            let byte = self
                .input
                .get(self.byte_cursor)
                .ok_or(Error::TruncatedDeflate)?;
            self.bits_buffer |= u32::from(*byte) << self.bit_count;
            self.bit_count += 8;
            self.byte_cursor += 1;
        }
        let value = self.bits_buffer & ((1 << count) - 1);
        self.bits_buffer >>= count;
        self.bit_count -= count;
        Ok(value as usize)
    }

    /// For stored blocks, which are byte aligned: drops the buffered bits of the
    /// current byte and returns the next `count` whole bytes straight from `input`.
    pub fn take_bytes(&mut self, count: usize) -> Result<&'a [u8], Error> {
        self.bits_buffer = 0;
        self.bit_count = 0;
        let bytes = self
            .input
            .get(self.byte_cursor..)
            .and_then(|rest| rest.get(..count))
            .ok_or(Error::TruncatedDeflate)?;
        self.byte_cursor += count;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use crate::bits::Reader;

    // the example of the `Reader` doc
    #[test]
    fn reads_the_documented_fields() {
        let mut reader = Reader::new(&[0x9d, 0x02]);
        assert_eq!(reader.take_bits(3), Ok(5));
        assert_eq!(reader.take_bits(5), Ok(19));
        assert_eq!(reader.take_bits(2), Ok(2));
    }
}
