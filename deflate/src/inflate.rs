use crate::{
    bits::Reader,
    distance::{DISTANCE_BASE, DISTANCE_EXTRA},
    dynamic,
    fixed::FIXED_TREES,
    huffman::Symbol,
    literal_length::{END_OF_BLOCK, LENGTH_BASE, LENGTH_EXTRA},
    BlockType, Error, Trees,
};

/// Largest distance a deflate match may copy from: the 32 KiB window of RFC 1951.
pub const MAX_DISTANCE: usize = 32768;

/// Decompresses `data`, a raw deflate stream (RFC 1951): no zlib header, no checksum.
///
/// `max_len` caps the output size, `max_distance` how far back a match may copy from.
///
/// # Errors
///
/// - [`Error::TruncatedDeflate`]: `data` ends before the last block does.
/// - [`Error::TrailingDeflateData`]: bytes follow the last block.
/// - [`Error::InvalidDeflateBlock`], [`Error::InvalidDeflateCode`]: a block is malformed.
/// - [`Error::InvalidDeflateDistance`]: a match copies from farther back than
///   `max_distance`, or from before the start of the output.
/// - [`Error::InflatedTooLarge`]: the output would exceed `max_len` bytes. Decompression
///   stops there.
pub fn inflate(data: &[u8], max_len: usize, max_distance: usize) -> Result<Vec<u8>, Error> {
    let mut reader = Reader::new(data);
    let mut output = Output {
        bytes: Vec::with_capacity(data.len().min(max_len)),
        max_len,
        max_distance,
    };
    loop {
        let block = Block::read(reader)?;
        let block_final = block.block_final;
        reader = block.inflate(&mut output)?;
        if block_final {
            break;
        }
    }
    if reader.byte_cursor != data.len() {
        return Err(Error::TrailingDeflateData);
    }
    Ok(output.bytes)
}

/// The bytes inflated so far, which matches copy from, and the caps [`inflate`] was
/// given.
struct Output {
    /// Bytes inflated so far, of every block: a match may copy from an earlier block.
    bytes: Vec<u8>,
    /// Most bytes the output may hold.
    max_len: usize,
    /// Farthest back a match may copy from.
    max_distance: usize,
}

impl Output {
    /// Appends `bytes`: a literal, or the bytes of a stored block.
    fn extend(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.reserve(bytes.len())?;
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    /// Appends `length` bytes copied from `distance` bytes back. The copy goes one byte
    /// at a time, so a distance shorter than the length repeats the bytes just written.
    fn copy(&mut self, distance: usize, length: usize) -> Result<(), Error> {
        if distance > self.bytes.len() || distance > self.max_distance {
            return Err(Error::InvalidDeflateDistance);
        }
        self.reserve(length)?;
        for _ in 0..length {
            self.bytes.push(self.bytes[self.bytes.len() - distance]);
        }
        Ok(())
    }

    /// Checks that `more` bytes still fit under `max_len`.
    fn reserve(&self, more: usize) -> Result<(), Error> {
        if more > self.max_len - self.bytes.len() {
            return Err(Error::InflatedTooLarge(self.max_len));
        }
        Ok(())
    }
}

/// A block of the stream, of whichever type it was written as: stored, fixed or
/// dynamic ([`BlockType`] draws each). [`Block::read`] reads its 3-bit header, then
/// [`Block::inflate`] decodes its body straight into the output, with no tokens kept in
/// between.
struct Block<'a> {
    /// The stream, held from [`Block::read`] until [`Block::inflate`] hands it back,
    /// positioned after the block.
    reader: Reader<'a>,
    /// Whether this is the last block of the stream (`BFINAL`).
    block_final: bool,
    /// How the body is written (`BTYPE`).
    block_type: BlockType,
}

impl<'a> Block<'a> {
    /// Reads the header of a block, `BFINAL` then `BTYPE`, from `reader`.
    fn read(mut reader: Reader<'a>) -> Result<Self, Error> {
        let block_final = reader.take_bits(1)? == 1;
        let block_type = BlockType::from_bits(reader.take_bits(2)?)?;
        Ok(Self {
            reader,
            block_final,
            block_type,
        })
    }

    /// Decodes the body of the block into `output`, then hands back the reader.
    fn inflate(mut self, output: &mut Output) -> Result<Reader<'a>, Error> {
        match self.block_type {
            BlockType::Stored => self.inflate_stored(output)?,
            BlockType::Fixed => self.inflate_tokens(output, &FIXED_TREES)?,
            BlockType::Dynamic => {
                let trees = dynamic::read_codes(&mut self.reader)?;
                self.inflate_tokens(output, &trees)?;
            }
        }
        Ok(self.reader)
    }

    /// Copies the bytes of a stored block. It starts at the next byte boundary with its
    /// length and the one's complement of that length, then holds that many raw bytes.
    fn inflate_stored(&mut self, output: &mut Output) -> Result<(), Error> {
        let header = self.reader.take_bytes(4)?;
        let length = u16::from_le_bytes([header[0], header[1]]);
        let complement = u16::from_le_bytes([header[2], header[3]]);
        if length != !complement {
            return Err(Error::InvalidDeflateBlock);
        }
        let length = usize::from(length);
        output.reserve(length)?;
        output.extend(self.reader.take_bytes(length)?)
    }

    /// Decodes the tokens of a fixed or dynamic block up to its end-of-block symbol.
    /// Each token is a literal byte, or a length followed by a distance to copy from.
    /// The fixed block `fixed` takes apart decodes to `abcabcabc`:
    ///
    /// ```text
    /// 'a' | 'b' | 'c' | L6 D3   | end
    /// a     b     c     abcabc    stop
    /// ```
    ///
    /// `L6 D3` copies 6 bytes from 3 back, one byte at a time: the `abc` before it,
    /// then the `abc` it just wrote.
    fn inflate_tokens<const LITERAL_BITS: usize, const DISTANCE_BITS: usize>(
        &mut self,
        output: &mut Output,
        trees: &Trees<LITERAL_BITS, DISTANCE_BITS>,
    ) -> Result<(), Error> {
        loop {
            let symbol = trees.literals.decode(&mut self.reader)?;
            if symbol == END_OF_BLOCK {
                return Ok(());
            }
            if symbol < END_OF_BLOCK {
                output.extend(&[symbol as u8])?;
                continue;
            }
            let length = value(
                &mut self.reader,
                symbol - END_OF_BLOCK - 1,
                &LENGTH_BASE,
                &LENGTH_EXTRA,
            )?;
            let symbol = trees.distances.decode(&mut self.reader)?;
            let distance = value(&mut self.reader, symbol, &DISTANCE_BASE, &DISTANCE_EXTRA)?;
            output.copy(distance, length)?;
        }
    }
}

/// Decodes the length or distance of `symbol`: its base value plus the number in its
/// extra bits.
fn value(reader: &mut Reader, symbol: Symbol, base: &[u16], extra: &[u8]) -> Result<usize, Error> {
    let base = base.get(symbol).ok_or(Error::InvalidDeflateCode)?;
    Ok(usize::from(*base) + reader.take_bits(u32::from(extra[symbol]))?)
}

#[cfg(test)]
mod tests {
    use miniz_oxide::deflate::compress_to_vec;

    use crate::{
        inflate::{inflate, MAX_DISTANCE},
        test_data::{noise, ramp, records},
        Error,
    };

    fn stream(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect()
    }

    fn inflate_all(data: &[u8]) -> Result<Vec<u8>, Error> {
        inflate(data, usize::MAX, MAX_DISTANCE)
    }

    /// 40 bytes of noise, 1200 zeros, then the same 40 bytes again. With a 1024-byte
    /// window, a compressor cannot match the second copy of the noise to the first.
    fn far_apart() -> Vec<u8> {
        let key = noise(40, 3);
        [key.clone(), vec![0; 1200], key].concat()
    }

    /// Streams written by zlib, each with the bytes it inflates to. Made with:
    ///   c = zlib.compressobj(level, zlib.DEFLATED, -10, 8, strategy)
    ///   stream = c.compress(data) + c.flush()
    fn streams() -> Vec<(&'static str, Vec<u8>)> {
        let mixed = (0..240).map(|i| ((i * 7) % 11) * ((i / 13) % 3) + 65);
        vec![
            // a fixed block that holds only its end
            ("0300", vec![]),
            ("4b0400", b"a".to_vec()),
            // stored blocks: at level 0, then as noise does not compress
            ("010500faff68656c6c6f", b"hello".to_vec()),
            (
                "014000bfff6c4e74921325222e31a1cd13be12ed426966ce24fc23d7da8d2097616a06956ec2\
                 8ad403136828d4571e3c5dee6e5ec04a91115f5d3b513ec253a416ad6ee538",
                noise(64, 7),
            ),
            // fixed blocks, the first with the Z_FIXED strategy
            ("4b4c4a4ec44000", b"abcabcabcabcabcabcabc".to_vec()),
            (
                "2bc94855282ccd4cce56482aca2fcf5348cbaf50c82acd2d2856c82f4b2d5228014ae7245655\
                 2aa4e4a7eb807983403100",
                b"the quick brown fox jumps over the lazy dog, ".repeat(4),
            ),
            // a match that copies the bytes it writes
            ("4b4c1c05c40200", vec![b'a'; 300]),
            // dynamic blocks: without a match (Z_HUFFMAN_ONLY), then with matches
            (
                "05c1010100300cc320ada4bb7f0b070080aaaa6dbb7b00005555db76f70000aaaab6edee0100\
                 54556ddbdd0300a8aadab6bb07005055b56d77ef03",
                b"aaaaaaaaaaaaaaaabbbbbbbbccccdde".repeat(6),
            ),
            (
                "75cc310ec0200c43d1b3b921a434420821ee7f1586303843bdfae903b4e2265f7d9ae22dde75\
                 b9cc8661bb2b2b5c10f682b0691c338eadc438a61c1b89714c38e689fdc62cfe03",
                mixed.map(|byte: usize| byte as u8).collect(),
            ),
            // three blocks, each ended by the empty stored block of a Z_SYNC_FLUSH, one
            // every 16 bytes
            (
                "6260646266616563e7e0e4e2e6e1e5e307000000ffff1210141216111513979094929691959307\
                 000000ffff525054525651555307000000ffff0300",
                ramp(40),
            ),
        ]
    }

    // written with a window of 32768 bytes (wbits=-15)
    const FAR_APART: &str = "0b3e5c5bd1b7c577bb877eae9bade4d302159fdd0b1e47fca928f9d5b3716accfaad\
                             4642c1ff265f54d6611805a360148c82210282892cd700";

    // the streams the `fixed` and `dynamic` docs take apart, then one whose match has
    // extra bits
    #[test]
    fn inflates_the_documented_streams() {
        let cases: [(&str, &[u8]); 3] = [
            ("4B4C4A862000", b"abcabcabc"),
            (
                "0DC1010100000883B0AC1CFA67D06D8FE91AB510D00E",
                b"bbbbabccbdbaddbdacaaaccd",
            ),
            (
                "F348CDC9C9D75128CF2FCA49515440E10100",
                b"Hello, world! Hello, world!",
            ),
        ];
        for (hex, payload) in cases {
            assert_eq!(inflate_all(&stream(hex)), Ok(payload.to_vec()), "{hex}");
        }
    }

    #[test]
    fn inflates_what_zlib_wrote() {
        for (hex, bytes) in streams() {
            assert_eq!(inflate_all(&stream(hex)), Ok(bytes), "{hex}");
        }
    }

    #[test]
    fn inflates_what_miniz_wrote() {
        let corpus = [
            vec![],
            ramp(1),
            ramp(700),
            noise(3000, 1),
            records(40),
            records(900),
            [noise(20_000, 5), ramp(9000), noise(20_000, 5)].concat(),
        ];
        for data in corpus {
            for level in 0..=10 {
                let written = compress_to_vec(&data, level);
                let case = format!("{} bytes at level {level}", data.len());
                assert_eq!(inflate_all(&written).as_ref(), Ok(&data), "{case}");
            }
        }
    }

    #[test]
    fn a_stream_cut_short_is_truncated() {
        for (hex, _) in streams() {
            let stream = stream(hex);
            for len in 0..stream.len() {
                assert_eq!(
                    inflate_all(&stream[..len]),
                    Err(Error::TruncatedDeflate),
                    "{len} bytes of {hex}"
                );
            }
        }
    }

    #[test]
    fn rejects_bytes_after_the_last_block() {
        for (hex, _) in streams() {
            let mut stream = stream(hex);
            stream.push(0);
            assert_eq!(
                inflate_all(&stream),
                Err(Error::TrailingDeflateData),
                "{hex}"
            );
        }
    }

    // zlib refuses each of them too
    #[test]
    fn rejects_malformed_streams() {
        let cases = [
            // block type 3
            ("07", Error::InvalidDeflateBlock),
            // a stored length that its complement does not match
            ("010500000068656c6c6f", Error::InvalidDeflateBlock),
            // a match before any output
            ("030200", Error::InvalidDeflateDistance),
            // length symbol 286, then distance symbol 30
            ("1b0300", Error::InvalidDeflateCode),
            ("4b043e00", Error::InvalidDeflateCode),
            // code lengths of more codes than there are, then of fewer
            ("05e00104000000401000", Error::InvalidDeflateCode),
            ("05e00108000000802000", Error::InvalidDeflateCode),
            // a repeat of the previous length with none before it, then one past the
            // last length
            ("05e00300000000001004", Error::InvalidDeflateCode),
            ("05e081000000000010fcff03", Error::InvalidDeflateCode),
            // no code for the end of the block
            ("05e081000000000010fc6f03", Error::InvalidDeflateCode),
            // 287 literal and length symbols
            ("f5e00104000000001000", Error::InvalidDeflateCode),
        ];
        for (hex, error) in cases {
            assert_eq!(inflate_all(&stream(hex)), Err(error), "{hex}");
        }
    }

    // 32 distance code lengths, the most a dynamic block may declare (RFC 1951 section
    // 3.2.7), all of them 0, in a block that holds only its end. zlib refuses any count
    // above 30, the last two distance symbols being of no use to a stream.
    #[test]
    fn accepts_a_dynamic_block_of_32_distance_code_lengths() {
        assert_eq!(
            inflate_all(&stream("05df81000000000090ff6b2b00")),
            Ok(vec![])
        );
    }

    #[test]
    fn rejects_a_distance_beyond_the_window() {
        let stream = stream(FAR_APART);
        assert_eq!(inflate_all(&stream), Ok(far_apart()));
        assert_eq!(inflate(&stream, usize::MAX, 1240), Ok(far_apart()));
        assert_eq!(
            inflate(&stream, usize::MAX, 1239),
            Err(Error::InvalidDeflateDistance)
        );
    }

    #[test]
    fn rejects_more_bytes_than_the_maximum() {
        for (hex, bytes) in streams() {
            let stream = stream(hex);
            assert_eq!(
                inflate(&stream, bytes.len(), MAX_DISTANCE),
                Ok(bytes.clone()),
                "{hex}"
            );
            if !bytes.is_empty() {
                assert_eq!(
                    inflate(&stream, bytes.len() - 1, MAX_DISTANCE),
                    Err(Error::InflatedTooLarge(bytes.len() - 1)),
                    "{hex}"
                );
            }
        }
    }

    #[test]
    fn rejects_a_stored_block_over_the_maximum_before_reading_it() {
        // a last stored block of 5 bytes, holding none of them
        let stream = [0x01, 0x05, 0x00, 0xfa, 0xff];
        assert_eq!(
            inflate(&stream, 4, MAX_DISTANCE),
            Err(Error::InflatedTooLarge(4))
        );
        assert_eq!(
            inflate(&stream, 5, MAX_DISTANCE),
            Err(Error::TruncatedDeflate)
        );
    }

    #[test]
    fn a_corrupt_stream_does_not_panic() {
        let mut streams: Vec<Vec<u8>> = streams().iter().map(|(hex, _)| stream(hex)).collect();
        streams.push(stream(FAR_APART));
        for stream in streams {
            for bit in 0..stream.len() * 8 {
                let mut corrupt = stream.clone();
                corrupt[bit / 8] ^= 1 << (bit % 8);
                let _ = inflate(&corrupt, 1 << 16, MAX_DISTANCE);
            }
        }
    }
}
