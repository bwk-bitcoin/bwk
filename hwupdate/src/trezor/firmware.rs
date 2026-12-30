//! The firmware files of the Trezors.
//!
//! ```text
//! +-----------------------------+------------------+------+
//! | vendor header               | image header     | code |
//! | (all but the Model One)     | (1024 bytes)     |      |
//! +-----------------------------+------------------+------+
//! ```
//!
//! The image header holds the hash of each chunk of the file, the headers left out. The
//! fingerprint, that SatoshiLabs publishes and the device displays, is the hash of this header
//! without its signatures.
//!
//! The signatures are not checked here: the device does it before it erases anything, except for
//! the Model One, which erases its firmware first.

use crate::{
    error::Error,
    trezor::model::{Edition, Model},
    version::Version,
};
use bitcoin::hashes::{sha256, Hash};
use std::ops::Range;

const VENDOR_MAGIC: &[u8] = b"TRZV";
const VENDOR_MODEL: Range<usize> = 18..22;
const VENDOR_KEYS_COUNT: usize = 15;
const VENDOR_KEYS_OFFSET: usize = 32;
const VENDOR_KEY_LEN: usize = 32;

const IMAGE_MAGIC: &[u8] = b"TRZF";
const IMAGE_HEADER_LEN: usize = 1024;
const CODE_LEN_OFFSET: usize = 12;
const VERSION_OFFSET: usize = 16;
const FIX_VERSION_OFFSET: usize = 20;
const IMAGE_MODEL: Range<usize> = 24..28;
const HASHES: Range<usize> = 32..544;
/// The signatures of the Model One, and the indexes of their keys.
const V1_SIGNATURES: Range<usize> = 544..739;
/// The mask of the signing keys, and the signature.
const SIGNATURE: Range<usize> = 959..1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Firmware {
    pub model: Model,
    /// `None` for the Model One.
    pub vendor: Option<String>,
    pub version: Version,
    /// The storage is erased when an older firmware than this one replaces it.
    pub fix_version: Version,
    data: Vec<u8>,
    vendor_header_len: usize,
}

impl Firmware {
    /// Fail if the hashes of its header are not the ones of its content.
    pub fn parse(data: Vec<u8>) -> Result<Self, Error> {
        let vendor_header = VendorHeader::parse(&data)?;
        let vendor_header_len = vendor_header.as_ref().map_or(0, |header| header.len);
        let header = data
            .get(vendor_header_len..vendor_header_len + IMAGE_HEADER_LEN)
            .filter(|header| header.starts_with(IMAGE_MAGIC))
            .ok_or_else(|| invalid("it has no image header"))?;

        let model = Model::ALL
            .into_iter()
            .find(|model| model.internal_name().as_bytes() == &header[IMAGE_MODEL])
            .ok_or_else(|| invalid("it is for another model"))?;
        if vendor_header.is_some() == (model == Model::One) {
            return Err(invalid("its headers are not the ones of its model"));
        }
        let headers_len = vendor_header_len + IMAGE_HEADER_LEN;
        if u32_at(header, CODE_LEN_OFFSET) as usize != data.len() - headers_len {
            return Err(invalid("its size is not the one of its header"));
        }
        if chunk_hashes(model, &data, headers_len)? != header[HASHES] {
            return Err(invalid("its content does not match its header"));
        }
        if let Some(vendor_header) = &vendor_header {
            // The Model T has none there.
            let vendor_model = &vendor_header.model;
            if *vendor_model != [0; 4] && vendor_model != model.internal_name().as_bytes() {
                return Err(invalid("its headers are for different models"));
            }
        }
        Ok(Self {
            model,
            vendor: vendor_header.map(|header| header.vendor),
            version: version_at(header, VERSION_OFFSET),
            fix_version: version_at(header, FIX_VERSION_OFFSET),
            data,
            vendor_header_len,
        })
    }

    /// Fail if it is not the firmware `edition` of `model`.
    pub fn check(&self, model: Model, edition: Edition) -> Result<(), Error> {
        if self.model != model {
            return Err(Error::InvalidFirmware(format!(
                "it is for the model {}, not {}",
                self.model.internal_name(),
                model.internal_name()
            )));
        }
        match self.vendor.as_deref() {
            Some(vendor) if vendor != model.vendor(edition) => Err(Error::InvalidFirmware(
                format!("it comes from '{vendor}', not '{}'", model.vendor(edition)),
            )),
            _ => Ok(()),
        }
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// What the device needs to display the firmware before it restarts.
    pub fn headers(&self) -> &[u8] {
        &self.data[..self.vendor_header_len + IMAGE_HEADER_LEN]
    }

    /// Not always a sha256, it depends on the model.
    pub fn fingerprint(&self) -> sha256::Hash {
        let mut header = self.headers()[self.vendor_header_len..].to_vec();
        header[V1_SIGNATURES].fill(0);
        header[SIGNATURE].fill(0);
        sha256::Hash::from_byte_array(self.model.hash(&header))
    }
}

struct VendorHeader {
    len: usize,
    model: [u8; 4],
    vendor: String,
}

impl VendorHeader {
    fn parse(data: &[u8]) -> Result<Option<Self>, Error> {
        if !data.starts_with(VENDOR_MAGIC) {
            return Ok(None);
        }
        let truncated = || invalid("its vendor header is truncated");
        let len = data
            .get(4..8)
            .map(|len| u32_at(len, 0) as usize)
            .ok_or_else(truncated)?;
        let header = data
            .get(..len)
            .filter(|header| header.len() > VENDOR_KEYS_OFFSET)
            .ok_or_else(truncated)?;
        let name_offset =
            VENDOR_KEYS_OFFSET + usize::from(header[VENDOR_KEYS_COUNT]) * VENDOR_KEY_LEN;
        let name_len = usize::from(*header.get(name_offset).ok_or_else(truncated)?);
        let name = header
            .get(name_offset + 1..name_offset + 1 + name_len)
            .ok_or_else(truncated)?;
        let mut model = [0; 4];
        model.copy_from_slice(&header[VENDOR_MODEL]);
        Ok(Some(Self {
            len,
            model,
            vendor: String::from_utf8_lossy(name).into_owned(),
        }))
    }
}

/// The first chunk starts with the headers, which are not hashed.
fn chunk_hashes(model: Model, data: &[u8], headers_len: usize) -> Result<Vec<u8>, Error> {
    let chunk_len = match model {
        Model::One => 64 * 1024,
        _ => 128 * 1024,
    };
    let mut hashes = Vec::with_capacity(HASHES.len());
    for (index, chunk) in data.chunks(chunk_len).enumerate() {
        let skipped = match index {
            0 => headers_len,
            _ => 0,
        };
        let mut chunk = chunk
            .get(skipped..)
            .ok_or_else(|| invalid("its headers are too long"))?
            .to_vec();
        if model == Model::One {
            chunk.resize(chunk_len - skipped, 0xff);
        }
        hashes.extend(model.hash(&chunk));
    }
    if hashes.len() > HASHES.len() {
        return Err(invalid("it is too big"));
    }
    hashes.resize(HASHES.len(), 0);
    Ok(hashes)
}

fn u32_at(data: &[u8], offset: usize) -> u32 {
    let mut bytes = [0; 4];
    bytes.copy_from_slice(&data[offset..offset + 4]);
    u32::from_le_bytes(bytes)
}

/// The fourth byte, a build number, is not part of the published version.
fn version_at(data: &[u8], offset: usize) -> Version {
    let [major, minor, patch, _] = u32_at(data, offset).to_le_bytes();
    Version::new(major.into(), minor.into(), patch.into())
}

fn invalid(reason: &str) -> Error {
    Error::InvalidFirmware(reason.to_string())
}

#[cfg(test)]
pub mod tests {
    use crate::{
        error::Error,
        trezor::{
            firmware::{
                chunk_hashes, Firmware, CODE_LEN_OFFSET, FIX_VERSION_OFFSET, HASHES,
                IMAGE_HEADER_LEN, IMAGE_MODEL, SIGNATURE, V1_SIGNATURES, VENDOR_MODEL,
                VERSION_OFFSET,
            },
            model::{Edition, Model},
        },
        version::Version,
    };

    pub const FIX_VERSION: Version = Version::new(2, 10, 0);

    fn version_bytes(version: Version) -> [u8; 4] {
        [
            version.major as u8,
            version.minor as u8,
            version.patch as u8,
            0,
        ]
    }

    fn vendor_header(model: Model, vendor: &str) -> Vec<u8> {
        let mut header = vec![0; 512];
        header[..4].copy_from_slice(b"TRZV");
        header[4..8].copy_from_slice(&512u32.to_le_bytes());
        header[14] = 2;
        header[15] = 3;
        if model != Model::T {
            header[VENDOR_MODEL].copy_from_slice(model.internal_name().as_bytes());
        }
        header[128] = vendor.len() as u8;
        header[129..129 + vendor.len()].copy_from_slice(vendor.as_bytes());
        header
    }

    /// A firmware of three chunks for the Model One, two for the others.
    pub fn image(model: Model, vendor: &str, version: Version) -> Vec<u8> {
        let mut data = match model {
            Model::One => Vec::new(),
            model => vendor_header(model, vendor),
        };
        let start = data.len();
        let code: Vec<u8> = (0..150 * 1024u32).map(|i| (i % 251) as u8).collect();
        let mut header = vec![0; IMAGE_HEADER_LEN];
        header[..4].copy_from_slice(b"TRZF");
        header[CODE_LEN_OFFSET..][..4].copy_from_slice(&(code.len() as u32).to_le_bytes());
        header[VERSION_OFFSET..][..4].copy_from_slice(&version_bytes(version));
        header[FIX_VERSION_OFFSET..][..4].copy_from_slice(&version_bytes(match model {
            Model::One => Version::new(1, 14, 0),
            _ => FIX_VERSION,
        }));
        header[IMAGE_MODEL].copy_from_slice(model.internal_name().as_bytes());
        header[V1_SIGNATURES].fill(7);
        header[SIGNATURE].fill(9);
        data.extend(header);
        data.extend(code);
        let hashes = chunk_hashes(model, &data, start + IMAGE_HEADER_LEN).unwrap();
        data[start..][HASHES].copy_from_slice(&hashes);
        data
    }

    fn safe_5() -> Vec<u8> {
        image(Model::Safe5, "Trezor Bitcoin-only", Version::new(2, 13, 2))
    }

    fn assert_invalid(data: Vec<u8>, reason: &str) {
        assert!(matches!(
            Firmware::parse(data),
            Err(Error::InvalidFirmware(e)) if e.contains(reason)
        ));
    }

    #[test]
    fn test_parse() {
        let firmware = Firmware::parse(safe_5()).unwrap();
        assert_eq!(firmware.model, Model::Safe5);
        assert_eq!(firmware.vendor.as_deref(), Some("Trezor Bitcoin-only"));
        assert_eq!(firmware.version, Version::new(2, 13, 2));
        assert_eq!(firmware.fix_version, FIX_VERSION);
        assert_eq!(firmware.headers().len(), 512 + 1024);
        assert_eq!(firmware.data(), safe_5());

        let one = image(Model::One, "", Version::new(1, 15, 0));
        let firmware = Firmware::parse(one).unwrap();
        assert_eq!(firmware.model, Model::One);
        assert_eq!(firmware.vendor, None);
        assert_eq!(firmware.headers().len(), 1024);
    }

    #[test]
    fn test_parse_invalid() {
        assert_invalid(Vec::new(), "no image header");
        assert_invalid(b"TRZV".to_vec(), "vendor header is truncated");
        assert_invalid(safe_5()[..600].to_vec(), "no image header");

        let mut data = safe_5();
        data[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_invalid(data, "vendor header is truncated");

        let mut data = safe_5();
        data[15] = 255;
        assert_invalid(data, "vendor header is truncated");

        let mut data = safe_5();
        data.push(0);
        assert_invalid(data, "size");

        let mut data = safe_5();
        *data.last_mut().unwrap() ^= 1;
        assert_invalid(data, "content does not match");

        let mut data = safe_5();
        data[VENDOR_MODEL].copy_from_slice(b"T3B1");
        assert_invalid(data, "different models");

        let mut data = safe_5();
        data[512..][IMAGE_MODEL].copy_from_slice(b"T3W1");
        assert_invalid(data, "another model");

        // Without its vendor header.
        assert_invalid(safe_5()[512..].to_vec(), "not the ones of its model");
    }

    #[test]
    fn test_check() {
        let firmware = Firmware::parse(safe_5()).unwrap();
        firmware.check(Model::Safe5, Edition::BitcoinOnly).unwrap();
        for (model, edition, reason) in [
            (Model::Safe5, Edition::Universal, "'Trezor Bitcoin-only'"),
            (Model::Safe3RevB, Edition::BitcoinOnly, "T3T1, not T3B1"),
        ] {
            assert!(matches!(
                firmware.check(model, edition),
                Err(Error::InvalidFirmware(e)) if e.contains(reason)
            ));
        }
    }

    #[test]
    fn test_fingerprint_leaves_out_the_signatures() {
        let expected = Firmware::parse(safe_5()).unwrap().fingerprint();
        for (offset, is_same) in [
            (V1_SIGNATURES.start, true),
            (V1_SIGNATURES.end - 1, true),
            (V1_SIGNATURES.end, false),
            (SIGNATURE.start - 1, false),
            (SIGNATURE.start, true),
            (SIGNATURE.end - 1, true),
        ] {
            let mut data = safe_5();
            data[512 + offset] ^= 1;
            let fingerprint = Firmware::parse(data).unwrap().fingerprint();
            assert_eq!(fingerprint == expected, is_same, "{offset}");
        }
    }
}
