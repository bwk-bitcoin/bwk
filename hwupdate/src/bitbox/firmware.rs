//! The signed firmware files of the BitBox02, and the hashes its bootloader signs and displays.
//!
//! ```text
//! +-------+------------------------------------+-----------------------------------+----------+
//! | magic | signing keys: version (4 bytes LE),| firmware: monotonic version       | firmware |
//! | 4     | 3 keys, 3 root signatures          | (4 bytes LE), 3 signatures        | the rest |
//! |       | 4 + 3 * 64 + 3 * 64                | 4 + 3 * 64                        |          |
//! +-------+------------------------------------+-----------------------------------+----------+
//! ```
//!
//! The device checks the signatures, not this module.

use crate::{error::Error, version::Version};
use bitcoin::hashes::{sha256, Hash, HashEngine};
use bwk_hwi::bitbox::api::communication::Product;

const MAGIC_LEN: usize = 4;
const KEY_LEN: usize = 64;
const SIGNATURE_LEN: usize = 64;
const VERSION_LEN: usize = 4;
/// The offset of the monotonic version in the signature data.
pub const SIGNING_KEYS_LEN: usize = VERSION_LEN + 3 * KEY_LEN + 3 * SIGNATURE_LEN;
/// The signing keys, then the monotonic version and the signatures of the firmware.
pub const SIGNATURE_DATA_LEN: usize = SIGNING_KEYS_LEN + VERSION_LEN + 3 * SIGNATURE_LEN;
/// The flash reserved to the firmware. What is left of it is filled with 0xff.
pub const MAX_FIRMWARE_LEN: usize = 884_736;
/// The largest signed firmware file.
pub const MAX_FILE_LEN: usize = MAGIC_LEN + SIGNATURE_DATA_LEN + MAX_FIRMWARE_LEN;

const PRODUCT_MONOTONIC: u32 = 51;
const VERSIONED_MONOTONIC: u32 = 57;
const PRODUCT_BOOTLOADER: Version = Version::new(1, 2, 0);
const VERSIONED_BOOTLOADER: Version = Version::new(1, 2, 3);

/// What tells the editions of the BitBox02 apart in the firmware files.
#[derive(Debug, PartialEq)]
pub struct Edition {
    pub product: Product,
    pub id: u16,
    pub magic: u32,
}

const EDITIONS: [Edition; 4] = [
    Edition {
        product: Product::BitBox02Multi,
        id: 1,
        magic: 0x653f362b,
    },
    Edition {
        product: Product::BitBox02BtcOnly,
        id: 2,
        magic: 0x11233b0b,
    },
    Edition {
        product: Product::BitBox02NovaMulti,
        id: 3,
        magic: 0x5b648ceb,
    },
    Edition {
        product: Product::BitBox02NovaBtcOnly,
        id: 4,
        magic: 0x48714774,
    },
];

impl Edition {
    pub fn new(product: Product) -> Result<&'static Self, Error> {
        EDITIONS
            .iter()
            .find(|edition| edition.product == product)
            .ok_or_else(|| Error::Unsupported("this edition of the BitBox02".to_string()))
    }

    fn from_magic(magic: u32) -> Option<&'static Self> {
        EDITIONS.iter().find(|edition| edition.magic == magic)
    }
}

/// What the signatures of a firmware cover, which is also the hash the device displays.
///
/// A bootloader only knows one: it takes a firmware signed for another one as unsigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sighash {
    /// `sha256(sha256(version | firmware))`
    Legacy,
    /// `sha256(product id | version | firmware)`
    Product,
    /// `sha256(0x01 | product id | version | firmware)`
    Versioned,
}

impl Sighash {
    pub fn of_bootloader(bootloader: Version) -> Self {
        match bootloader {
            version if version >= VERSIONED_BOOTLOADER => Self::Versioned,
            version if version >= PRODUCT_BOOTLOADER => Self::Product,
            _ => Self::Legacy,
        }
    }

    /// The one a firmware is signed for, from its monotonic version.
    pub fn of_firmware(monotonic: u32) -> Self {
        match monotonic {
            0..PRODUCT_MONOTONIC => Self::Legacy,
            PRODUCT_MONOTONIC..VERSIONED_MONOTONIC => Self::Product,
            VERSIONED_MONOTONIC.. => Self::Versioned,
        }
    }

    /// Without a firmware, it is the hash of a device whose firmware was erased.
    pub fn hash(self, edition: &Edition, monotonic: u32, firmware: &[u8]) -> sha256::Hash {
        let mut engine = sha256::Hash::engine();
        match self {
            Self::Legacy => {}
            Self::Product => engine.input(&edition.id.to_le_bytes()),
            Self::Versioned => {
                engine.input(&[0x01]);
                engine.input(&edition.id.to_le_bytes());
            }
        }
        engine.input(&monotonic.to_le_bytes());
        engine.input(firmware);
        engine.input(&vec![0xff; MAX_FIRMWARE_LEN.saturating_sub(firmware.len())]);
        let hash = sha256::Hash::from_engine(engine);
        match self {
            Self::Legacy => sha256::Hash::hash(hash.as_byte_array()),
            Self::Product | Self::Versioned => hash,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SignedFirmware {
    pub edition: &'static Edition,
    /// Only grows: the bootloader refuses a firmware with a lower one.
    pub monotonic: u32,
    /// The version of the keys that signed the firmware, which only grows too.
    pub signing_keys: u32,
    pub signature_data: Vec<u8>,
    pub firmware: Vec<u8>,
}

impl SignedFirmware {
    pub fn parse(file: &[u8]) -> Result<Self, Error> {
        let too_short = || Error::InvalidFirmware(format!("only {} bytes", file.len()));
        let (magic, rest) = file
            .split_first_chunk::<MAGIC_LEN>()
            .ok_or_else(too_short)?;
        let magic = u32::from_be_bytes(*magic);
        let edition = Edition::from_magic(magic).ok_or_else(|| {
            Error::InvalidFirmware(format!("{magic:08x} is not a BitBox02 edition"))
        })?;
        let (signature_data, firmware) = rest
            .split_at_checked(SIGNATURE_DATA_LEN)
            .filter(|(_, firmware)| !firmware.is_empty())
            .ok_or_else(too_short)?;
        if firmware.len() > MAX_FIRMWARE_LEN {
            return Err(Error::InvalidFirmware(format!(
                "{} bytes, over the {MAX_FIRMWARE_LEN} of the device",
                firmware.len()
            )));
        }
        let version_at = |offset| {
            signature_data[offset..]
                .first_chunk()
                .map(|bytes| u32::from_le_bytes(*bytes))
                .ok_or_else(too_short)
        };
        Ok(Self {
            edition,
            signing_keys: version_at(0)?,
            monotonic: version_at(SIGNING_KEYS_LEN)?,
            signature_data: signature_data.to_vec(),
            firmware: firmware.to_vec(),
        })
    }

    pub fn sighash(&self, sighash: Sighash) -> sha256::Hash {
        sighash.hash(self.edition, self.monotonic, &self.firmware)
    }

    /// Whether `hash` is the one of this firmware.
    ///
    /// It can be any sighash: BitBox publishes the one the device displays once updated, which
    /// is not the signed one for a firmware that updates the bootloader.
    pub fn has_sighash(&self, hash: &sha256::Hash) -> bool {
        [Sighash::Legacy, Sighash::Product, Sighash::Versioned]
            .into_iter()
            .any(|sighash| self.sighash(sighash) == *hash)
    }

    /// The hash its signatures cover.
    pub fn signed_hash(&self) -> sha256::Hash {
        self.sighash(Sighash::of_firmware(self.monotonic))
    }

    /// The hash of the reproducible build, without the signatures.
    pub fn unsigned_hash(&self) -> sha256::Hash {
        sha256::Hash::hash(&self.firmware)
    }
}

#[cfg(test)]
pub mod tests {
    use crate::{
        bitbox::firmware::{
            Edition, Sighash, SignedFirmware, EDITIONS, MAX_FILE_LEN, MAX_FIRMWARE_LEN,
            SIGNATURE_DATA_LEN, SIGNING_KEYS_LEN,
        },
        error::Error,
        version::Version,
    };
    use bitcoin::hashes::{sha256, Hash};
    use bwk_deflate::inflate::inflate;
    use bwk_hwi::bitbox::api::communication::Product;
    use std::str::FromStr;

    /// The signed file of v9.26.2 for the BitBox02 Bitcoin-only, as a raw deflate stream.
    const V9_26_2: &[u8] = include_bytes!(
        "../../tests/data/bitbox/firmware-bitbox02-btconly.v9.26.2.signed.bin.deflate"
    );
    const MAX_DISTANCE: usize = 32_768;

    pub fn v9_26_2_file() -> Vec<u8> {
        inflate(V9_26_2, MAX_FILE_LEN, MAX_DISTANCE).unwrap()
    }

    /// A signed firmware file, with empty keys and signatures.
    pub fn signed_file(
        product: Product,
        monotonic: u32,
        signing_keys: u32,
        firmware: &[u8],
    ) -> Vec<u8> {
        let edition = Edition::new(product).unwrap();
        let mut signature_data = vec![0; SIGNATURE_DATA_LEN];
        signature_data[..4].copy_from_slice(&signing_keys.to_le_bytes());
        signature_data[SIGNING_KEYS_LEN..][..4].copy_from_slice(&monotonic.to_le_bytes());
        [&edition.magic.to_be_bytes(), &signature_data[..], firmware].concat()
    }

    fn hash(hex: &str) -> sha256::Hash {
        sha256::Hash::from_str(hex).unwrap()
    }

    #[test]
    fn test_parse() {
        let firmware = SignedFirmware::parse(&v9_26_2_file()).unwrap();
        assert_eq!(firmware.edition.product, Product::BitBox02BtcOnly);
        assert_eq!(firmware.monotonic, 50);
        assert_eq!(firmware.signing_keys, 3);
        assert_eq!(firmware.signature_data.len(), 584);
        assert_eq!(firmware.firmware.len(), 881_228 - 588);
        assert_eq!(
            firmware.unsigned_hash(),
            hash("25dee90b71e95fa38d9eda304d65b35a2eb8d75d6362ccbfcc718441b1a6a55f")
        );
    }

    #[test]
    fn test_sighash() {
        let firmware = SignedFirmware::parse(&v9_26_2_file()).unwrap();
        for (sighash, expected) in [
            (
                Sighash::Legacy,
                "96891c9a4eba8bb5a49e2b64fd6ae8b2b92963c0f1f800fe4ba3212ba44aca2a",
            ),
            // The one of the release notes.
            (
                Sighash::Product,
                "2b31aac25b05bbbc7ff5898ecf233744dbc9a8de1e68e082c4b94f17f38e05a2",
            ),
            (
                Sighash::Versioned,
                "33a8bc6d1e426142f0fae36312933ce4d08a35dc0417d69fcfe1d68a919a37c8",
            ),
        ] {
            assert_eq!(firmware.sighash(sighash), hash(expected));
            assert!(firmware.has_sighash(&hash(expected)));
        }
        assert!(!firmware.has_sighash(&firmware.unsigned_hash()));
    }

    #[test]
    fn test_erased_sighash() {
        let edition = Edition::new(Product::BitBox02Multi).unwrap();
        let mut erased = vec![0x01, 0x01, 0x00, 0x07, 0x00, 0x00, 0x00];
        erased.resize(7 + MAX_FIRMWARE_LEN, 0xff);
        assert_eq!(
            Sighash::Versioned.hash(edition, 7, &[]),
            sha256::Hash::hash(&erased)
        );
        assert_eq!(
            Sighash::Product.hash(edition, 7, &[]),
            sha256::Hash::hash(&erased[1..])
        );
        assert_eq!(
            Sighash::Legacy.hash(edition, 7, &[]),
            sha256::Hash::hash(sha256::Hash::hash(&erased[3..]).as_byte_array())
        );
    }

    #[test]
    fn test_which_sighash() {
        for (version, expected) in [
            (Version::new(1, 0, 6), Sighash::Legacy),
            (Version::new(1, 1, 9), Sighash::Legacy),
            (Version::new(1, 2, 0), Sighash::Product),
            (Version::new(1, 2, 2), Sighash::Product),
            (Version::new(1, 2, 3), Sighash::Versioned),
            (Version::new(2, 0, 0), Sighash::Versioned),
        ] {
            assert_eq!(Sighash::of_bootloader(version), expected);
        }
        for (monotonic, expected) in [
            (0, Sighash::Legacy),
            (50, Sighash::Legacy),
            (51, Sighash::Product),
            (56, Sighash::Product),
            (57, Sighash::Versioned),
            (u32::MAX, Sighash::Versioned),
        ] {
            assert_eq!(Sighash::of_firmware(monotonic), expected);
        }
    }

    #[test]
    fn test_editions() {
        for edition in &EDITIONS {
            assert_eq!(Edition::new(edition.product).unwrap(), edition);
            let file = signed_file(edition.product, 59, 4, &[1]);
            let firmware = SignedFirmware::parse(&file).unwrap();
            assert_eq!(firmware.edition, edition);
            assert_eq!((firmware.monotonic, firmware.signing_keys), (59, 4));
        }
        assert!(matches!(
            Edition::new(Product::Unknown),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn test_parse_invalid() {
        let largest = signed_file(Product::BitBox02Multi, 1, 1, &vec![0; MAX_FIRMWARE_LEN]);
        assert_eq!(largest.len(), MAX_FILE_LEN);
        assert!(SignedFirmware::parse(&largest).is_ok());

        let mut too_big = largest.clone();
        too_big.push(0);
        let mut unknown_edition = largest.clone();
        unknown_edition[0] ^= 1;
        for invalid in [
            &[][..],
            &largest[..3],
            &largest[..4],
            &largest[..587],
            // No firmware after the signatures.
            &largest[..588],
            &too_big,
            &unknown_edition,
        ] {
            assert!(matches!(
                SignedFirmware::parse(invalid),
                Err(Error::InvalidFirmware(_))
            ));
        }
    }
}
