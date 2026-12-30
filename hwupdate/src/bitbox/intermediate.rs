//! The firmwares that have to be installed and started before the latest one.
//!
//! They update what the latest one relies on: the keys that sign the firmwares, then the
//! bootloader, twice.

use crate::{
    bitbox::{
        firmware::{Sighash, SignedFirmware},
        release::Server,
    },
    error::Error,
    version::Version,
};
use bitcoin::hashes::sha256;
use bwk_hwi::bitbox::api::communication::Product;
use std::str::FromStr;

const DOWNLOAD_URL: &str = "https://github.com/BitBoxSwiss/bitbox02-firmware/releases/download";

/// Raises the monotonic version to 37 once started.
const V9_17_1: Version = Version::new(9, 17, 1);
const V9_26_2: Version = Version::new(9, 26, 2);
const V9_27_2: Version = Version::new(9, 27, 2);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intermediate {
    pub version: Version,
    pub monotonic: u32,
    /// The bootloader it installs once started, if it does.
    pub bootloader: Option<Version>,
    /// With its tag, which has a `/` to encode.
    path: &'static str,
    unsigned_hash: &'static str,
}

const fn v9_17_1(path: &'static str, unsigned_hash: &'static str) -> Intermediate {
    Intermediate {
        version: V9_17_1,
        monotonic: 36,
        bootloader: None,
        path,
        unsigned_hash,
    }
}

const fn v9_26_2(path: &'static str, unsigned_hash: &'static str) -> Intermediate {
    Intermediate {
        version: V9_26_2,
        monotonic: 50,
        bootloader: Some(Version::new(1, 2, 2)),
        path,
        unsigned_hash,
    }
}

const fn v9_27_2(path: &'static str, unsigned_hash: &'static str) -> Intermediate {
    Intermediate {
        version: V9_27_2,
        monotonic: 56,
        bootloader: Some(Version::new(1, 2, 3)),
        path,
        unsigned_hash,
    }
}

// The hashes are the ones of the BitBoxApp:
// https://github.com/BitBoxSwiss/bitbox-wallet-app/blob/bf22060e00835e0341d59f8648ac00987169e76f/backend/devices/bitbox02bootloader/assets/unsigned-firmware.sha256
const MULTI: [Intermediate; 3] = [
    v9_17_1(
        "firmware%2Fv9.17.1/firmware.v9.17.1.signed.bin",
        "73bcd846f03691ecb6924ca4a47aaf2ca10be3a6201a6cc53ee3e24984aa8e29",
    ),
    v9_26_2(
        "firmware%2Fv9.26.2/firmware-bitbox02-multi.v9.26.2.signed.bin",
        "ab311b65ff68053420c4459980a1076bb21318a7b556e96704e8206fa411d30c",
    ),
    v9_27_2(
        "firmware%2Fv9.27.2/firmware-bitbox02-multi.v9.27.2.signed.bin",
        "3b36c6642d4f75d2a250a3f205efb4d70d183e2c0cf8882b60ccd0fe948d858e",
    ),
];
const BTC_ONLY: [Intermediate; 3] = [
    v9_17_1(
        "firmware-btc-only%2Fv9.17.1/firmware-btc.v9.17.1.signed.bin",
        "685ee47afaae0e9ad01bb22c40555040b0ab308cd0b0623a84fc2d8eb95e26a6",
    ),
    v9_26_2(
        "firmware%2Fv9.26.2/firmware-bitbox02-btconly.v9.26.2.signed.bin",
        "25dee90b71e95fa38d9eda304d65b35a2eb8d75d6362ccbfcc718441b1a6a55f",
    ),
    v9_27_2(
        "firmware%2Fv9.27.2/firmware-bitbox02-btconly.v9.27.2.signed.bin",
        "7e67b2c1a92ee3e7cd7479bf5322cab5de185fc6f8115ec7e4108a991311a783",
    ),
];
const NOVA_MULTI: [Intermediate; 2] = [
    v9_26_2(
        "firmware%2Fv9.26.2/firmware-bitbox02nova-multi.v9.26.2.signed.bin",
        "a3d4539bd3ef341e725fb3e25496328737decbfedc060f189b2d4242911b0dbd",
    ),
    v9_27_2(
        "firmware%2Fv9.27.2/firmware-bitbox02nova-multi.v9.27.2.signed.bin",
        "93f69c883d835d3f810981524eb6bdf1f3282532ad6b37aeb33db3f94b7b54fa",
    ),
];
const NOVA_BTC_ONLY: [Intermediate; 2] = [
    v9_26_2(
        "firmware%2Fv9.26.2/firmware-bitbox02nova-btconly.v9.26.2.signed.bin",
        "3f38bf0fc6f4766044a6f86ad6fae7cf52fbf825d59a9e7afbe17e795348e68c",
    ),
    v9_27_2(
        "firmware%2Fv9.27.2/firmware-bitbox02nova-btconly.v9.27.2.signed.bin",
        "b70e00ca51fb95d1e71b4258411662d1783c6e5aed2cc0f6318bb244108360e5",
    ),
];

impl Intermediate {
    /// From the oldest to the newest.
    pub fn all(product: Product) -> &'static [Self] {
        match product {
            Product::Unknown => &[],
            Product::BitBox02Multi => &MULTI,
            Product::BitBox02BtcOnly => &BTC_ONLY,
            Product::BitBox02NovaMulti => &NOVA_MULTI,
            Product::BitBox02NovaBtcOnly => &NOVA_BTC_ONLY,
        }
    }

    /// Whether this module knows how to go through a firmware the release notes require.
    pub fn is_known(version: Version) -> bool {
        [V9_17_1, V9_26_2, V9_27_2].contains(&version)
    }

    /// The one to install or to start next, `None` when the device is ready for `target`.
    ///
    /// `installed` and `target` are monotonic versions. The bootloader would refuse the
    /// firmwares signed for another one, which have nothing left to do on it anyway.
    pub fn next(
        product: Product,
        bootloader: Version,
        installed: u32,
        target: u32,
    ) -> Option<&'static Self> {
        Self::all(product).iter().find(|intermediate| {
            intermediate.monotonic < target
                && intermediate.monotonic >= installed
                && Sighash::of_firmware(intermediate.monotonic)
                    == Sighash::of_bootloader(bootloader)
                && intermediate
                    .bootloader
                    .is_none_or(|updated| bootloader < updated)
        })
    }

    pub fn download(&self, server: &impl Server) -> Result<SignedFirmware, Error> {
        let url = format!("{DOWNLOAD_URL}/{}", self.path);
        let firmware = SignedFirmware::parse(&server.firmware(&url)?)?;
        let expected = sha256::Hash::from_str(self.unsigned_hash)
            .map_err(|e| Error::InvalidFirmware(e.to_string()))?;
        let actual = firmware.unsigned_hash();
        if actual != expected {
            return Err(Error::WrongHash {
                url,
                expected,
                actual,
            });
        }
        if firmware.monotonic != self.monotonic {
            return Err(Error::InvalidFirmware(format!(
                "v{} has the monotonic version {}, not {}",
                self.version, firmware.monotonic, self.monotonic
            )));
        }
        Ok(firmware)
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        bitbox::{
            firmware::tests::{signed_file, v9_26_2_file},
            intermediate::{Intermediate, BTC_ONLY},
            release::{
                tests::{releases, EDITIONS},
                GithubRelease, Release, Server,
            },
        },
        error::Error,
        http::Client,
        version::Version,
    };
    use bwk_hwi::bitbox::api::communication::Product;

    const TARGET: u32 = 59;

    fn next(product: Product, bootloader: Version, installed: u32, target: u32) -> Option<u32> {
        Intermediate::next(product, bootloader, installed, target).map(|i| i.monotonic)
    }

    #[test]
    fn test_next() {
        let old = Version::new(1, 0, 6);
        let v1_2_0 = Version::new(1, 2, 0);
        let v1_2_2 = Version::new(1, 2, 2);
        let v1_2_3 = Version::new(1, 2, 3);
        for (bootloader, installed, expected) in [
            (old, 0, Some(36)),
            (old, 1, Some(36)),
            // Installed, but did not start yet.
            (old, 36, Some(36)),
            (old, 37, Some(50)),
            (old, 50, Some(50)),
            (v1_2_0, 50, Some(56)),
            (v1_2_2, 1, Some(56)),
            (v1_2_2, 50, Some(56)),
            (v1_2_2, 55, Some(56)),
            (v1_2_2, 56, Some(56)),
            (v1_2_3, 1, None),
            (v1_2_3, 56, None),
            (v1_2_3, 57, None),
            // It cannot take v9.26.2 anymore: the check of the target refuses it.
            (old, 51, None),
        ] {
            assert_eq!(
                next(Product::BitBox02Multi, bootloader, installed, TARGET),
                expected,
                "bootloader {bootloader}, firmware {installed}"
            );
        }
    }

    #[test]
    fn test_next_nova() {
        let old = Version::new(1, 1, 2);
        for product in [Product::BitBox02NovaMulti, Product::BitBox02NovaBtcOnly] {
            assert_eq!(next(product, old, 1, TARGET), Some(50));
            assert_eq!(next(product, old, 50, TARGET), Some(50));
            assert_eq!(next(product, Version::new(1, 2, 2), 50, TARGET), Some(56));
            assert_eq!(next(product, Version::new(1, 2, 3), 56, TARGET), None);
        }
    }

    #[test]
    fn test_next_older_target() {
        let old = Version::new(1, 0, 6);
        for target in [30, 36] {
            assert_eq!(next(Product::BitBox02Multi, old, 1, target), None);
        }
        let v1_2_2 = Version::new(1, 2, 2);
        assert_eq!(next(Product::BitBox02Multi, v1_2_2, 50, 56), None);
    }

    #[test]
    fn test_known() {
        let release =
            Release::latest(releases(), Product::BitBox02Multi, "BitBox02 Multi").unwrap();
        for version in release.required_firmwares().unwrap() {
            assert!(Intermediate::is_known(version));
        }
        assert!(!Intermediate::is_known(Version::new(9, 40, 0)));
        for (product, _) in EDITIONS {
            for intermediate in Intermediate::all(product) {
                assert!(Intermediate::is_known(intermediate.version));
            }
        }
    }

    struct File(Vec<u8>);

    impl Server for File {
        fn releases(&self) -> Result<Vec<GithubRelease>, Error> {
            Ok(Vec::new())
        }

        fn firmware(&self, url: &str) -> Result<Vec<u8>, Error> {
            assert_eq!(
                url,
                "https://github.com/BitBoxSwiss/bitbox02-firmware/releases/download/\
                firmware%2Fv9.26.2/firmware-bitbox02-btconly.v9.26.2.signed.bin"
            );
            Ok(self.0.clone())
        }
    }

    #[test]
    fn test_download() {
        let v9_26_2 = &BTC_ONLY[1];
        let firmware = v9_26_2.download(&File(v9_26_2_file())).unwrap();
        assert_eq!(firmware.edition.product, Product::BitBox02BtcOnly);

        let other = signed_file(Product::BitBox02BtcOnly, 50, 3, &[1]);
        assert!(matches!(
            v9_26_2.download(&File(other)),
            Err(Error::WrongHash { .. })
        ));

        // The version is not part of the pinned hash.
        let mut other_version = v9_26_2_file();
        other_version[4 + 388] = 51;
        assert!(matches!(
            v9_26_2.download(&File(other_version)),
            Err(Error::InvalidFirmware(_))
        ));
    }

    #[test]
    #[ignore = "downloads the firmwares"]
    fn test_live_intermediates() {
        let client = Client::new();
        for (product, _) in EDITIONS {
            for intermediate in Intermediate::all(product) {
                let firmware = intermediate.download(&client).unwrap();
                assert_eq!(firmware.edition.product, product);
            }
        }
    }
}
