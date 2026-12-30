//! The firmware releases of the Trezors, published on data.trezor.io.

use crate::{
    error::Error,
    http::Client,
    trezor::{
        firmware::Firmware,
        model::{Edition, Model},
    },
    version::Version,
};
use bitcoin::hashes::sha256;
use serde::Deserialize;
use std::str::FromStr;

const SERVER: &str = "https://data.trezor.io";
/// The URLs of the releases start with it, but the server does not have it.
const URL_PREFIX: &str = "data/";
const MAX_RELEASES_SIZE: u64 = 16 * 1024 * 1024;
/// Over the size of the flash of every model.
const MAX_FIRMWARE_SIZE: u64 = 16 * 1024 * 1024;

/// A release as the server describes it. The first ones have no Bitcoin-only edition.
#[derive(Debug, Clone, Deserialize)]
pub struct PublishedRelease {
    pub version: [u32; 3],
    pub min_firmware_version: [u32; 3],
    pub min_bootloader_version: [u32; 3],
    pub url: String,
    pub fingerprint: String,
    pub changelog: Option<String>,
    pub url_bitcoinonly: Option<String>,
    pub fingerprint_bitcoinonly: Option<String>,
    pub changelog_bitcoinonly: Option<String>,
}

/// Where the releases and the firmware files come from.
pub trait Server {
    fn releases(&self, model: Model) -> Result<Vec<PublishedRelease>, Error>;
    fn firmware(&self, url: &str) -> Result<Vec<u8>, Error>;
}

impl Server for Client {
    fn releases(&self, model: Model) -> Result<Vec<PublishedRelease>, Error> {
        let model = model.internal_name().to_lowercase();
        self.get_json(
            &format!("{SERVER}/firmware/{model}/releases.json"),
            MAX_RELEASES_SIZE,
        )
    }

    fn firmware(&self, url: &str) -> Result<Vec<u8>, Error> {
        self.get(url, MAX_FIRMWARE_SIZE)
    }
}

/// A firmware release for one edition of a model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub model: Model,
    pub edition: Edition,
    pub version: Version,
    /// Older firmwares cannot be updated to this one directly.
    pub min_firmware: Version,
    pub min_bootloader: Version,
    pub url: String,
    pub fingerprint: sha256::Hash,
    pub notes: Option<String>,
}

impl Release {
    pub fn latest(
        releases: Vec<PublishedRelease>,
        model: Model,
        edition: Edition,
    ) -> Result<Self, Error> {
        let (release, (url, fingerprint, notes)) = releases
            .into_iter()
            .filter_map(|release| {
                let edition = match edition {
                    Edition::Universal => (
                        release.url.clone(),
                        release.fingerprint.clone(),
                        release.changelog.clone(),
                    ),
                    Edition::BitcoinOnly => (
                        release.url_bitcoinonly.clone()?,
                        release.fingerprint_bitcoinonly.clone()?,
                        release.changelog_bitcoinonly.clone(),
                    ),
                };
                Some((release, edition))
            })
            .max_by_key(|(release, _)| release.version)
            .ok_or_else(|| Error::NoRelease(format!("{} {}", model.name(), edition.name())))?;
        let path = url
            .strip_prefix(URL_PREFIX)
            .ok_or_else(|| Error::InvalidReleases(format!("unexpected URL {url}")))?;
        Ok(Self {
            model,
            edition,
            version: version(release.version),
            min_firmware: version(release.min_firmware_version),
            min_bootloader: version(release.min_bootloader_version),
            url: format!("{SERVER}/{path}"),
            fingerprint: sha256::Hash::from_str(&fingerprint)
                .map_err(|e| Error::InvalidReleases(format!("fingerprint {fingerprint}: {e}")))?,
            notes,
        })
    }

    /// Fail if the file is not the firmware that was published.
    pub fn download(&self, server: &impl Server) -> Result<Firmware, Error> {
        let firmware = Firmware::parse(server.firmware(&self.url)?)?;
        firmware.check(self.model, self.edition)?;
        let actual = firmware.fingerprint();
        if actual != self.fingerprint {
            return Err(Error::WrongHash {
                url: self.url.clone(),
                expected: self.fingerprint,
                actual,
            });
        }
        if firmware.version != self.version {
            return Err(Error::InvalidFirmware(format!(
                "it has the version {}, {} was published",
                firmware.version, self.version
            )));
        }
        Ok(firmware)
    }
}

fn version([major, minor, patch]: [u32; 3]) -> Version {
    Version::new(major, minor, patch)
}

#[cfg(test)]
pub mod tests {
    use crate::{
        error::Error,
        http::Client,
        trezor::{
            firmware::{tests::image, Firmware},
            model::{Edition, Model},
            release::{PublishedRelease, Release, Server},
        },
        version::Version,
    };

    const LATEST: Version = Version::new(2, 13, 2);

    /// v2.13.2, v2.13.1 and v2.12.3 of the Safe 5.
    pub fn safe_5_releases() -> Vec<PublishedRelease> {
        serde_json::from_str(include_str!("../../tests/data/trezor/releases_t3t1.json")).unwrap()
    }

    /// v2.13.2 and v2.0.5, which has no Bitcoin-only edition.
    fn model_t_releases() -> Vec<PublishedRelease> {
        serde_json::from_str(include_str!("../../tests/data/trezor/releases_t2t1.json")).unwrap()
    }

    /// v1.15.0 and v1.3.6, which has no Bitcoin-only edition.
    fn one_releases() -> Vec<PublishedRelease> {
        serde_json::from_str(include_str!("../../tests/data/trezor/releases_t1b1.json")).unwrap()
    }

    struct File(Vec<u8>);

    impl Server for File {
        fn releases(&self, _model: Model) -> Result<Vec<PublishedRelease>, Error> {
            Ok(Vec::new())
        }

        fn firmware(&self, _url: &str) -> Result<Vec<u8>, Error> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn test_latest() {
        for (edition, file, fingerprint) in [
            (
                Edition::Universal,
                "trezor-t3t1-2.13.2.bin",
                "f15270e256d651858328084a95ff3eabd4f1cd2addb120ef99859fd3b4de188d",
            ),
            (
                Edition::BitcoinOnly,
                "trezor-t3t1-2.13.2-bitcoinonly.bin",
                "3b3118c859404d389b8df11bdc4e0f0394d714fb7867a5d76397f67c98f8a853",
            ),
        ] {
            // The order of the list does not matter.
            let mut releases = safe_5_releases();
            releases.reverse();
            let latest = Release::latest(releases, Model::Safe5, edition).unwrap();
            assert_eq!(latest.version, LATEST);
            assert_eq!(latest.min_firmware, Version::new(2, 7, 2));
            assert_eq!(latest.min_bootloader, Version::new(2, 1, 6));
            assert_eq!(
                latest.url,
                format!("https://data.trezor.io/firmware/t3t1/{file}")
            );
            assert_eq!(latest.fingerprint.to_string(), fingerprint);
            assert!(latest.notes.unwrap().starts_with("* "));
        }
    }

    #[test]
    fn test_latest_without_the_edition() {
        for (releases, model) in [(model_t_releases(), Model::T), (one_releases(), Model::One)] {
            let oldest = releases[1..].to_vec();
            assert!(Release::latest(oldest.clone(), model, Edition::Universal).is_ok());
            assert!(matches!(
                Release::latest(oldest, model, Edition::BitcoinOnly),
                Err(Error::NoRelease(name)) if name == format!("{} Bitcoin-only", model.name())
            ));
            assert!(Release::latest(releases, model, Edition::BitcoinOnly).is_ok());
        }
    }

    #[test]
    fn test_latest_invalid() {
        let mut releases = safe_5_releases();
        releases[0].url = "https://example.com/firmware.bin".to_string();
        assert!(matches!(
            Release::latest(releases, Model::Safe5, Edition::Universal),
            Err(Error::InvalidReleases(_))
        ));
        let mut releases = safe_5_releases();
        releases[0].fingerprint.pop();
        assert!(matches!(
            Release::latest(releases, Model::Safe5, Edition::Universal),
            Err(Error::InvalidReleases(_))
        ));
    }

    #[test]
    fn test_download() {
        let file = |model, vendor, version| File(image(model, vendor, version));
        let expected = file(Model::Safe5, "Trezor", LATEST);
        let mut release =
            Release::latest(safe_5_releases(), Model::Safe5, Edition::Universal).unwrap();
        assert!(matches!(
            release.download(&expected),
            Err(Error::WrongHash { expected, .. }) if expected == release.fingerprint
        ));

        release.fingerprint = Firmware::parse(expected.0.clone()).unwrap().fingerprint();
        assert_eq!(release.download(&expected).unwrap().version, LATEST);

        for file in [
            file(Model::Safe3RevB, "Trezor", LATEST),
            file(Model::Safe5, "Trezor Bitcoin-only", LATEST),
        ] {
            assert!(matches!(
                release.download(&file),
                Err(Error::InvalidFirmware(_))
            ));
        }

        let other = file(Model::Safe5, "Trezor", Version::new(2, 13, 1));
        release.fingerprint = Firmware::parse(other.0.clone()).unwrap().fingerprint();
        assert!(matches!(
            release.download(&other),
            Err(Error::InvalidFirmware(e)) if e.contains("2.13.1")
        ));
    }

    #[test]
    #[ignore = "downloads the latest firmwares"]
    fn test_live_latest() {
        let client = Client::new();
        for model in Model::ALL {
            let releases = client.releases(model).unwrap();
            for edition in [Edition::Universal, Edition::BitcoinOnly] {
                let latest = Release::latest(releases.clone(), model, edition).unwrap();
                let firmware = latest.download(&client).unwrap();
                assert!(latest.version >= latest.min_firmware);
                assert!(firmware.fix_version <= firmware.version);
                assert_eq!(firmware.vendor.is_some(), model != Model::One);
                println!(
                    "{} {} {} {}",
                    model.internal_name(),
                    edition.name(),
                    latest.version,
                    latest.fingerprint
                );
            }
        }
    }
}
