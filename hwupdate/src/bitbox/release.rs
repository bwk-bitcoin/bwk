//! The firmware releases of the BitBox02, published on GitHub.

use crate::{
    bitbox::{
        firmware::{SignedFirmware, MAX_FILE_LEN},
        intermediate::Intermediate,
    },
    error::Error,
    http::Client,
    version::Version,
};
use bitcoin::hashes::sha256;
use bwk_hwi::bitbox::api::communication::Product;
use serde::Deserialize;
use std::str::FromStr;

const RELEASES_URL: &str =
    "https://api.github.com/repos/BitBoxSwiss/bitbox02-firmware/releases?per_page=100";
const MAX_RELEASES_SIZE: u64 = 16 * 1024 * 1024;

const ASSET_SUFFIX: &str = ".signed.bin";
/// How the release notes introduce a firmware to install before the release itself.
const REQUIRED_FIRMWARE: &str = "install and run [firmware ";

/// A release as GitHub describes it.
#[derive(Debug, Clone, Deserialize)]
pub struct GithubRelease {
    pub draft: bool,
    pub prerelease: bool,
    pub body: Option<String>,
    pub assets: Vec<GithubAsset>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GithubAsset {
    pub name: String,
    pub browser_download_url: String,
}

/// Where the releases and the firmware files come from.
pub trait Server {
    fn releases(&self) -> Result<Vec<GithubRelease>, Error>;
    /// A signed firmware file.
    fn firmware(&self, url: &str) -> Result<Vec<u8>, Error>;

    fn intermediate(&self, intermediate: &Intermediate) -> Result<SignedFirmware, Error>
    where
        Self: Sized,
    {
        intermediate.download(self)
    }
}

impl Server for Client {
    fn releases(&self) -> Result<Vec<GithubRelease>, Error> {
        self.get_json(RELEASES_URL, MAX_RELEASES_SIZE)
    }

    fn firmware(&self, url: &str) -> Result<Vec<u8>, Error> {
        self.get(url, MAX_FILE_LEN as u64)
    }
}

/// A firmware release for one edition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
    pub url: String,
    /// The hash the device displays once updated, `None` if the notes do not give it.
    pub hash: Option<sha256::Hash>,
    pub notes: String,
}

impl Release {
    /// The newest release for `product`, drafts and prereleases left out.
    ///
    /// `name` is the one of the edition in the release notes.
    pub fn latest(
        releases: Vec<GithubRelease>,
        product: Product,
        name: &str,
    ) -> Result<Self, Error> {
        let (version, asset, notes) = releases
            .into_iter()
            .filter(|release| !release.draft && !release.prerelease)
            .filter_map(|release| {
                let (version, asset) = release
                    .assets
                    .into_iter()
                    .find_map(|asset| Some((asset_version(&asset.name, product)?, asset)))?;
                Some((version, asset, release.body.unwrap_or_default()))
            })
            .max_by_key(|(version, _, _)| *version)
            .ok_or_else(|| Error::NoRelease(name.to_string()))?;
        Ok(Self {
            version,
            url: asset.browser_download_url,
            hash: published_hash(&notes, name)?,
            notes,
        })
    }

    pub fn download(&self, server: &impl Server) -> Result<SignedFirmware, Error> {
        let firmware = SignedFirmware::parse(&server.firmware(&self.url)?)?;
        match self.hash {
            Some(expected) if !firmware.has_sighash(&expected) => Err(Error::WrongHash {
                url: self.url.clone(),
                expected,
                actual: firmware.signed_hash(),
            }),
            _ => Ok(firmware),
        }
    }

    /// The firmwares its notes ask older devices to install first.
    pub fn required_firmwares(&self) -> Result<Vec<Version>, Error> {
        self.notes
            .split(REQUIRED_FIRMWARE)
            .skip(1)
            .map(|rest| {
                let (version, _) = rest
                    .split_once(']')
                    .ok_or_else(|| Error::InvalidVersion(rest.chars().take(20).collect()))?;
                version.parse()
            })
            .collect()
    }
}

/// `None` if the file is not a firmware for `product`.
fn asset_version(name: &str, product: Product) -> Option<Version> {
    // The second ones were used until v9.24.0.
    let prefixes: &[&str] = match product {
        Product::Unknown => &[],
        Product::BitBox02Multi => &["firmware-bitbox02-multi.", "firmware."],
        Product::BitBox02BtcOnly => &["firmware-bitbox02-btconly.", "firmware-btc."],
        Product::BitBox02NovaMulti => &["firmware-bitbox02nova-multi."],
        Product::BitBox02NovaBtcOnly => &["firmware-bitbox02nova-btconly."],
    };
    let name = name.strip_suffix(ASSET_SUFFIX)?;
    prefixes
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))?
        .parse()
        .ok()
}

/// The notes give it between backticks after `<name>:`, on the same line or below.
fn published_hash(notes: &str, name: &str) -> Result<Option<sha256::Hash>, Error> {
    let label = format!("{name}:");
    let hash = notes
        .split(&label)
        .skip(1)
        .find_map(|rest| rest.trim_start().strip_prefix('`')?.split('`').next());
    match hash {
        None => Ok(None),
        Some(hash) => sha256::Hash::from_str(hash)
            .map(Some)
            .map_err(|e| Error::InvalidFirmware(format!("published hash of {name}: {e}"))),
    }
}

#[cfg(test)]
pub mod tests {
    use crate::{
        bitbox::{
            firmware::tests::{signed_file, v9_26_2_file},
            release::{asset_version, published_hash, GithubRelease, Release, Server},
        },
        error::Error,
        http::Client,
        version::Version,
    };
    use bitcoin::hashes::sha256;
    use bwk_hwi::bitbox::api::communication::Product;
    use std::str::FromStr;

    const MULTI: &str = "BitBox02 Multi";
    const BTC_ONLY: &str = "BitBox02 Bitcoin-only";
    pub const EDITIONS: [(Product, &str); 4] = [
        (Product::BitBox02Multi, MULTI),
        (Product::BitBox02BtcOnly, BTC_ONLY),
        (Product::BitBox02NovaMulti, "BitBox02 Nova Multi"),
        (Product::BitBox02NovaBtcOnly, "BitBox02 Nova Bitcoin-only"),
    ];

    /// v9.30.0, v9.27.2, v9.26.4 (without the Bitcoin-only editions) and v9.26.1.
    pub fn releases() -> Vec<GithubRelease> {
        serde_json::from_str(include_str!("../../tests/data/bitbox/releases.json")).unwrap()
    }

    fn hash(hex: &str) -> sha256::Hash {
        sha256::Hash::from_str(hex).unwrap()
    }

    struct File(Vec<u8>);

    impl Server for File {
        fn releases(&self) -> Result<Vec<GithubRelease>, Error> {
            Ok(Vec::new())
        }

        fn firmware(&self, _url: &str) -> Result<Vec<u8>, Error> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn test_latest() {
        for ((product, name), (file, expected)) in EDITIONS.into_iter().zip([
            (
                "firmware-bitbox02-multi",
                "198ae29f1a4868d3c2e0bf5936c43571dd73d399bd319ca3eb78146e0fac80f8",
            ),
            (
                "firmware-bitbox02-btconly",
                "28eae7b78e94cbf2272dd0b7ce40b17d717101df216aba371f8bb96c96c03465",
            ),
            (
                "firmware-bitbox02nova-multi",
                "fbfd11f8edaad46f0a1c58b6b5d27257c244816569f63101379785f8eb074ddb",
            ),
            (
                "firmware-bitbox02nova-btconly",
                "da9b1f26ba00c041c57797b5a3f4db29ab2e3bf59169e70490dc927181f6ff86",
            ),
        ]) {
            let latest = Release::latest(releases(), product, name).unwrap();
            assert_eq!(latest.version, Version::new(9, 30, 0));
            assert_eq!(latest.hash, Some(hash(expected)));
            assert!(latest.url.starts_with("https://github.com/BitBoxSwiss/"));
            assert!(latest.url.ends_with(&format!("/{file}.v9.30.0.signed.bin")));
        }
    }

    #[test]
    fn test_latest_leaves_out_drafts_and_prereleases() {
        let latest = |releases| Release::latest(releases, Product::BitBox02Multi, MULTI);
        let mut releases = releases();
        // The order of the list does not matter.
        releases.reverse();
        releases[3].draft = true;
        assert_eq!(
            latest(releases.clone()).unwrap().version,
            Version::new(9, 27, 2)
        );
        releases[2].prerelease = true;
        assert_eq!(
            latest(releases.clone()).unwrap().version,
            Version::new(9, 26, 4)
        );

        releases.truncate(1);
        releases[0].assets.clear();
        assert!(matches!(latest(releases), Err(Error::NoRelease(name)) if name == MULTI));
    }

    #[test]
    fn test_latest_needs_the_edition() {
        // v9.26.4 has no Bitcoin-only firmware.
        let releases = releases().split_off(2);
        let latest = Release::latest(releases, Product::BitBox02BtcOnly, BTC_ONLY).unwrap();
        assert_eq!(latest.version, Version::new(9, 26, 1));
        assert_eq!(
            latest.hash,
            Some(hash(
                "bf2811d30e5e92d0a89e2b18cd7e66c301d6b021ee06fecc3c031db18a6c217b"
            ))
        );
    }

    #[test]
    fn test_asset_version() {
        for (name, product, expected) in [
            (
                "firmware.v9.17.1.signed.bin",
                Product::BitBox02Multi,
                Some(Version::new(9, 17, 1)),
            ),
            (
                "firmware-btc.v9.17.1.signed.bin",
                Product::BitBox02BtcOnly,
                Some(Version::new(9, 17, 1)),
            ),
            (
                "firmware-btc.v9.17.1.signed.bin",
                Product::BitBox02Multi,
                None,
            ),
            ("firmware.v9.17.1.bin", Product::BitBox02Multi, None),
            (
                "firmware.v9.17.1-rc1.signed.bin",
                Product::BitBox02Multi,
                None,
            ),
            ("firmware.v9.17.1.signed.bin", Product::Unknown, None),
        ] {
            assert_eq!(asset_version(name, product), expected);
        }
    }

    #[test]
    fn test_published_hash() {
        let hex = "2b31aac25b05bbbc7ff5898ecf233744dbc9a8de1e68e082c4b94f17f38e05a2";
        for notes in [
            format!("- BitBox02 Multi: `{hex}`"),
            format!("BitBox02 Multi:\r\n\r\n`{hex}`\r\n"),
            format!("BitBox02 Multi: fixes\n- BitBox02 Multi: `{hex}`"),
        ] {
            assert_eq!(published_hash(&notes, MULTI).unwrap(), Some(hash(hex)));
            assert_eq!(published_hash(&notes, BTC_ONLY).unwrap(), None);
        }
        for notes in [
            "- BitBox02 Multi: `abcd`".to_string(),
            "- BitBox02 Multi: `".to_string(),
            format!("- BitBox02 Multi: `{hex}00`"),
        ] {
            assert!(matches!(
                published_hash(&notes, MULTI),
                Err(Error::InvalidFirmware(_))
            ));
        }
    }

    #[test]
    fn test_required_firmwares() {
        let latest = Release::latest(releases(), Product::BitBox02Multi, MULTI).unwrap();
        assert_eq!(
            latest.required_firmwares().unwrap(),
            [
                Version::new(9, 17, 1),
                Version::new(9, 26, 2),
                Version::new(9, 27, 2)
            ]
        );
        for notes in [
            "install and run [firmware v9",
            "install and run [firmware x]",
        ] {
            let release = Release {
                notes: notes.to_string(),
                ..latest.clone()
            };
            assert!(matches!(
                release.required_firmwares(),
                Err(Error::InvalidVersion(_))
            ));
        }
    }

    #[test]
    fn test_download() {
        let mut release = Release {
            version: Version::new(9, 26, 2),
            url: "https://example.com".to_string(),
            hash: Some(hash(
                "2b31aac25b05bbbc7ff5898ecf233744dbc9a8de1e68e082c4b94f17f38e05a2",
            )),
            notes: String::new(),
        };
        let firmware = release.download(&File(v9_26_2_file())).unwrap();
        assert_eq!(firmware.monotonic, 50);

        let mut changed = v9_26_2_file();
        changed[1000] ^= 1;
        assert!(matches!(
            release.download(&File(changed)),
            Err(Error::WrongHash { expected, .. }) if Some(expected) == release.hash
        ));

        release.hash = None;
        let other = signed_file(Product::BitBox02Multi, 59, 4, &[1]);
        assert_eq!(release.download(&File(other)).unwrap().monotonic, 59);
        assert!(matches!(
            release.download(&File(vec![0; 10])),
            Err(Error::InvalidFirmware(_))
        ));
    }

    #[test]
    #[ignore = "downloads the releases"]
    fn test_live_latest() {
        let client = Client::new();
        let releases = client.releases().unwrap();
        for (product, name) in EDITIONS {
            let latest = Release::latest(releases.clone(), product, name).unwrap();
            assert!(latest.version >= Version::new(9, 30, 0));
            assert!(latest.hash.is_some());
            let firmware = latest.download(&client).unwrap();
            assert_eq!(firmware.edition.product, product);
            println!("{name} {} {}", latest.version, firmware.monotonic);
        }
    }
}
