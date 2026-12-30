//! The firmware server of Blockstream, as used by `update_jade_fw.py` in the Jade repository.
//!
//! Only the full stable firmwares are used: no beta, and no delta, which is a smaller download for
//! a given installed version.

use crate::{error::Error, http::Client, version::Version};
use bitcoin::hashes::sha256;
use serde::Deserialize;

const SERVER_URL: &str = "https://jadefw.blockstream.com/bin";
/// The indexes are about 100 kB.
const MAX_INDEX_SIZE: u64 = 4 * 1024 * 1024;
/// The compressed firmwares are about 1 MB.
const MAX_FIRMWARE_SIZE: u64 = 8 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct Index {
    #[serde(default)]
    stable: Channel,
}

#[derive(Debug, Default, Deserialize)]
struct Channel {
    #[serde(default)]
    full: Vec<Entry>,
}

#[derive(Debug, Deserialize)]
struct Entry {
    filename: String,
    version: String,
    config: String,
    fwsize: u32,
    cmphash: sha256::Hash,
    fwhash: sha256::Hash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
    pub url: String,
    /// Size of the uncompressed firmware.
    pub size: u32,
    /// Hash of the file to download, which is compressed.
    pub file_hash: sha256::Hash,
    /// Hash of the uncompressed firmware, the one the device displays and checks.
    pub firmware_hash: sha256::Hash,
}

pub struct FirmwareServer {
    http: Client,
    url: String,
}

impl Default for FirmwareServer {
    fn default() -> Self {
        Self::new(Client::new(), SERVER_URL)
    }
}

impl FirmwareServer {
    pub fn new(http: Client, url: impl Into<String>) -> Self {
        Self {
            http,
            url: url.into(),
        }
    }

    /// The latest firmware for a hardware target, `jade2.0` for example, and a config, `ble` or
    /// `noradio` in any case.
    pub fn latest(&self, hw_target: &str, config: &str) -> Result<Release, Error> {
        let directory = format!("{}/{hw_target}", self.url);
        let index = self
            .http
            .get_json(&format!("{directory}/index.json"), MAX_INDEX_SIZE)?;
        latest_in(index, &directory, config)?
            .ok_or_else(|| Error::NoRelease(format!("{hw_target} with the config {config}")))
    }

    pub fn download(&self, release: &Release) -> Result<Vec<u8>, Error> {
        let firmware = self
            .http
            .download(&release.url, release.file_hash, MAX_FIRMWARE_SIZE)?;
        // The device refuses the others.
        if firmware.is_empty() || firmware.len() as u64 >= u64::from(release.size) {
            return Err(Error::InvalidFirmware(format!(
                "{} bytes once compressed, {} before",
                firmware.len(),
                release.size
            )));
        }
        Ok(firmware)
    }
}

fn latest_in(index: Index, directory: &str, config: &str) -> Result<Option<Release>, Error> {
    let releases = index
        .stable
        .full
        .into_iter()
        .filter(|entry| entry.config.eq_ignore_ascii_case(config))
        .map(|entry| release(entry, directory))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(releases.into_iter().max_by_key(|release| release.version))
}

fn release(entry: Entry, directory: &str) -> Result<Release, Error> {
    // The full firmwares are next to the index.
    if entry.filename.contains(['/', '\\']) {
        return Err(Error::InvalidFirmware(format!(
            "unexpected file name '{}'",
            entry.filename
        )));
    }
    Ok(Release {
        version: entry.version.parse()?,
        url: format!("{directory}/{}", entry.filename),
        size: entry.fwsize,
        file_hash: entry.cmphash,
        firmware_hash: entry.fwhash,
    })
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        jade::releases::{latest_in, FirmwareServer, Release},
        version::Version,
    };
    use bitcoin::hashes::{sha256, Hash};
    use std::str::FromStr;

    /// https://jadefw.blockstream.com/bin/jade2.0/index.json on 2026-09-24.
    const INDEX: &str = include_str!("../../tests/data/jade/index_jade2.0.json");

    fn latest(index: &str, config: &str) -> Result<Option<Release>, Error> {
        latest_in(serde_json::from_str(index).unwrap(), "https://dir", config)
    }

    #[test]
    fn test_latest() {
        let hash = |s| sha256::Hash::from_str(s).unwrap();
        assert_eq!(
            latest(INDEX, "BLE").unwrap().unwrap(),
            Release {
                version: Version::new(1, 0, 41),
                url: "https://dir/1.0.41_ble_1445888_fw.bin".to_string(),
                size: 1_445_888,
                file_hash: hash("323cb6b17671d153ece20af8f6a3ddce7142e4bcc6cf2577b9ab7c2a14d55660"),
                firmware_hash: hash(
                    "1dac2d6f605870147dfd40898be0feb61dc0e4374e81d92d5c274a76642f5ce3"
                ),
            }
        );
        assert_eq!(
            latest(INDEX, "NORADIO").unwrap().unwrap().url,
            "https://dir/1.0.41_noradio_1183744_fw.bin"
        );
        assert_eq!(latest(INDEX, "other").unwrap(), None);
    }

    fn entry(version: &str, filename: &str) -> String {
        let hash = sha256::Hash::hash(&[]);
        format!(
            r#"{{"filename": "{filename}", "version": "{version}", "config": "ble", "fwsize": 10,
                "cmphash": "{hash}", "fwhash": "{hash}"}}"#
        )
    }

    fn index(stable: &[String]) -> String {
        format!(
            r#"{{"beta": {{"full": [{}]}}, "stable": {{"full": [{}], "delta": []}}}}"#,
            entry("9.9.9", "beta.bin"),
            stable.join(",")
        )
    }

    #[test]
    fn test_latest_is_the_highest_stable() {
        let index = index(&[
            entry("1.0.9", "a.bin"),
            entry("1.0.10", "b.bin"),
            entry("1.0.2", "c.bin"),
        ]);
        let release = latest(&index, "ble").unwrap().unwrap();
        assert_eq!(release.version, Version::new(1, 0, 10));
        assert_eq!(release.url, "https://dir/b.bin");
    }

    #[test]
    fn test_no_stable_release() {
        for index in [r#"{}"#, r#"{"stable": {}}"#, &index(&[])] {
            assert_eq!(latest(index, "ble").unwrap(), None);
        }
    }

    #[test]
    fn test_invalid_release() {
        for filename in ["deltas/x.bin", "../x.bin", "..\\\\x.bin"] {
            assert!(matches!(
                latest(&index(&[entry("1.0.1", filename)]), "ble"),
                Err(Error::InvalidFirmware(_))
            ));
        }
        assert!(matches!(
            latest(&index(&[entry("latest", "x.bin")]), "ble"),
            Err(Error::InvalidVersion(version)) if version == "latest"
        ));
    }

    #[test]
    #[ignore = "needs the network"]
    fn test_live_releases() {
        let server = FirmwareServer::default();
        let mut releases = Vec::new();
        for hw_target in ["jade", "jade1.1", "jade2.0", "jade2.0c"] {
            for config in ["ble", "noradio"] {
                let release = server.latest(hw_target, config).unwrap();
                println!("{hw_target} {config}: {release:?}");
                assert!(release.url.starts_with(&format!(
                    "https://jadefw.blockstream.com/bin/{hw_target}/{}_{config}_",
                    release.version
                )));
                releases.push(release);
            }
        }
        let smallest = releases.iter().min_by_key(|r| r.size).unwrap();
        server.download(smallest).unwrap();
    }
}
