//! The firmwares Coinkite publishes.
//!
//! The only list of them made for machines is `signatures.txt`, the hashes of the files signed
//! with PGP. The signature is not checked here: the list is trusted because it comes from GitHub
//! over HTTPS, and the Coldcard checks the signature of the firmware itself before installing it.
//!
//! The model and the version are only in the file names. A name that is not understood is an error,
//! even for another model: Coinkite renamed the `mk4` files to `mk` in 2026, and ignoring the
//! names we do not know would have reported old firmwares as the latest since then.

use crate::{
    coldcard::version::{FirmwareVersion, Model},
    error::Error,
    http::Client,
};
use bitcoin::hashes::sha256;

const SIGNATURES_URL: &str =
    "https://raw.githubusercontent.com/Coldcard/firmware/master/releases/signatures.txt";
const DOWNLOADS_URL: &str = "https://coldcard.com/downloads";
const SIGNATURES_MAX_SIZE: u64 = 1024 * 1024;

const SIGNED_MESSAGE: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const SIGNATURE: &str = "-----BEGIN PGP SIGNATURE-----";

/// The hardware in the name of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// No hardware in the name: before the Mk4, all the models had the same firmware.
    Unnamed,
    /// Test releases of the Mk4 code for the Mk3, that were abandoned.
    Mk3,
    Mk4,
    /// Mk4 and Mk5.
    Mk,
    Q,
}

impl Platform {
    fn supports(&self, model: Model) -> bool {
        match self {
            Platform::Unnamed => matches!(model, Model::Mk2 | Model::Mk3),
            Platform::Mk3 => false,
            Platform::Mk4 => model == Model::Mk4,
            Platform::Mk => matches!(model, Model::Mk4 | Model::Mk5),
            Platform::Q => model == Model::Q,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub file_name: String,
    pub sha256: sha256::Hash,
    /// As in the file name, `2026-09-30T2026`.
    pub date: String,
    pub version: FirmwareVersion,
    pub platform: Platform,
    /// With the bootloader, for new devices only.
    pub is_factory: bool,
}

impl Release {
    pub fn url(&self) -> String {
        format!("{DOWNLOADS_URL}/{}", self.file_name)
    }

    /// `file_name` is `<date>-v<version>[-<hardware>]-coldcard[-factory].dfu`.
    fn parse(file_name: &str, sha256: sha256::Hash) -> Option<Self> {
        let name = file_name.strip_suffix(".dfu")?;
        let (name, is_factory) = match name.strip_suffix("-factory") {
            Some(name) => (name, true),
            None => (name, false),
        };
        let (date, name) = name.strip_suffix("-coldcard")?.split_once("-v")?;
        let (version, platform) = match name.split_once('-') {
            None => (name, Platform::Unnamed),
            Some((version, "mk3")) => (version, Platform::Mk3),
            Some((version, "mk4")) => (version, Platform::Mk4),
            Some((version, "mk")) => (version, Platform::Mk),
            Some((version, "q1")) => (version, Platform::Q),
            Some(_) => return None,
        };
        let version: FirmwareVersion = version.parse().ok()?;
        if !is_date(date) || version.is_q != (platform == Platform::Q) {
            return None;
        }
        Some(Self {
            file_name: file_name.to_string(),
            sha256,
            date: date.to_string(),
            version,
            platform,
            is_factory,
        })
    }
}

fn is_date(s: &str) -> bool {
    const PATTERN: &str = "0000-00-00T0000";
    s.len() == PATTERN.len()
        && s.bytes()
            .zip(PATTERN.bytes())
            .all(|(byte, expected)| match expected {
                b'0' => byte.is_ascii_digit(),
                _ => byte == expected,
            })
}

pub fn fetch(client: &Client) -> Result<Vec<Release>, Error> {
    let signatures = client.get(SIGNATURES_URL, SIGNATURES_MAX_SIZE)?;
    let signatures = String::from_utf8(signatures)
        .map_err(|_| Error::InvalidReleases("not a text file".to_string()))?;
    parse_signatures(&signatures)
}

fn parse_signatures(signatures: &str) -> Result<Vec<Release>, Error> {
    let invalid = |reason: &str| Error::InvalidReleases(reason.to_string());
    let mut lines = signatures.lines();
    if lines.next() != Some(SIGNED_MESSAGE) {
        return Err(invalid("not a PGP signed message"));
    }
    // The PGP headers end with an empty line.
    let mut lines = lines.skip_while(|line| !line.is_empty()).skip(1);
    let mut releases = Vec::new();
    loop {
        let line = lines.next().ok_or_else(|| invalid("truncated"))?;
        if line == SIGNATURE {
            return Ok(releases);
        }
        if !line.is_empty() {
            releases.extend(parse_line(line)?);
        }
    }
}

/// `None` if the line is about a document.
fn parse_line(line: &str) -> Result<Option<Release>, Error> {
    let invalid = || Error::InvalidReleases(format!("unknown entry '{line}'"));
    let (hash, file_name) = line.split_once("  ").ok_or_else(invalid)?;
    let hash = hash.parse().map_err(|_| invalid())?;
    if file_name.ends_with(".md") {
        return Ok(None);
    }
    Release::parse(file_name, hash)
        .map(Some)
        .ok_or_else(invalid)
}

/// The latest release for this model, among the stable ones or among the Edge ones.
pub fn latest(releases: &[Release], model: Model, is_edge: bool) -> Result<&Release, Error> {
    releases
        .iter()
        .filter(|release| {
            !release.is_factory
                && release.version.is_edge == is_edge
                && release.platform.supports(model)
        })
        // A release may have been built again under the same version.
        .max_by_key(|release| (release.version.version, &release.date))
        .ok_or_else(|| Error::NoRelease(model.name().to_string()))
}

#[cfg(test)]
mod tests {
    use crate::{
        coldcard::{
            releases::{latest, parse_signatures, Release, SIGNATURE},
            version::Model,
        },
        error::Error,
    };

    const SIGNATURES: &str = include_str!("../../tests/data/coldcard/signatures.txt");
    const HASH: &str = "5c05c0b84893fdcd384c59f3124682e915e370dc8dbd44c96b239254216f2fb2";

    /// The fixture with one more entry.
    fn with_entry(entry: &str) -> Result<Vec<Release>, Error> {
        parse_signatures(&SIGNATURES.replace(SIGNATURE, &format!("{entry}\n{SIGNATURE}")))
    }

    #[test]
    fn test_latest() {
        let releases = parse_signatures(SIGNATURES).unwrap();
        assert_eq!(releases.len(), 19);
        for (model, is_edge, file_name) in [
            (Model::Mk2, false, "2026-07-31T1248-v4.2.0-coldcard.dfu"),
            (Model::Mk3, false, "2026-07-31T1248-v4.2.0-coldcard.dfu"),
            (Model::Mk4, false, "2026-09-30T2026-v5.6.3-mk-coldcard.dfu"),
            (Model::Mk5, false, "2026-09-30T2026-v5.6.3-mk-coldcard.dfu"),
            (Model::Q, false, "2026-09-30T2025-v1.5.3Q-q1-coldcard.dfu"),
            (Model::Mk4, true, "2026-11-17T1903-v6.6.2X-mk-coldcard.dfu"),
            (Model::Mk5, true, "2026-11-17T1903-v6.6.2X-mk-coldcard.dfu"),
            (Model::Q, true, "2026-11-17T1902-v6.6.2QX-q1-coldcard.dfu"),
        ] {
            assert_eq!(
                latest(&releases, model, is_edge).unwrap().file_name,
                file_name
            );
        }
        assert!(matches!(
            latest(&releases, Model::Mk3, true),
            Err(Error::NoRelease(model)) if model == "Coldcard Mk3"
        ));
    }

    #[test]
    fn test_release() {
        let releases = parse_signatures(SIGNATURES).unwrap();
        let release = latest(&releases, Model::Mk4, false).unwrap();
        assert_eq!(
            release.url(),
            "https://coldcard.com/downloads/2026-09-30T2026-v5.6.3-mk-coldcard.dfu"
        );
        assert_eq!(
            release.sha256.to_string(),
            "b3a284309d878c489c1233697e0096c0a328e67f2efc3390aaaf494a359c865b"
        );
        assert_eq!(release.version.to_string(), "5.6.3");
        assert_eq!(release.date, "2026-09-30T2026");
    }

    #[test]
    fn test_order() {
        // By number, not by letter, and by date for the same version.
        for file_name in [
            "2026-10-01T0000-v5.6.10-mk-coldcard.dfu",
            "2026-09-30T2027-v5.6.3-mk-coldcard.dfu",
        ] {
            let releases = with_entry(&format!("{HASH}  {file_name}")).unwrap();
            assert_eq!(
                latest(&releases, Model::Mk4, false).unwrap().file_name,
                file_name
            );
        }
    }

    #[test]
    fn test_unknown_entries() {
        for entry in [
            // A hardware we do not know, or a new name for one we do.
            format!("{HASH}  2027-01-01T0000-v5.7.0-mk6-coldcard.dfu"),
            format!("{HASH}  2027-01-01T0000-v5.7.0-mk-q1-coldcard.dfu"),
            // The version of a Q for a Mk, and the other way around.
            format!("{HASH}  2027-01-01T0000-v1.6.0Q-mk-coldcard.dfu"),
            format!("{HASH}  2027-01-01T0000-v1.6.0-q1-coldcard.dfu"),
            format!("{HASH}  2027-01-01T0000-v5.7.0rc1-mk-coldcard.dfu"),
            format!("{HASH}  2027-01-01T0000-v5.7-mk-coldcard.dfu"),
            format!("{HASH}  2027-01-01-v5.7.0-mk-coldcard.dfu"),
            format!("{HASH}  2027-01-01T0000-v5.7.0-mk-coldcard-debug.dfu"),
            format!("{HASH}  2027-01-01T0000-v5.7.0-mk-coldcard.bin"),
            format!("{HASH} 2027-01-01T0000-v5.7.0-mk-coldcard.dfu"),
            "5c05  2027-01-01T0000-v5.7.0-mk-coldcard.dfu".to_string(),
            "hello".to_string(),
        ] {
            assert!(
                matches!(
                    with_entry(&entry),
                    Err(Error::InvalidReleases(reason)) if reason == format!("unknown entry '{entry}'")
                ),
                "{entry}"
            );
        }
    }

    #[test]
    fn test_not_a_signed_message() {
        let truncated = SIGNATURES.split(SIGNATURE).next().unwrap();
        for signatures in ["", "<html></html>", truncated] {
            assert!(matches!(
                parse_signatures(signatures),
                Err(Error::InvalidReleases(_))
            ));
        }
    }
}
