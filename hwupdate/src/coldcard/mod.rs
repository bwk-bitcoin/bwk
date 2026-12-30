//! Updates of the Coldcard, untested on hardware.
//!
//! USB is off until the user enters the PIN, so a listed Coldcard is unlocked, and an updated one
//! only comes back once unlocked.
//!
//! What the device does is from Coldcard/firmware at 8ba875bd8c253572133be3b560c5309b1b1dcafc,
//! `shared/usb.py` and `shared/auth.py`, and from its tags for the older versions.

pub mod firmware;
pub mod releases;
pub mod version;

use crate::{
    coldcard::{
        releases::Release,
        version::{FirmwareVersion, Model},
    },
    error::Error,
    http::Client,
    update::{DeviceInfo, Mode, UpdateCheck},
};
use bwk_hwi::coldcard::{
    api::{
        protocol::{DecodeError, Response},
        Api, Coldcard as Connection, Error as ApiError,
    },
    is_coldcard,
};
use hidapi::HidApi;
use std::ffi::CString;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coldcard {
    pub path: CString,
    /// Needed to open the device.
    pub serial_number: Option<String>,
}

impl Coldcard {
    pub fn list(hid: &HidApi) -> Vec<Self> {
        hid.device_list()
            .filter(|info| is_coldcard(info))
            .map(|info| Self {
                path: info.path().to_owned(),
                serial_number: info.serial_number().map(str::to_string),
            })
            .collect()
    }

    pub fn info(&self) -> Result<DeviceInfo, Error> {
        let (mut connection, has_seed) = open(&mut Api::new()?, self.serial_number()?)?;
        let reply = VersionReply::parse(&connection.version()?)?;
        Ok(DeviceInfo {
            model: reply.model.name().to_string(),
            mode: Mode::Normal,
            version: Some(reply.version),
            bootloader_version: Some(reply.bootloader_version),
            initialized: Some(has_seed),
            locked: Some(false),
        })
    }

    pub fn check(&self) -> Result<UpdateCheck, Error> {
        let (mut connection, _) = open(&mut Api::new()?, self.serial_number()?)?;
        let installed = Installed::read(&mut connection)?;
        drop(connection);
        let releases = releases::fetch(&Client::new())?;
        let latest = releases::latest(&releases, installed.model, installed.version.is_edge)?;
        Ok(UpdateCheck {
            installed: Some(installed.version.to_string()),
            latest: latest.version.to_string(),
            update_available: Some(installed.is_older_than(latest)),
            hash: Some(latest.sha256.to_string()),
            release_notes: None,
        })
    }

    fn serial_number(&self) -> Result<&str, Error> {
        self.serial_number
            .as_deref()
            .ok_or_else(|| Error::Unsupported("a Coldcard without a serial number".to_string()))
    }
}

/// What the device answers to a version request.
#[derive(Debug, PartialEq, Eq)]
struct VersionReply {
    version: String,
    bootloader_version: String,
    model: Model,
}

impl VersionReply {
    /// One field per line: build date, version, bootloader version, build time, model. The
    /// firmware says that others may follow.
    fn parse(reply: &str) -> Result<Self, Error> {
        let mut lines = reply.lines();
        let (Some(_), Some(version), Some(bootloader_version), Some(_), Some(label)) = (
            lines.next(),
            lines.next(),
            lines.next(),
            lines.next(),
            lines.next(),
        ) else {
            return Err(Error::InvalidVersion(reply.to_string()));
        };
        Ok(Self {
            version: version.to_string(),
            bootloader_version: bootloader_version.to_string(),
            model: Model::from_label(label)?,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct Installed {
    version: FirmwareVersion,
    model: Model,
}

impl Installed {
    fn read(connection: &mut Connection) -> Result<Self, Error> {
        let reply = VersionReply::parse(&connection.version()?)?;
        Ok(Self {
            version: reply.version.parse()?,
            model: reply.model,
        })
    }

    /// `release` has to be on the same track: an Edge release has a higher number than a more
    /// recent stable one.
    fn is_older_than(&self, release: &Release) -> bool {
        self.version.version < release.version.version
    }
}

/// Also tells whether the device holds a seed.
fn open(api: &mut Api, serial_number: &str) -> Result<(Connection, bool), Error> {
    if !api.is_present(serial_number)? {
        return Err(Error::DeviceNotFound);
    }
    let (connection, xpub) = api.open(serial_number, None)?;
    Ok((connection, xpub.is_some()))
}

impl From<ApiError> for Error {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::Hid(e) => Error::Hid(e),
            ApiError::UnexpectedResponse(Response::Refused) => Error::RefusedOnDevice,
            ApiError::Decoding(DecodeError::Protocol(reason)) => Error::Device(reason),
            e => Error::Device(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        coldcard::{
            releases::{Platform, Release},
            version::Model,
            Coldcard, Installed, VersionReply,
        },
        error::Error,
    };
    use bitcoin::hashes::{sha256, Hash};

    fn installed(version: &str, model: Model) -> Installed {
        Installed {
            version: version.parse().unwrap(),
            model,
        }
    }

    #[test]
    fn test_version_reply() {
        let expected = VersionReply {
            version: "5.6.3".to_string(),
            bootloader_version: "3.3.0".to_string(),
            model: Model::Mk4,
        };
        let reply = "2026-09-30\n5.6.3\n3.3.0\n20260930202659\nmk4";
        assert_eq!(VersionReply::parse(reply).unwrap(), expected);
        assert_eq!(
            VersionReply::parse(&format!("{reply}\nmore")).unwrap(),
            expected
        );
        for reply in ["", "2026-09-30\n5.6.3\n3.3.0\n20260930202659"] {
            assert!(matches!(
                VersionReply::parse(reply),
                Err(Error::InvalidVersion(invalid)) if invalid == reply
            ));
        }
        assert!(matches!(
            VersionReply::parse("2026-09-30\n5.6.3\n3.3.0\n20260930202659\nmk6"),
            Err(Error::Unsupported(reason)) if reason == "Coldcard model 'mk6'"
        ));
    }

    #[test]
    fn test_is_older_than() {
        let release = Release {
            file_name: "2026-09-30T2026-v5.6.3-mk-coldcard.dfu".to_string(),
            sha256: sha256::Hash::all_zeros(),
            date: "2026-09-30T2026".to_string(),
            version: "5.6.3".parse().unwrap(),
            platform: Platform::Mk,
            is_factory: false,
        };
        for (version, is_older) in [
            ("5.4.5", true),
            ("5.6.2", true),
            ("5.6.3", false),
            ("5.6.10", false),
        ] {
            assert_eq!(
                installed(version, Model::Mk4).is_older_than(&release),
                is_older,
                "{version}"
            );
        }
    }

    #[test]
    fn test_no_serial_number() {
        let coldcard = Coldcard {
            path: c"/dev/hidraw0".to_owned(),
            serial_number: None,
        };
        assert!(matches!(coldcard.info(), Err(Error::Unsupported(_))));
        assert!(matches!(coldcard.check(), Err(Error::Unsupported(_))));
    }
}
