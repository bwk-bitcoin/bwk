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
    update::{Confirmation, DeviceInfo, Event, Mode, Outcome, Stage, UpdateCheck, UpdateOptions},
    version::Version,
};
use bwk_backoff::Backoff;
use bwk_hwi::coldcard::{
    api::{
        firmware::Firmware,
        protocol::{DecodeError, Response},
        Api, Coldcard as Connection, Error as ApiError, SignedMessage,
    },
    is_coldcard,
};
use hidapi::HidApi;
use std::{
    ffi::CString,
    time::{Duration, Instant},
};

const FIRMWARE_MAX_SIZE: u64 = 4 * 1024 * 1024;

const APPROVAL_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const RESTART_TIMEOUT: Duration = Duration::from_secs(60);
/// The device installs the firmware, then waits for the PIN.
const RETURN_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const MAX_POLL_INTERVAL_MS: u64 = 500;

/// Since this version the device asks to approve an update, then restarts by itself. Before, it
/// installed what it received at the next restart.
const FIRST_WITH_APPROVAL: Version = Version::new(4, 1, 0);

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

    /// Install the latest release of the track the device is on, stable or Edge.
    ///
    /// It returns [`Outcome::Updated`] only once the device came back and reported the new version.
    /// This takes the PIN: [`Outcome::Unverified`] means that it was not entered in time.
    pub fn update(
        &self,
        options: &UpdateOptions,
        mut on_event: impl FnMut(Event),
    ) -> Result<Outcome, Error> {
        let serial_number = self.serial_number()?;
        let mut api = Api::new()?;
        let (mut connection, _) = open(&mut api, serial_number)?;
        let installed = Installed::read(&mut connection)?;

        on_event(Event::FetchingReleases);
        let client = Client::new();
        let releases = releases::fetch(&client)?;
        let release = releases::latest(&releases, installed.model, installed.version.is_edge)?;
        if !options.force && !installed.is_older_than(release) {
            return Ok(Outcome::AlreadyUpToDate {
                version: installed.version.to_string(),
            });
        }

        let version = release.version.to_string();
        on_event(Event::Downloading {
            version: version.clone(),
            intermediate: false,
        });
        let dfu = client.download(&release.url(), release.sha256, FIRMWARE_MAX_SIZE)?;
        let firmware = firmware::parse(&dfu, release, installed.model)?;

        on_event(Event::Installing {
            version: version.clone(),
            intermediate: false,
            hash: None,
        });
        upload(&mut connection, firmware, &mut on_event)?;
        if installed.asks_approval() {
            on_event(Event::Confirm {
                reason: Confirmation::Update,
                compare: Some(version.clone()),
            });
            wait_for_approval(&mut connection)?;
            drop(connection);
        } else {
            connection.reboot()?;
        }

        on_event(Event::WaitingForReboot);
        wait_until(RESTART_TIMEOUT, "waiting for the device to restart", || {
            Ok(!api.is_present(serial_number)?)
        })?;
        on_event(Event::Unlock);
        let Some(running) = read_back(&mut api, serial_number, &mut on_event) else {
            return Ok(Outcome::Unverified { version });
        };
        if running != version {
            return Err(Error::NotUpdated(running));
        }
        on_event(Event::Done);
        Ok(Outcome::Updated { version })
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

    fn asks_approval(&self) -> bool {
        match self.model {
            Model::Mk2 | Model::Mk3 => self.version.version >= FIRST_WITH_APPROVAL,
            Model::Mk4 | Model::Mk5 | Model::Q => true,
        }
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

fn upload(
    connection: &mut Connection,
    firmware: Firmware,
    on_event: &mut impl FnMut(Event),
) -> Result<(), Error> {
    connection
        .upgrade(firmware, |done, total| {
            on_event(Event::Progress {
                stage: Stage::Firmware,
                done: done as u64,
                total: total as u64,
            })
        })
        .map_err(upload_error)
}

/// Some refusals are only the message of an assertion.
fn upload_error(error: ApiError) -> Error {
    match Error::from(error) {
        Error::Device(reason) if reason == "tmp" => {
            Error::Unsupported("updating while a temporary seed is in use".to_string())
        }
        Error::Device(reason) if reason == "psbt" => {
            Error::Unsupported("updating in HSM mode or under a spending policy".to_string())
        }
        error => error,
    }
}

fn wait_for_approval(connection: &mut Connection) -> Result<(), Error> {
    wait_until(APPROVAL_TIMEOUT, "waiting for the approval", || {
        is_approved(connection.get_signed_message())
    })
}

/// The device has no request to follow an update. The one for the signature of a message answers
/// for whatever the user is asked to approve, and the device goes away once they approve.
fn is_approved(answer: Result<Option<SignedMessage>, ApiError>) -> Result<bool, Error> {
    const NOTHING_TO_APPROVE: &str = "No active request";
    match answer {
        Ok(None) => Ok(false),
        Ok(Some(_)) => Err(Error::Device("a signed message".to_string())),
        Err(ApiError::Hid(_) | ApiError::TransmissionFailed) => Ok(true),
        Err(ApiError::Decoding(DecodeError::Protocol(reason))) if reason == NOTHING_TO_APPROVE => {
            Err(Error::RefusedOnDevice)
        }
        Err(e) => Err(e.into()),
    }
}

/// The version the device runs once it is back, `None` if it does not come back in time.
fn read_back(
    api: &mut Api,
    serial_number: &str,
    on_event: &mut impl FnMut(Event),
) -> Option<String> {
    let mut read = || -> Result<String, Error> {
        let (mut connection, _) = open(api, serial_number)?;
        Ok(VersionReply::parse(&connection.version()?)?.version)
    };
    let start = Instant::now();
    let mut backoff = Backoff::new_ms(MAX_POLL_INTERVAL_MS);
    loop {
        match read() {
            Ok(version) => return Some(version),
            // The device may be listed before it can be opened, so any error may be temporary.
            Err(e) if start.elapsed() > RETURN_TIMEOUT => {
                on_event(Event::Warning(format!("cannot read the new version: {e}")));
                return None;
            }
            Err(_) => backoff.snooze(),
        }
    }
}

fn wait_until(
    timeout: Duration,
    waiting: &'static str,
    mut is_done: impl FnMut() -> Result<bool, Error>,
) -> Result<(), Error> {
    let start = Instant::now();
    let mut backoff = Backoff::new_ms(MAX_POLL_INTERVAL_MS);
    while !is_done()? {
        if start.elapsed() > timeout {
            return Err(Error::Timeout(waiting));
        }
        backoff.snooze();
    }
    Ok(())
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
            firmware, is_approved,
            releases::{self, Platform, Release},
            upload_error,
            version::Model,
            wait_until, Coldcard, Installed, VersionReply, FIRMWARE_MAX_SIZE,
        },
        error::Error,
        http::Client,
        update::UpdateOptions,
    };
    use bitcoin::hashes::{sha256, Hash};
    use bwk_hwi::coldcard::api::{
        protocol::{DecodeError, Response},
        Error as ApiError, SignedMessage,
    };
    use hidapi::HidError;
    use std::time::Duration;

    fn installed(version: &str, model: Model) -> Installed {
        Installed {
            version: version.parse().unwrap(),
            model,
        }
    }

    fn protocol_error(reason: &str) -> ApiError {
        ApiError::Decoding(DecodeError::Protocol(reason.to_string()))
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
    fn test_asks_approval() {
        for (version, model, asks_approval) in [
            ("3.2.2", Model::Mk2, false),
            ("4.0.2", Model::Mk3, false),
            ("4.1.0", Model::Mk3, true),
            ("5.0.0", Model::Mk4, true),
            ("1.0.2Q", Model::Q, true),
        ] {
            assert_eq!(installed(version, model).asks_approval(), asks_approval);
        }
    }

    #[test]
    fn test_is_approved() {
        assert!(!is_approved(Ok(None)).unwrap());
        let disconnected = HidError::HidApiError {
            message: "No such device".to_string(),
        };
        assert!(is_approved(Err(ApiError::Hid(disconnected))).unwrap());
        assert!(is_approved(Err(ApiError::TransmissionFailed)).unwrap());
        for refusal in [
            protocol_error("No active request"),
            ApiError::UnexpectedResponse(Response::Refused),
        ] {
            assert!(matches!(
                is_approved(Err(refusal)),
                Err(Error::RefusedOnDevice)
            ));
        }
        assert!(matches!(
            is_approved(Err(protocol_error("Exception"))),
            Err(Error::Device(reason)) if reason == "Exception"
        ));
        let signature = SignedMessage {
            signature: [0; 65],
            address: String::new(),
        };
        assert!(matches!(
            is_approved(Ok(Some(signature))),
            Err(Error::Device(_))
        ));
    }

    #[test]
    fn test_upload_error() {
        for (reason, expected) in [
            (
                "tmp",
                "not supported: updating while a temporary seed is in use",
            ),
            (
                "psbt",
                "not supported: updating in HSM mode or under a spending policy",
            ),
            (
                "That downgrade is not supported.",
                "the device answered: That downgrade is not supported.",
            ),
        ] {
            assert_eq!(upload_error(protocol_error(reason)).to_string(), expected);
        }
    }

    #[test]
    fn test_wait_until() {
        let mut calls = 0;
        wait_until(Duration::from_secs(60), "for a test", || {
            calls += 1;
            Ok(calls == 3)
        })
        .unwrap();
        assert_eq!(calls, 3);
        assert!(matches!(
            wait_until(Duration::ZERO, "for a test", || Ok(false)),
            Err(Error::Timeout("for a test"))
        ));
        assert!(matches!(
            wait_until(Duration::from_secs(60), "for a test", || Err(
                Error::RefusedOnDevice
            )),
            Err(Error::RefusedOnDevice)
        ));
    }

    #[test]
    fn test_no_serial_number() {
        let coldcard = Coldcard {
            path: c"/dev/hidraw0".to_owned(),
            serial_number: None,
        };
        let mut events = Vec::new();
        let result = coldcard.update(&UpdateOptions::default(), |event| events.push(event));
        assert!(matches!(result, Err(Error::Unsupported(_))));
        assert!(events.is_empty());
        assert!(matches!(coldcard.info(), Err(Error::Unsupported(_))));
        assert!(matches!(coldcard.check(), Err(Error::Unsupported(_))));
    }

    #[test]
    #[ignore = "downloads the latest firmwares"]
    fn test_live_releases() {
        let client = Client::new();
        let releases = releases::fetch(&client).unwrap();
        for (model, is_edge) in [
            (Model::Mk2, false),
            (Model::Mk3, false),
            (Model::Mk4, false),
            (Model::Mk5, false),
            (Model::Q, false),
            (Model::Mk4, true),
            (Model::Mk5, true),
            (Model::Q, true),
        ] {
            let release = releases::latest(&releases, model, is_edge).unwrap();
            println!("{}: {}", model.name(), release.file_name);
            let dfu = client
                .download(&release.url(), release.sha256, FIRMWARE_MAX_SIZE)
                .unwrap();
            firmware::parse(&dfu, release, model).unwrap();
        }
    }
}
