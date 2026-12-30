//! What an update takes, reports and returns, whatever the vendor.

use crate::error::Error;
use std::path::PathBuf;

/// What a device tells about itself once connected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// With the edition, if the vendor has several.
    pub model: String,
    pub mode: Mode,
    /// As the device reports it. `None` if it has no firmware or cannot tell in this mode.
    pub version: Option<String>,
    pub bootloader_version: Option<String>,
    /// Whether the device holds a seed, if it tells.
    pub initialized: Option<bool>,
    pub locked: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Normal,
    /// Waiting for a firmware, maybe because an update was interrupted.
    Bootloader,
    /// Running a temporary OS that finishes an update, on a Ledger.
    Updater,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateCheck {
    pub installed: Option<String>,
    pub latest: String,
    /// `None` if the versions cannot be compared, in bootloader mode for example.
    pub update_available: Option<bool>,
    /// The hash of the latest firmware, as its vendor publishes it.
    pub hash: Option<String>,
    pub release_notes: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateOptions {
    /// Install the latest release even if it is not newer than the installed one.
    pub force: bool,
    /// Where to keep the pairing of a BitBox02 and the backup of the settings of a Ledger.
    ///
    /// Without it nothing is written to disk: the BitBox02 asks to confirm the pairing each time,
    /// and an interrupted update loses the backup.
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    AlreadyUpToDate {
        version: String,
    },
    Updated {
        version: String,
    },
    /// The device took the update, but did not come back to tell the version it runs.
    Unverified {
        version: String,
    },
}

/// A step of an update.
///
/// [`Event::Unlock`] and [`Event::Confirm`] wait for the user, until the next event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    FetchingReleases,
    /// There is something to install: nothing was changed yet.
    Updating {
        model: String,
        /// `None` if the device cannot tell.
        installed: Option<String>,
        latest: String,
    },
    Downloading {
        version: String,
        /// This firmware is only a step towards the latest one.
        intermediate: bool,
    },
    /// The user has to enter their PIN or password on the device.
    Unlock,
    /// The user has to confirm on the device.
    Confirm {
        reason: Confirmation,
        /// What the device displays, for the user to compare.
        compare: Option<String>,
    },
    Installing {
        version: String,
        intermediate: bool,
        /// The hash of the firmware, which some devices display when they start.
        hash: Option<String>,
    },
    Progress {
        stage: Stage,
        done: u64,
        total: u64,
    },
    /// The device restarts, maybe several times. It has to stay connected.
    WaitingForReboot,
    /// Something the user should know, that does not stop the update.
    Warning(String),
    /// The last event of a method that returns `Ok`, whatever the outcome. There is none if it
    /// fails.
    Done,
}

/// Emit [`Event::Done`] if it has to be.
pub fn finish<T>(result: Result<T, Error>, on_event: &mut impl FnMut(Event)) -> Result<T, Error> {
    if result.is_ok() {
        on_event(Event::Done);
    }
    result
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmation {
    /// Trust this computer.
    Pairing,
    /// Let the vendor's server manage the device.
    VendorAccess,
    Update,
    BackupSettings,
    RestoreSettings,
    OpenApp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    BackingUpSettings,
    Erasing,
    /// Sending the firmware, which the device may install as it comes.
    Firmware,
    Bootloader,
    /// The firmware of a secondary chip.
    Mcu,
    Verifying,
    RestoringSettings,
    RemovingApp,
    InstallingApp,
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        update::{finish, Event, Outcome},
    };

    #[test]
    fn test_finish() {
        let version = "1.0.0".to_string();
        for (result, expected) in [
            (
                Ok(Outcome::AlreadyUpToDate {
                    version: version.clone(),
                }),
                vec![Event::Done],
            ),
            (
                Ok(Outcome::Updated {
                    version: version.clone(),
                }),
                vec![Event::Done],
            ),
            (Ok(Outcome::Unverified { version }), vec![Event::Done]),
            (Err(Error::RefusedOnDevice), vec![]),
        ] {
            let mut events = Vec::new();
            let is_ok = result.is_ok();
            assert_eq!(finish(result, &mut |e| events.push(e)).is_ok(), is_ok);
            assert_eq!(events, expected);
        }
    }
}
