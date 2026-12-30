//! Update the firmware of a Trezor. The Safe 7 is not supported yet: its firmware only speaks
//! another protocol, THP.

use crate::{
    error::Error,
    http::Client,
    trezor::{
        release::{Release, Server},
        session::{RealUsb, Session, Usb},
        state::State,
        updater::{Timeouts, Updater},
    },
    update::{DeviceInfo, Event, Mode, Outcome, UpdateCheck, UpdateOptions},
};
use bwk_hwi::trezor::{self, Software, UsbDevice};

pub mod firmware;
pub mod model;
pub mod release;
pub mod session;
#[cfg(test)]
mod simulator;
pub mod state;
pub mod updater;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trezor {
    pub usb: UsbDevice,
}

impl Trezor {
    pub fn list() -> Result<Vec<Self>, Error> {
        Ok(trezor::list()?
            .into_iter()
            .map(|usb| Self { usb })
            .collect())
    }

    /// `None` if its USB ids do not tell.
    pub fn mode(&self) -> Option<Mode> {
        match self.usb.software {
            Software::Firmware => Some(Mode::Normal),
            Software::Bootloader => Some(Mode::Bootloader),
            Software::Legacy => None,
        }
    }

    /// Nothing has to be confirmed on the device.
    pub fn info(&self) -> Result<DeviceInfo, Error> {
        self.info_with(&mut RealUsb)
    }

    /// Compare the installed firmware with the latest release of its edition.
    pub fn check(&self) -> Result<UpdateCheck, Error> {
        self.check_with(&mut RealUsb, &Client::new())
    }

    /// Install the latest release of the edition it runs.
    ///
    /// It has to be the only Trezor connected. It fails before anything is erased if the edition
    /// is not known, or if the Trezor would erase its seed, even with [`UpdateOptions::force`].
    /// If a Safe model is interrupted, update it again to finish. A Model One or a Model T does
    /// not tell its edition anymore, and needs Trezor Suite.
    pub fn update(
        &self,
        options: &UpdateOptions,
        on_event: impl FnMut(Event),
    ) -> Result<Outcome, Error> {
        Updater {
            trezor: self,
            options,
            usb: RealUsb,
            server: Client::new(),
            on_event,
            timeouts: Timeouts::default(),
        }
        .run()
    }

    fn state(&self, usb: &mut impl Usb) -> Result<State, Error> {
        Session::open(usb, self)?.state()
    }

    fn info_with(&self, usb: &mut impl Usb) -> Result<DeviceInfo, Error> {
        let state = self.state(usb)?;
        Ok(DeviceInfo {
            model: state.name(),
            mode: state.mode,
            version: state.firmware.map(|version| version.to_string()),
            bootloader_version: state.bootloader.map(|version| version.to_string()),
            initialized: state.initialized,
            locked: state.locked,
        })
    }

    fn check_with(&self, usb: &mut impl Usb, server: &impl Server) -> Result<UpdateCheck, Error> {
        let state = self.state(usb)?;
        let edition = state.installed_edition()?;
        let latest = Release::latest(server.releases(state.model)?, state.model, edition)?;
        // The bootloader reports the version of a firmware even if it is not complete.
        let is_incomplete = match state.mode {
            Mode::Normal => Some(false),
            Mode::Bootloader | Mode::Updater => state.is_corrupted,
        };
        let update_available = match state.firmware {
            Some(installed) if installed < latest.version => Some(true),
            Some(_) => is_incomplete,
            None => None,
        };
        Ok(UpdateCheck {
            installed: state.firmware.map(|version| version.to_string()),
            latest: latest.version.to_string(),
            update_available,
            hash: Some(latest.fingerprint.to_string()),
            release_notes: latest.notes,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        trezor::{
            model::{Edition, Model},
            release::{tests::safe_5_releases, PublishedRelease, Server},
            simulator::Simulator,
            Trezor,
        },
        update::{DeviceInfo, Mode},
        version::Version,
    };
    use bwk_hwi::trezor::{Software, UsbDevice};

    struct Releases;

    impl Server for Releases {
        fn releases(&self, model: Model) -> Result<Vec<PublishedRelease>, Error> {
            assert_eq!(model, Model::Safe5);
            Ok(safe_5_releases())
        }

        fn firmware(&self, url: &str) -> Result<Vec<u8>, Error> {
            panic!("{url} is not needed")
        }
    }

    fn safe_5(version: Version) -> Simulator {
        Simulator::new(
            Model::Safe5,
            Edition::BitcoinOnly,
            version,
            Version::new(2, 1, 16),
        )
    }

    #[test]
    fn test_info() {
        let mut simulator = safe_5(Version::new(2, 13, 1));
        assert_eq!(
            simulator.trezor().info_with(&mut simulator).unwrap(),
            DeviceInfo {
                model: "Trezor Safe 5 Bitcoin-only".to_string(),
                mode: Mode::Normal,
                version: Some("2.13.1".to_string()),
                bootloader_version: None,
                initialized: Some(true),
                locked: Some(false),
            }
        );
        simulator.state().in_bootloader = true;
        assert_eq!(
            simulator.trezor().info_with(&mut simulator).unwrap(),
            DeviceInfo {
                model: "Trezor Safe 5 Bitcoin-only".to_string(),
                mode: Mode::Bootloader,
                version: Some("2.13.1".to_string()),
                bootloader_version: Some("2.1.16".to_string()),
                initialized: None,
                locked: None,
            }
        );
    }

    #[test]
    fn test_check() {
        for (installed, update_available) in [
            (Version::new(2, 13, 1), true),
            (Version::new(2, 13, 2), false),
            (Version::new(2, 13, 3), false),
        ] {
            let mut simulator = safe_5(installed);
            let check = simulator
                .trezor()
                .check_with(&mut simulator, &Releases)
                .unwrap();
            assert_eq!(check.installed, Some(installed.to_string()));
            assert_eq!(check.latest, "2.13.2");
            assert_eq!(check.update_available, Some(update_available));
            assert_eq!(
                check.hash.as_deref(),
                Some("3b3118c859404d389b8df11bdc4e0f0394d714fb7867a5d76397f67c98f8a853")
            );
            assert!(check.release_notes.unwrap().contains("149 hours"));
        }
    }

    #[test]
    fn test_check_in_bootloader_mode() {
        for (is_complete, tells_corrupted, update_available) in [
            (true, true, Some(false)),
            (false, true, Some(true)),
            (false, false, None),
        ] {
            let mut simulator = safe_5(Version::new(2, 13, 2));
            let mut state = simulator.state();
            state.in_bootloader = true;
            state.tells_corrupted = tells_corrupted;
            state.installed.as_mut().unwrap().is_complete = is_complete;
            drop(state);
            let check = simulator
                .trezor()
                .check_with(&mut simulator, &Releases)
                .unwrap();
            assert_eq!(check.update_available, update_available);
        }
    }

    #[test]
    fn test_unsupported() {
        let mut simulator = safe_5(Version::new(2, 13, 1));
        simulator.state().is_thp = true;
        let trezor = simulator.trezor();
        for error in [
            trezor.info_with(&mut simulator).unwrap_err(),
            trezor.check_with(&mut simulator, &Releases).unwrap_err(),
        ] {
            assert_eq!(
                error.to_string(),
                "not supported: the Trezor Safe 7 is not supported yet"
            );
        }

        let legacy = Trezor {
            usb: UsbDevice {
                bus: 1,
                address: 1,
                software: Software::Legacy,
            },
        };
        assert_eq!(legacy.mode(), None);
        assert!(matches!(
            legacy.info_with(&mut simulator),
            Err(Error::Unsupported(e)) if e.contains("too old")
        ));
    }
}
