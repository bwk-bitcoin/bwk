//! Update the firmware of a Trezor. The Safe 7 is not supported yet: its firmware only speaks
//! another protocol, THP.

use crate::{
    error::Error,
    http::Client,
    trezor::{
        release::{Release, Server},
        session::{RealUsb, Session, Usb},
        state::State,
    },
    update::{DeviceInfo, Mode, UpdateCheck},
};
use bwk_hwi::trezor::{self, Software, UsbDevice};

pub mod firmware;
pub mod model;
pub mod release;
pub mod session;
pub mod state;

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
