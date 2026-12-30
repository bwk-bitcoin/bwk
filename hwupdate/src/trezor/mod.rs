//! Update the firmware of a Trezor.

use crate::{error::Error, update::Mode};
use bwk_hwi::trezor::{self, Software, UsbDevice};

pub mod firmware;
pub mod model;
pub mod release;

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
}

impl From<trezor::Error> for Error {
    fn from(error: trezor::Error) -> Self {
        match error {
            trezor::Error::NotConnected => Error::DeviceNotFound,
            trezor::Error::Timeout => Error::Timeout("waiting for the answer of the Trezor"),
            error => Error::Communication(error.to_string()),
        }
    }
}
