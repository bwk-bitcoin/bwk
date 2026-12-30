//! Update the firmware and the Bitcoin apps of a Ledger.
//!
//! What to install comes from the API of Ledger Live. The device only accepts it from Ledger's
//! server, whose commands are relayed to the device.

mod apdu;
mod api;
mod apps;
mod error;
mod firmware_info;
mod genuine;
mod hsm;
mod reader;
#[cfg(test)]
mod test_utils;
mod usb;

pub use apps::BitcoinApp;
pub use error::LedgerError;

use crate::{
    error::Error,
    ledger::{api::Api, hsm::LedgerHsm, usb::connect},
    update::{DeviceInfo, Event, Mode},
};
use bwk_hwi::ledger::transport_hidapi::TransportNativeHID;
use hidapi::HidApi;
use std::ffi::CString;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    pub path: CString,
    pub model: Option<Model>,
}

impl Ledger {
    pub fn list(hid: &HidApi) -> Vec<Self> {
        TransportNativeHID::list_ledgers(hid)
            .map(|info| Self {
                path: info.path().to_owned(),
                model: Model::from_usb_product_id(info.product_id()),
            })
            .collect()
    }

    /// An open app is quit: only the dashboard tells about the firmware.
    pub fn info(&self) -> Result<DeviceInfo, Error> {
        let unknown = |initialized, locked| DeviceInfo {
            model: self
                .model
                .map_or("Ledger", |model| model.name())
                .to_string(),
            mode: Mode::Normal,
            version: None,
            bootloader_version: None,
            initialized,
            locked,
        };
        match connect(&mut HidApi::new()?, &self.path) {
            Ok(connected) => Ok(connected.firmware.device_info()),
            Err(Error::Ledger(LedgerError::Locked)) => Ok(unknown(None, Some(true))),
            Err(Error::Ledger(LedgerError::NotInitialized)) => Ok(unknown(Some(false), None)),
            Err(error) => Err(error),
        }
    }

    /// Ask Ledger's server whether the device is genuine: [`LedgerError::NotGenuine`] if not.
    pub fn check_genuine(&self, mut on_event: impl FnMut(Event)) -> Result<(), Error> {
        let connected = connect(&mut HidApi::new()?, &self.path)?;
        let info = &connected.firmware;
        info.check_normal_mode()?;
        let perso = Api::new().current_firmware(info)?.perso;
        genuine::check(
            &connected.device,
            &LedgerHsm,
            info.target_id,
            &perso,
            &mut on_event,
        )?;
        on_event(Event::Done);
        Ok(())
    }

    pub fn open_app(&self, app: BitcoinApp, mut on_event: impl FnMut(Event)) -> Result<(), Error> {
        let connected = connect(&mut HidApi::new()?, &self.path)?;
        connected.firmware.check_normal_mode()?;
        apps::open(&connected.device, app, &mut on_event)?;
        on_event(Event::Done);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Model {
    NanoS,
    NanoSPlus,
    NanoX,
    Stax,
    Flex,
    NanoGen5,
}

impl Model {
    /// The id is either a legacy one, or has the model in its first byte and the USB interfaces
    /// in the second. Same as `identifyUSBProductId` in the `@ledgerhq/devices` package.
    pub fn from_usb_product_id(product_id: u16) -> Option<Self> {
        match product_id {
            0x0001 => Some(Model::NanoS),
            0x0004 => Some(Model::NanoX),
            0x0005 => Some(Model::NanoSPlus),
            0x0006 => Some(Model::Stax),
            0x0007 => Some(Model::Flex),
            0x0008 => Some(Model::NanoGen5),
            0x1000..=0x10ff => Some(Model::NanoS),
            0x4000..=0x40ff => Some(Model::NanoX),
            0x5000..=0x50ff => Some(Model::NanoSPlus),
            0x6000..=0x60ff => Some(Model::Stax),
            0x7000..=0x70ff => Some(Model::Flex),
            0x8000..=0x80ff => Some(Model::NanoGen5),
            _ => None,
        }
    }

    /// Same as `identifyTargetId` in the `@ledgerhq/devices` package.
    pub fn from_target_id(target_id: u32) -> Option<Self> {
        match target_id >> 16 {
            0x3110 => Some(Model::NanoS),
            0x3300 => Some(Model::NanoX),
            0x3310 => Some(Model::NanoSPlus),
            0x3320 => Some(Model::Stax),
            0x3330 => Some(Model::Flex),
            0x3340 => Some(Model::NanoGen5),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Model::NanoS => "Ledger Nano S",
            Model::NanoSPlus => "Ledger Nano S Plus",
            Model::NanoX => "Ledger Nano X",
            Model::Stax => "Ledger Stax",
            Model::Flex => "Ledger Flex",
            Model::NanoGen5 => "Ledger Nano Gen5",
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::ledger::Model;

    #[test]
    fn test_model_from_usb_product_id() {
        for (product_id, model) in [
            (0x0001, Some(Model::NanoS)),
            (0x0004, Some(Model::NanoX)),
            (0x0005, Some(Model::NanoSPlus)),
            (0x0006, Some(Model::Stax)),
            (0x0007, Some(Model::Flex)),
            (0x0008, Some(Model::NanoGen5)),
            (0x1011, Some(Model::NanoS)),
            (0x4011, Some(Model::NanoX)),
            (0x5011, Some(Model::NanoSPlus)),
            (0x6011, Some(Model::Stax)),
            (0x7011, Some(Model::Flex)),
            (0x8011, Some(Model::NanoGen5)),
            (0x0000, None),
            (0x0002, None),
            (0x2011, None),
            (0x9011, None),
        ] {
            assert_eq!(Model::from_usb_product_id(product_id), model);
        }
    }

    #[test]
    fn test_model_from_target_id() {
        for (target_id, model) in [
            (0x3110_0004, Some(Model::NanoS)),
            (0x3300_0004, Some(Model::NanoX)),
            (0x3310_0004, Some(Model::NanoSPlus)),
            (0x3320_0004, Some(Model::Stax)),
            (0x3330_0004, Some(Model::Flex)),
            (0x3340_0004, Some(Model::NanoGen5)),
            // The target id of an MCU.
            (0x0501_0003, None),
        ] {
            assert_eq!(Model::from_target_id(target_id), model);
        }
    }
}
