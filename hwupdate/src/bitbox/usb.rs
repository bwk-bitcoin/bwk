//! Access to the BitBox02 over USB.

use crate::{
    bitbox::{bootloader::communication_error, pairing::Pairings, Bitbox},
    error::Error,
    update::{Confirmation, Event, Mode},
    version::Version,
};
use bwk_backoff::Backoff;
use bwk_hwi::bitbox::api::{
    communication::{ReadWrite, U2fHidCommunication, BOOTLOADER_CMD},
    error::{BitBoxError, Error as ApiError},
    noise::{NoiseConfig, NoiseConfigNoCache},
    BitBox,
};
use hidapi::{HidApi, HidDevice};
use std::time::{Duration, Instant};

/// Erasing the flash is the longest the device takes to answer.
const READ_TIMEOUT: Duration = Duration::from_secs(120);
/// On Linux, a device that was just plugged is listed before the user may open it.
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SLEEP_MS: u64 = 100;

/// What a running firmware tells before it is unlocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareInfo {
    pub version: Version,
    pub unlocked: bool,
    /// `None` before v9.20.0.
    pub initialized: Option<bool>,
}

/// What an update needs from the USB devices.
pub trait Usb {
    fn list(&mut self) -> Result<Vec<Bitbox>, Error>;
    fn firmware_info(&mut self, bitbox: &Bitbox) -> Result<FirmwareInfo, Error>;
    fn open_bootloader(&mut self, bitbox: &Bitbox) -> Result<Box<dyn ReadWrite>, Error>;
    /// Ask the device to restart in bootloader mode, which the user confirms on it.
    fn enter_bootloader(
        &mut self,
        bitbox: &Bitbox,
        pairings: &Pairings,
        on_event: &mut impl FnMut(Event),
    ) -> Result<(), Error>;
}

pub struct HidUsb {
    hid: HidApi,
}

impl HidUsb {
    pub fn new() -> Result<Self, Error> {
        Ok(Self {
            hid: HidApi::new()?,
        })
    }

    fn open(&self, bitbox: &Bitbox) -> Result<HidDevice, Error> {
        let start = Instant::now();
        let mut backoff = Backoff::new_ms(MAX_SLEEP_MS);
        loop {
            match self.hid.open_path(&bitbox.path) {
                Ok(device) => return Ok(device),
                Err(e) if start.elapsed() >= OPEN_TIMEOUT => return Err(e.into()),
                Err(_) => backoff.snooze(),
            }
        }
    }

    fn connect(
        &self,
        bitbox: &Bitbox,
        noise_config: Box<dyn NoiseConfig>,
    ) -> Result<BitBox, Error> {
        if bitbox.mode != Mode::Normal {
            return Err(Error::Unsupported(
                "this request in bootloader mode".to_string(),
            ));
        }
        let device = self.open(bitbox)?;
        BitBox::from_hid_device_with_timeout(device, noise_config, READ_TIMEOUT).map_err(api_error)
    }
}

impl Usb for HidUsb {
    fn list(&mut self) -> Result<Vec<Bitbox>, Error> {
        self.hid.refresh_devices()?;
        let mut devices = Bitbox::list(&self.hid);
        // Some platforms list a HID device once per usage.
        devices.dedup();
        Ok(devices)
    }

    fn firmware_info(&mut self, bitbox: &Bitbox) -> Result<FirmwareInfo, Error> {
        firmware_info(&self.connect(bitbox, Box::new(NoiseConfigNoCache))?)
    }

    fn open_bootloader(&mut self, bitbox: &Bitbox) -> Result<Box<dyn ReadWrite>, Error> {
        Ok(Box::new(U2fHidCommunication::from_hid_device(
            self.open(bitbox)?,
            BOOTLOADER_CMD,
            Some(READ_TIMEOUT),
        )))
    }

    fn enter_bootloader(
        &mut self,
        bitbox: &Bitbox,
        pairings: &Pairings,
        on_event: &mut impl FnMut(Event),
    ) -> Result<(), Error> {
        let device = self.connect(bitbox, Box::new(pairings.clone()))?;
        let info = firmware_info(&device)?;
        if !info.unlocked && info.initialized != Some(false) {
            on_event(Event::Unlock);
        }
        let pairing = device.unlock_and_pair().map_err(api_error)?;
        if let Some(code) = pairing.get_pairing_code() {
            on_event(Event::Confirm {
                reason: Confirmation::Pairing,
                compare: Some(code),
            });
        }
        let device = pairing.wait_confirm().map_err(api_error)?;
        on_event(Event::Confirm {
            reason: Confirmation::Update,
            compare: None,
        });
        device.reboot_to_bootloader().map_err(api_error)
    }
}

fn firmware_info(device: &BitBox) -> Result<FirmwareInfo, Error> {
    let info = device.info();
    let version = &info.version;
    Ok(FirmwareInfo {
        // Only development firmwares have a suffix.
        version: format!("{}.{}.{}", version.major, version.minor, version.patch).parse()?,
        unlocked: info.unlocked,
        initialized: info.initialized,
    })
}

fn api_error(error: ApiError) -> Error {
    match error {
        ApiError::NoisePairingRejected | ApiError::BitBox(BitBoxError::UserAbort) => {
            Error::RefusedOnDevice
        }
        ApiError::Communication(e) => communication_error(e),
        ApiError::Version(version) => Error::Unsupported(format!(
            "this firmware of the BitBox02, {version} is required"
        )),
        ApiError::Hid(e) => Error::Hid(e),
        ApiError::NoiseConfig(e) => Error::Storage(e.to_string()),
        error => Error::Device(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use crate::{bitbox::usb::api_error, error::Error};
    use bwk_hwi::bitbox::api::{
        communication::Error as CommunicationError,
        error::{BitBoxError, Error as ApiError},
        noise::ConfigError,
    };

    #[test]
    fn test_api_error() {
        for refused in [
            ApiError::NoisePairingRejected,
            ApiError::BitBox(BitBoxError::UserAbort),
        ] {
            assert!(matches!(api_error(refused), Error::RefusedOnDevice));
        }
        assert!(matches!(
            api_error(ApiError::Communication(CommunicationError::Timeout)),
            Error::Timeout(_)
        ));
        assert!(matches!(
            api_error(ApiError::Communication(CommunicationError::Read)),
            Error::Communication(_)
        ));
        assert!(matches!(
            api_error(ApiError::Version(">=7.0.0")),
            Error::Unsupported(_)
        ));
        assert!(matches!(
            api_error(ApiError::NoiseConfig(ConfigError("invalid".to_string()))),
            Error::Storage(e) if e == "invalid"
        ));
        assert!(matches!(
            api_error(ApiError::BitBox(BitBoxError::Generic)),
            Error::Device(_)
        ));
    }
}
