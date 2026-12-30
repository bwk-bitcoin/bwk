//! Update the firmware of a BitBox02, through its bootloader.

use crate::{
    bitbox::{
        bootloader::Bootloader,
        firmware::Edition,
        release::{Release, Server},
        updater::{Timeouts, Updater},
        usb::{HidUsb, Usb},
    },
    error::Error,
    http::Client,
    update::{DeviceInfo, Event, Mode, Outcome, UpdateCheck, UpdateOptions},
    version::Version,
};
use bwk_hwi::bitbox::api::{
    communication::Product,
    usb::{bootloader_product, firmware_product},
};
use hidapi::HidApi;
use std::ffi::CString;

pub mod bootloader;
pub mod firmware;
pub mod intermediate;
pub mod pairing;
pub mod release;
#[cfg(test)]
mod simulator;
pub mod updater;
pub mod usb;

#[derive(Debug, Clone, PartialEq)]
pub struct Bitbox {
    pub path: CString,
    pub product: Product,
    pub mode: Mode,
    /// The version of the firmware, or of the bootloader in bootloader mode.
    pub serial_number: Option<String>,
}

impl Bitbox {
    pub fn list(hid: &HidApi) -> Vec<Self> {
        hid.device_list().filter_map(Self::from_hid).collect()
    }

    fn from_hid(info: &hidapi::DeviceInfo) -> Option<Self> {
        let (product, mode) = match firmware_product(info) {
            Some(product) => (product, Mode::Normal),
            None => (bootloader_product(info)?, Mode::Bootloader),
        };
        Some(Self {
            path: info.path().to_owned(),
            product,
            mode,
            serial_number: info.serial_number().map(str::to_string),
        })
    }

    pub fn name(&self) -> &'static str {
        match self.product {
            Product::Unknown => "BitBox02 (unknown edition)",
            Product::BitBox02Multi => "BitBox02 Multi",
            Product::BitBox02BtcOnly => "BitBox02 Bitcoin-only",
            Product::BitBox02NovaMulti => "BitBox02 Nova Multi",
            Product::BitBox02NovaBtcOnly => "BitBox02 Nova Bitcoin-only",
        }
    }

    /// Nothing has to be confirmed on the device.
    pub fn info(&self) -> Result<DeviceInfo, Error> {
        self.info_with(&mut HidUsb::new()?)
    }

    /// Compare the installed firmware with the latest release.
    pub fn check(&self) -> Result<UpdateCheck, Error> {
        self.check_with(&mut HidUsb::new()?, &Client::new())
    }

    /// Install the latest release, and the firmwares it needs first.
    ///
    /// It has to be the only BitBox02 connected. The edition never changes, and nothing is
    /// erased if the bootloader would refuse the new firmware. If it is interrupted once the
    /// firmware is erased, the device stays in bootloader mode: update it again.
    pub fn update(
        &self,
        options: &UpdateOptions,
        on_event: impl FnMut(Event),
    ) -> Result<Outcome, Error> {
        Updater {
            bitbox: self,
            options,
            usb: HidUsb::new()?,
            server: Client::new(),
            on_event,
            timeouts: Timeouts::default(),
        }
        .run()
    }

    /// Leave the bootloader mode. A device without a valid firmware comes back to it.
    pub fn reboot(&self) -> Result<(), Error> {
        self.open_bootloader(&mut HidUsb::new()?)?.reboot()
    }

    fn info_with(&self, usb: &mut impl Usb) -> Result<DeviceInfo, Error> {
        let model = self.name().to_string();
        match self.mode {
            Mode::Normal => {
                let info = usb.firmware_info(self)?;
                Ok(DeviceInfo {
                    model,
                    mode: self.mode,
                    version: Some(info.version.to_string()),
                    bootloader_version: None,
                    initialized: info.initialized,
                    locked: Some(!info.unlocked),
                })
            }
            Mode::Bootloader | Mode::Updater => Ok(DeviceInfo {
                model,
                mode: self.mode,
                version: None,
                bootloader_version: Some(self.bootloader_version()?.to_string()),
                initialized: None,
                locked: None,
            }),
        }
    }

    fn check_with(&self, usb: &mut impl Usb, server: &impl Server) -> Result<UpdateCheck, Error> {
        let latest = Release::latest(server.releases()?, self.product, self.name())?;
        let (installed, update_available) = match self.mode {
            Mode::Normal => {
                let installed = usb.firmware_info(self)?.version;
                (
                    Some(installed.to_string()),
                    Some(installed < latest.version),
                )
            }
            // The bootloader only knows the monotonic version of the firmware.
            Mode::Bootloader | Mode::Updater => {
                let is_erased = self.open_bootloader(usb)?.is_erased()?;
                (None, is_erased.then_some(true))
            }
        };
        Ok(UpdateCheck {
            installed,
            latest: latest.version.to_string(),
            update_available,
            hash: latest.hash.map(|hash| hash.to_string()),
            release_notes: Some(latest.notes),
        })
    }

    fn open_bootloader(&self, usb: &mut impl Usb) -> Result<Bootloader, Error> {
        let edition = Edition::new(self.product)?;
        let version = self.bootloader_version()?;
        Ok(Bootloader::new(
            usb.open_bootloader(self)?,
            edition,
            version,
        ))
    }

    fn bootloader_version(&self) -> Result<Version, Error> {
        if self.mode == Mode::Normal {
            return Err(Error::Unsupported(
                "this request out of the bootloader mode".to_string(),
            ));
        }
        let version = self.serial_number.as_deref().unwrap_or_default();
        // The development ones have a suffix, as in v1.3.0-pre+e486561290.dev.
        version
            .split(['-', '+'])
            .next()
            .unwrap_or_default()
            .parse()
            .map_err(|_| Error::InvalidVersion(version.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        bitbox::{
            release::{
                tests::{releases, EDITIONS},
                GithubRelease, Server,
            },
            simulator::Simulator,
            Bitbox,
        },
        error::Error,
        update::{DeviceInfo, Mode},
        version::Version,
    };
    use bwk_hwi::bitbox::api::communication::Product;
    use std::ffi::CString;

    const MULTI: Product = Product::BitBox02Multi;

    struct Releases;

    impl Server for Releases {
        fn releases(&self) -> Result<Vec<GithubRelease>, Error> {
            Ok(releases())
        }

        fn firmware(&self, url: &str) -> Result<Vec<u8>, Error> {
            panic!("{url} is not needed")
        }
    }

    #[test]
    fn test_name() {
        for (product, name) in EDITIONS {
            let bitbox = Simulator::new(product, Version::new(1, 0, 6), 1).bitbox();
            assert_eq!(bitbox.name(), name);
        }
    }

    #[test]
    fn test_bootloader_version() {
        let version = |serial_number: Option<&str>| {
            Bitbox {
                path: CString::default(),
                product: MULTI,
                mode: Mode::Bootloader,
                serial_number: serial_number.map(str::to_string),
            }
            .bootloader_version()
        };
        for (serial_number, expected) in [
            ("v1.0.6", Version::new(1, 0, 6)),
            ("v1.2.3+dev", Version::new(1, 2, 3)),
            ("v1.3.0-pre+e486561290.dev", Version::new(1, 3, 0)),
        ] {
            assert_eq!(version(Some(serial_number)).unwrap(), expected);
        }
        for invalid in [None, Some(""), Some("v1.2"), Some("1234")] {
            assert!(matches!(
                version(invalid),
                Err(Error::InvalidVersion(version)) if version == invalid.unwrap_or_default()
            ));
        }
    }

    #[test]
    fn test_info() {
        let mut simulator = Simulator::new(MULTI, Version::new(1, 2, 2), 55);
        simulator.state().run_firmware(Version::new(9, 27, 1));
        let info = simulator.bitbox().info_with(&mut simulator).unwrap();
        assert_eq!(
            info,
            DeviceInfo {
                model: "BitBox02 Multi".to_string(),
                mode: Mode::Normal,
                version: Some("9.27.1".to_string()),
                bootloader_version: None,
                initialized: Some(true),
                locked: Some(true),
            }
        );

        let mut simulator = Simulator::new(MULTI, Version::new(1, 2, 2), 55);
        let info = simulator.bitbox().info_with(&mut simulator).unwrap();
        assert_eq!(info.mode, Mode::Bootloader);
        assert_eq!(info.version, None);
        assert_eq!(info.bootloader_version, Some("1.2.2".to_string()));
        assert_eq!((info.initialized, info.locked), (None, None));
    }

    #[test]
    fn test_check() {
        for (installed, update_available) in [
            (Version::new(9, 27, 1), true),
            (Version::new(9, 30, 0), false),
            (Version::new(9, 31, 0), false),
        ] {
            let mut simulator = Simulator::new(MULTI, Version::new(1, 2, 2), 55);
            simulator.state().run_firmware(installed);
            let check = simulator
                .bitbox()
                .check_with(&mut simulator, &Releases)
                .unwrap();
            assert_eq!(check.installed, Some(installed.to_string()));
            assert_eq!(check.latest, "9.30.0");
            assert_eq!(check.update_available, Some(update_available));
            assert_eq!(
                check.hash.as_deref(),
                Some("198ae29f1a4868d3c2e0bf5936c43571dd73d399bd319ca3eb78146e0fac80f8")
            );
            assert!(check
                .release_notes
                .unwrap()
                .starts_with("**Release notes:**"));
        }
    }

    #[test]
    fn test_check_in_bootloader_mode() {
        let mut simulator = Simulator::new(MULTI, Version::new(1, 2, 2), 55);
        let bitbox = simulator.bitbox();
        let check = bitbox.check_with(&mut simulator, &Releases).unwrap();
        assert_eq!(check.installed, None);
        assert_eq!(check.update_available, Some(true));

        simulator.state().install(55, &[1]);
        let check = bitbox.check_with(&mut simulator, &Releases).unwrap();
        assert_eq!(check.update_available, None);
    }

    #[test]
    fn test_reboot_needs_the_bootloader() {
        let mut simulator = Simulator::new(MULTI, Version::new(1, 2, 2), 55);
        simulator.state().run_firmware(Version::new(9, 27, 1));
        let bitbox = simulator.bitbox();
        assert!(matches!(
            bitbox.open_bootloader(&mut simulator),
            Err(Error::Unsupported(_))
        ));
    }
}
