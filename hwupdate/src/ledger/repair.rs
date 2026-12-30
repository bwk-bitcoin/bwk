//! Get a device out of its bootloader, after an update that was interrupted.
//!
//! Ported from https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/hw/firmwareUpdate-repair.ts

use crate::{
    error::Error,
    ledger::{
        api::{FinalFirmware, McuVersion},
        error::LedgerError,
        firmware::leave_bootloader,
        firmware_info::{coerce_version, FirmwareInfo, SecureElement},
        hsm::Hsm,
        mcu::{self, FlashTarget},
        usb::{Connected, Usb},
    },
    update::Event,
};

/// What an old Nano S displays when it needs a repair, if it is not repaired without.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairHint {
    /// "MCU outdated" or "MCU not genuine".
    WrongMcu,
    /// To follow the repair or update instructions.
    Instructions,
}

impl RepairHint {
    fn mcu_version(&self) -> &'static str {
        match self {
            RepairHint::WrongMcu => "0.7",
            RepairHint::Instructions => "0.9",
        }
    }
}

/// `get_firmware` gets the firmware of the device, when it tells its version.
pub fn repair<U: Usb>(
    usb: &mut U,
    hsm: &impl Hsm,
    connected: Connected<U::Device>,
    mut hint: Option<RepairHint>,
    mcus: &[McuVersion],
    get_firmware: impl Fn(&SecureElement) -> Result<FinalFirmware, Error>,
    on_event: &mut dyn FnMut(Event),
) -> Result<Connected<U::Device>, Error> {
    let model = connected.firmware.model;
    let target = |info: &FirmwareInfo| {
        if let Some(hint) = hint.take() {
            return hinted_target(info, hint);
        }
        if let Some(target) = fixed_target(info) {
            return Ok(target);
        }
        let target = match &info.secure_element {
            Some(se) if se.version.is_some() => target_for_firmware(info, mcus, &get_firmware(se)?),
            _ => target_for_bootloader(info, mcus),
        };
        target.ok_or_else(|| LedgerError::UnknownMcu.into())
    };
    leave_bootloader(usb, hsm, connected, model, target, on_event)
}

/// Only for the first flash.
fn hinted_target(info: &FirmwareInfo, hint: RepairHint) -> Result<FlashTarget, Error> {
    // `MCUNotGenuineToDashboard` in Ledger Live.
    if hint == RepairHint::WrongMcu && ["0.6", "0.7"].contains(&mcu::major_minor(&info.version)) {
        return Err(Error::Unsupported(
            "the device has to be updated from its dashboard: unplug it, plug it again without \
             pressing any button, press both buttons three times, then update it"
                .to_string(),
        ));
    }
    Ok(FlashTarget::mcu(hint.mcu_version()))
}

fn fixed_target(info: &FirmwareInfo) -> Option<FlashTarget> {
    match mcu::major_minor(&info.version) {
        "0.6" => Some(FlashTarget::mcu("1.5")),
        "0.7" => Some(FlashTarget::mcu("1.6")),
        "0.9" => Some(FlashTarget::mcu("1.7")),
        _ => mcu::oldest_bootloader(&info.version),
    }
}

fn target_for_firmware(
    info: &FirmwareInfo,
    mcus: &[McuVersion],
    firmware: &FinalFirmware,
) -> Option<FlashTarget> {
    let mcu = mcu::latest_for_firmware(mcus, firmware, info.provider)?;
    let from = &mcu.from_bootloader_version;
    Some(if coerce_version(from) == coerce_version(&info.version) {
        FlashTarget::mcu(&mcu.name)
    } else {
        FlashTarget::bootloader(from)
    })
}

/// When the device does not tell its firmware: `compatibleMCUForDeviceInfo` in Ledger Live.
fn target_for_bootloader(info: &FirmwareInfo, mcus: &[McuVersion]) -> Option<FlashTarget> {
    let versions = [mcu::major_minor(&info.version), &info.version];
    let compatible = mcus.iter().filter(|mcu| {
        versions.contains(&mcu.from_bootloader_version.as_str())
            && mcu.providers.contains(&info.provider.into())
    });
    mcu::latest(compatible).map(|mcu| FlashTarget::mcu(&mcu.name))
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            error::LedgerError,
            firmware_info::FirmwareInfo,
            hsm::Session,
            mcu::FlashTarget,
            repair::{
                fixed_target, hinted_target, repair, target_for_bootloader, target_for_firmware,
                RepairHint,
            },
            test_utils::{
                final_firmware, get_bootloader_version, get_version, ledger, mcu_version, MockHsm,
                MockUsb,
            },
            usb::connect_bootloader,
            Model,
        },
    };
    use std::{cell::RefCell, rc::Rc};

    fn info(bootloader: &str) -> FirmwareInfo {
        FirmwareInfo::parse(&get_bootloader_version(bootloader)).unwrap()
    }

    #[test]
    fn test_fixed_target() {
        for (bootloader, expected) in [
            ("0.0", Some(FlashTarget::bootloader("0.6"))),
            ("0.6", Some(FlashTarget::mcu("1.5"))),
            ("0.7", Some(FlashTarget::mcu("1.6"))),
            ("0.9", Some(FlashTarget::mcu("1.7"))),
            ("0.8", None),
        ] {
            assert_eq!(fixed_target(&info(bootloader)), expected);
        }
    }

    #[test]
    fn test_hinted_target() {
        let hinted = |bootloader, hint| hinted_target(&info(bootloader), hint);
        assert_eq!(
            hinted("0.8", RepairHint::WrongMcu).unwrap(),
            FlashTarget::mcu("0.7")
        );
        assert_eq!(
            hinted("0.7", RepairHint::Instructions).unwrap(),
            FlashTarget::mcu("0.9")
        );
        for bootloader in ["0.6", "0.7"] {
            assert!(matches!(
                hinted(bootloader, RepairHint::WrongMcu),
                Err(Error::Unsupported(_))
            ));
        }
    }

    #[test]
    fn test_target_for_firmware() {
        let mcus = [
            mcu_version(10, "2.30", "1.16"),
            mcu_version(11, "2.12", "1.12"),
            mcu_version(12, "2.40", "none"),
            mcu_version(13, "3.1", "2.0.1.4"),
        ];
        for (bootloader, ids, expected) in [
            ("1.16", vec![10, 11, 12], Some(FlashTarget::mcu("2.30"))),
            ("1.16.0", vec![10, 11, 12], Some(FlashTarget::mcu("2.30"))),
            (
                "1.12",
                vec![10, 11, 12],
                Some(FlashTarget::bootloader("1.16")),
            ),
            ("1.16", vec![12], None),
            ("1.0", vec![13], Some(FlashTarget::bootloader("2.0.1.4"))),
        ] {
            let firmware = final_firmware("2.2.3", ids);
            assert_eq!(
                target_for_firmware(&info(bootloader), &mcus, &firmware),
                expected
            );
        }
    }

    #[test]
    fn test_target_for_bootloader() {
        let mcus = [
            mcu_version(10, "2.30", "1.16"),
            mcu_version(14, "2.31", "1.16"),
            mcu_version(11, "2.12", "1.12"),
            mcu_version(15, "1.9", "1.4.2"),
        ];
        for (bootloader, expected) in [
            ("1.16", Some(FlashTarget::mcu("2.31"))),
            ("1.4.2", Some(FlashTarget::mcu("1.9"))),
            ("1.20", None),
        ] {
            assert_eq!(target_for_bootloader(&info(bootloader), &mcus), expected);
        }
    }

    #[test]
    fn test_repair() {
        // Its bootloader is too old for the MCU firmware.
        let states = [
            get_bootloader_version("1.12"),
            get_bootloader_version("1.16"),
            get_version(0x3300_0004, "2.2.3", "2.30"),
        ];
        let flashed = Rc::new(RefCell::new(Vec::new()));
        let mut usb = MockUsb::new(vec![ledger("0", Model::NanoX)]);
        let flashed_cloned = flashed.clone();
        usb.on_exchange(move |_, _, _| (states[flashed_cloned.borrow().len()].clone(), 0x9000));
        let plug = usb.plug();
        let flashed_cloned = flashed.clone();
        let hsm = MockHsm::new(move |_, session, _| {
            let Session::Flash { version, .. } = session else {
                panic!("{session:?}");
            };
            let mut flashed = flashed_cloned.borrow_mut();
            flashed.push(version.to_string());
            plug(vec![ledger(&flashed.len().to_string(), Model::NanoX)]);
            Ok(None)
        });
        let connected = connect_bootloader(&mut usb, c"0").unwrap();
        let mcus = [mcu_version(10, "2.30", "1.16")];
        let repaired = repair(
            &mut usb,
            &hsm,
            connected,
            None,
            &mcus,
            |se| {
                assert_eq!(se.version.as_deref(), Some("2.2.3"));
                Ok(final_firmware("2.2.3", vec![10]))
            },
            &mut |_| {},
        );
        assert_eq!(repaired.unwrap().firmware.version, "2.2.3");
        assert_eq!(*flashed.borrow(), vec!["1.16", "2.30"]);
    }

    #[test]
    fn test_unknown_mcu() {
        let mut usb = MockUsb::new(vec![ledger("0", Model::NanoX)]);
        usb.on_exchange(|_, _, _| (get_bootloader_version("1.16"), 0x9000));
        let hsm = MockHsm::new(|_, _, _| panic!("nothing can be flashed"));
        let connected = connect_bootloader(&mut usb, c"0").unwrap();
        let repaired = repair(
            &mut usb,
            &hsm,
            connected,
            None,
            &[],
            |_| Ok(final_firmware("2.2.3", vec![10])),
            &mut |_| {},
        );
        assert!(matches!(
            repaired,
            Err(Error::Ledger(LedgerError::UnknownMcu))
        ));
    }
}
