//! Which firmware to flash on the MCU of a device in bootloader mode.

use crate::{
    ledger::{
        api::{FinalFirmware, McuVersion},
        firmware_info::coerce_version,
    },
    update::Stage,
};

/// What the API answers for the MCU firmwares that no bootloader installs.
const NO_BOOTLOADER: &str = "none";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlashTarget {
    pub version: String,
    pub stage: Stage,
}

impl FlashTarget {
    pub fn mcu(version: &str) -> Self {
        Self {
            version: version.to_string(),
            stage: Stage::Mcu,
        }
    }

    pub fn bootloader(version: &str) -> Self {
        Self {
            version: version.to_string(),
            stage: Stage::Bootloader,
        }
    }
}

/// `blVersionAliases` in Ledger Live's flash.ts.
pub fn oldest_bootloader(version: &str) -> Option<FlashTarget> {
    (major_minor(version) == "0.0").then(|| FlashTarget::bootloader("0.6"))
}

/// `findBestMCU` in Ledger Live:
/// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/manager/api.ts
pub fn latest<'a>(mcus: impl Iterator<Item = &'a McuVersion>) -> Option<&'a McuVersion> {
    mcus.reduce(
        |best, mcu| match (coerce_version(&best.name), coerce_version(&mcu.name)) {
            (Some(a), Some(b)) if b > a => mcu,
            _ => best,
        },
    )
}

pub fn latest_for_firmware<'a>(
    mcus: &'a [McuVersion],
    firmware: &FinalFirmware,
    provider: u32,
) -> Option<&'a McuVersion> {
    latest(mcus.iter().filter(|mcu| {
        mcu.providers.contains(&provider.into())
            && mcu.from_bootloader_version != NO_BOOTLOADER
            && firmware.mcu_versions.contains(&mcu.id)
    }))
}

/// The latest MCU firmware for `firmware`, or first the bootloader that installs it.
///
/// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/hw/flash.ts
pub fn update_target(
    bootloader_version: &str,
    mcus: &[McuVersion],
    firmware: &FinalFirmware,
    provider: u32,
) -> Option<FlashTarget> {
    if let Some(target) = oldest_bootloader(bootloader_version) {
        return Some(target);
    }
    let mcu = latest_for_firmware(mcus, firmware, provider)?;
    let from: Vec<_> = mcu.from_bootloader_version.split('.').take(3).collect();
    let from = from.join(".");
    Some(if major_minor(bootloader_version) == from {
        FlashTarget::mcu(&mcu.name)
    } else {
        FlashTarget::bootloader(&from)
    })
}

/// The two or three numbers a version starts with, without its suffix: `majMin` in Ledger Live.
pub fn major_minor(version: &str) -> &str {
    let mut end = 0;
    for (i, number) in version.split('.').take(3).enumerate() {
        let digits = number
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(number.len());
        if digits == 0 {
            break;
        }
        end += digits + usize::from(i > 0);
        if digits < number.len() {
            break;
        }
    }
    &version[..end]
}

#[cfg(test)]
mod tests {
    use crate::ledger::{
        mcu::{latest, latest_for_firmware, major_minor, update_target, FlashTarget},
        test_utils::{final_firmware, mcu_version},
    };

    #[test]
    fn test_latest() {
        let mut other_provider = mcu_version(5, "3.0", "0.11");
        other_provider.providers = vec![2];
        let mcus = [
            mcu_version(1, "1.7", "0.11"),
            mcu_version(2, "1.12", "0.11"),
            mcu_version(3, "1.9", "0.11"),
            mcu_version(4, "2.30", "none"),
            other_provider,
        ];
        assert_eq!(latest(mcus[..3].iter()).unwrap().id, 2);
        assert_eq!(latest([].iter()), None);
        let firmware = final_firmware("2.1.0", vec![1, 3, 4, 5]);
        assert_eq!(latest_for_firmware(&mcus, &firmware, 1).unwrap().id, 3);
        assert_eq!(latest_for_firmware(&mcus, &firmware, 4), None);
    }

    #[test]
    fn test_update_target() {
        let mcus = [
            mcu_version(10, "2.30", "1.16"),
            mcu_version(11, "2.12", "1.12"),
            mcu_version(12, "3.1", "2.0.1.4"),
        ];
        let target =
            |bootloader, ids| update_target(bootloader, &mcus, &final_firmware("2.1.0", ids), 1);
        for (bootloader, ids, expected) in [
            ("1.16", vec![10, 11], Some(FlashTarget::mcu("2.30"))),
            ("1.16-rc1", vec![10, 11], Some(FlashTarget::mcu("2.30"))),
            ("1.12", vec![10, 11], Some(FlashTarget::bootloader("1.16"))),
            ("0.0", vec![10, 11], Some(FlashTarget::bootloader("0.6"))),
            ("1.16", vec![], None),
            ("2.0.1", vec![12], Some(FlashTarget::mcu("3.1"))),
        ] {
            assert_eq!(target(bootloader, ids), expected, "{bootloader}");
        }
    }

    #[test]
    fn test_major_minor() {
        for (version, expected) in [
            ("2.1.0", "2.1.0"),
            ("1.16", "1.16"),
            ("1.6.0-rc2", "1.6.0"),
            ("1.6-rc.2", "1.6"),
            ("2.0.1.4", "2.0.1"),
            ("1..2", "1"),
            ("abc", ""),
            ("", ""),
        ] {
            assert_eq!(major_minor(version), expected, "{version}");
        }
    }
}
