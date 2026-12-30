//! What the device tells about its firmware.
//!
//! Ported from:
//! - https://github.com/LedgerHQ/ledger-live/blob/dd1d17fd3ce7ed42558204b2f93707fb9b1599de/libs/device-core/src/commands/use-cases/parseGetVersionResponse.ts
//! - https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/hw/getDeviceInfo.ts

use crate::{
    error::Error,
    ledger::{
        apdu::{command, Exchange, ANSWER_TIMEOUT},
        error::LedgerError,
        reader::{utf8, Reader},
        Model,
    },
    update::{DeviceInfo, Mode},
    version::Version,
};

/// Returned instead of the version by a device without a seed.
const SW_NOT_INITIALIZED: [u16; 2] = [0x6d07, 0x6d06];

/// Ledger publishes its firmwares and apps on several channels.
pub const DEFAULT_PROVIDER: u32 = 1;

const FLAG_ONBOARDED: u8 = 0x04;
const FLAG_MANAGER_ALLOWED: u8 = 0x08;
const FLAG_PIN_VALIDATED: u8 = 0x80;

/// The first firmware of each model that has a feature.
type Since = &'static [(Model, Version)];

const ANY: Version = Version::new(0, 0, 0);

// https://github.com/LedgerHQ/ledger-live/tree/develop/libs/device-core/src/commands/use-cases
// (isBootloaderVersionSupported.ts, isHardwareVersionSupported.ts, isDeviceLocalizationSupported.ts)
const BOOTLOADER_VERSION: Since = &[
    (Model::NanoS, Version::new(2, 0, 0)),
    (Model::NanoX, Version::new(2, 0, 0)),
    (Model::NanoSPlus, Version::new(1, 0, 0)),
    (Model::Stax, Version::new(1, 0, 0)),
    (Model::Flex, ANY),
    (Model::NanoGen5, ANY),
];
const HARDWARE_VERSION: Since = &[(Model::NanoX, Version::new(2, 0, 0))];
const LANGUAGE: Since = &[
    (Model::NanoX, Version::new(2, 1, 0)),
    (Model::NanoSPlus, Version::new(1, 1, 0)),
    (Model::Stax, Version::new(1, 0, 0)),
    (Model::Flex, ANY),
    (Model::NanoGen5, ANY),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareInfo {
    pub mode: Mode,
    /// Of the secure element, or of the MCU in bootloader mode.
    pub target_id: u32,
    /// As Ledger's API names it: without the suffix of the updater. The version of the bootloader
    /// in bootloader mode.
    pub version: String,
    pub provider: u32,
    pub model: Option<Model>,
    pub mcu_version: Option<String>,
    pub bootloader_version: Option<String>,
    /// The id of the language, if the firmware has several.
    pub language: Option<u8>,
    pub onboarded: bool,
    /// The user already let Ledger's server manage the device since it was unlocked.
    pub manager_allowed: bool,
    pub pin_validated: bool,
    /// In bootloader mode, the firmware the device runs otherwise.
    pub secure_element: Option<SecureElement>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureElement {
    pub target_id: u32,
    /// Not told by the old bootloaders.
    pub version: Option<String>,
}

impl FirmwareInfo {
    pub fn read(device: &impl Exchange) -> Result<Self, Error> {
        let answer = device.exchange(&command(0xe0, 0x01, 0x00, &[]), Some(ANSWER_TIMEOUT))?;
        if SW_NOT_INITIALIZED.contains(&answer.status) {
            return Err(LedgerError::NotInitialized.into());
        }
        Self::parse(&answer.success()?)
    }

    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let target_id = target_id(reader.bytes(4, "target id")?)?;
        let mut raw_version = reader.string("version")?;
        let mut flags = reader.field("flags")?;
        if raw_version.is_empty() {
            // The bootloader of the firmware 1.3.1 for example.
            raw_version = "0.0.0".to_string();
            flags = &[];
        }
        let flag = |mask| flags.first().is_some_and(|flags| flags & mask != 0);
        let mode = if target_id & 0xf000_0000 != 0x3000_0000 {
            Mode::Bootloader
        } else if raw_version.contains("-osu") {
            Mode::Updater
        } else {
            Mode::Normal
        };

        let mut info = Self {
            mode,
            target_id,
            version: raw_version.replacen("-osu", "", 1),
            provider: provider(&raw_version),
            model: Model::from_target_id(target_id),
            mcu_version: None,
            bootloader_version: None,
            language: None,
            // Only the firmwares with 4 bytes of flags answer without a seed.
            onboarded: flags.len() != 4 || flag(FLAG_ONBOARDED),
            manager_allowed: flag(FLAG_MANAGER_ALLOWED),
            pin_validated: flag(FLAG_PIN_VALIDATED),
            secure_element: None,
        };
        if mode == Mode::Bootloader {
            info.secure_element = SecureElement::parse(&mut reader)?;
            info.model = info
                .secure_element
                .as_ref()
                .and_then(|se| Model::from_target_id(se.target_id));
        } else {
            info.parse_versions(&mut reader)?;
        }
        Ok(info)
    }

    /// The device can leave out the last fields.
    fn parse_versions(&mut self, reader: &mut Reader) -> Result<(), Error> {
        if !reader.is_empty() {
            self.mcu_version = Some(version(reader, "MCU version")?);
        }
        if self.has(reader, BOOTLOADER_VERSION) {
            self.bootloader_version = Some(version(reader, "bootloader version")?);
        }
        if self.has(reader, HARDWARE_VERSION) {
            reader.field("hardware version")?;
        }
        if self.has(reader, LANGUAGE) {
            self.language = reader.field("language")?.first().copied();
        }
        Ok(())
    }

    fn has(&self, reader: &Reader, since: Since) -> bool {
        self.mode == Mode::Normal
            && !reader.is_empty()
            && supports(self.model, &self.version, since)
    }

    pub fn check_normal_mode(&self) -> Result<(), Error> {
        match self.mode {
            Mode::Normal => Ok(()),
            Mode::Bootloader => Err(LedgerError::InBootloader.into()),
            Mode::Updater => Err(Error::Unsupported(
                "the device is in the middle of an update, resume it first".to_string(),
            )),
        }
    }

    pub fn device_info(&self) -> DeviceInfo {
        let bootloader = self.mode == Mode::Bootloader;
        let (version, bootloader_version) = if bootloader {
            let se = self.secure_element.as_ref();
            (
                se.and_then(|se| se.version.clone()),
                Some(self.version.clone()),
            )
        } else {
            (Some(self.version.clone()), self.bootloader_version.clone())
        };
        DeviceInfo {
            model: self.model_name(),
            mode: self.mode,
            version,
            bootloader_version,
            initialized: (!bootloader).then_some(self.onboarded),
            locked: (!bootloader && self.onboarded).then_some(!self.pin_validated),
        }
    }

    pub fn model_name(&self) -> String {
        match self.model {
            Some(model) => model.name().to_string(),
            None => format!("Ledger with the target id {:#010x}", self.target_id),
        }
    }
}

impl SecureElement {
    /// The old bootloaders tell nothing or only the target id, the new ones start with the version.
    fn parse(reader: &mut Reader) -> Result<Option<Self>, Error> {
        if reader.is_empty() {
            return Ok(None);
        }
        let field = reader.field("secure element")?;
        if field.len() <= 4 {
            return Ok(Some(Self {
                target_id: target_id(field)?,
                version: None,
            }));
        }
        Ok(Some(Self {
            target_id: target_id(reader.field("target id of the secure element")?)?,
            version: Some(utf8(field, "version of the secure element")?),
        }))
    }
}

fn target_id(bytes: &[u8]) -> Result<u32, Error> {
    if bytes.is_empty() || bytes.len() > 4 {
        return Err(
            LedgerError::InvalidAnswer(format!("target id of {} bytes", bytes.len())).into(),
        );
    }
    Ok(bytes
        .iter()
        .fold(0, |id, byte| (id << 8) | u32::from(*byte)))
}

/// Some versions end with a NUL byte.
fn version(reader: &mut Reader, what: &str) -> Result<String, Error> {
    let mut version = reader.string(what)?;
    if version.ends_with('\0') {
        version.pop();
    }
    Ok(version)
}

/// The version of a firmware ends with the name of its provider, unless it is the default one.
///
/// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/device-core/src/managerApi/use-cases/getProviderIdUseCase.ts
fn provider(raw_version: &str) -> u32 {
    match raw_version.split_once('-').map(|(_, provider)| provider) {
        Some("das") => 2,
        Some("club") => 3,
        Some("shitcoins") => 4,
        Some("ee") => 5,
        _ => DEFAULT_PROVIDER,
    }
}

/// The first numbers of a version, like `semver.coerce`: 1.16 is 1.16.0, 2.1.0-rc1 is 2.1.0.
pub fn coerce_version(version: &str) -> Option<Version> {
    let start = version.find(|c: char| c.is_ascii_digit())?;
    let mut numbers = version[start..]
        .split('.')
        .map_while(|part| {
            let end = part
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(part.len());
            (end > 0).then_some((&part[..end], end == part.len()))
        })
        .scan(true, |follows, (number, whole)| {
            let number = follows.then_some(number);
            *follows = whole;
            number
        })
        .fuse();
    // A missing number is 0, but one that is too big makes the version invalid.
    let mut next = || numbers.next().map_or(Some(0), |number| number.parse().ok());
    Some(Version::new(next()?, next()?, next()?))
}

pub fn is_at_least(version: &str, min: Version) -> bool {
    coerce_version(version).is_some_and(|version| version >= min)
}

fn supports(model: Option<Model>, version: &str, since: Since) -> bool {
    since
        .iter()
        .any(|(m, min)| Some(*m) == model && is_at_least(version, *min))
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            error::LedgerError,
            firmware_info::{coerce_version, is_at_least, FirmwareInfo, SecureElement},
            test_utils::MockDevice,
            Model,
        },
        update::{DeviceInfo, Mode},
        version::Version,
    };
    use bitcoin::hex::FromHex;

    fn bytes(fields: &[&str]) -> Vec<u8> {
        Vec::from_hex(&fields.concat()).unwrap()
    }

    fn parse(fields: &[&str]) -> FirmwareInfo {
        FirmwareInfo::parse(&bytes(fields)).unwrap()
    }

    /// A field with its length.
    fn text(value: &str) -> String {
        let hex: String = value.bytes().map(|b| format!("{b:02x}")).collect();
        format!("{:02x}{hex}", value.len())
    }

    // The fixtures without `text` are the ones of Ledger Live's parseGetVersionResponse.test.ts.
    #[test]
    fn test_nano_x() {
        let info = parse(&[
            "33000004",
            "05322e322e33",
            "04ee000000",
            "04322e3330",
            "04312e3136",
            "0101",
            "0100",
            "0100",
        ]);
        assert_eq!(
            info,
            FirmwareInfo {
                mode: Mode::Normal,
                target_id: 0x3300_0004,
                version: "2.2.3".to_string(),
                provider: 1,
                model: Some(Model::NanoX),
                mcu_version: Some("2.30".to_string()),
                bootloader_version: Some("1.16".to_string()),
                language: Some(0),
                onboarded: true,
                manager_allowed: true,
                pin_validated: true,
                secure_element: None,
            }
        );
        assert_eq!(
            info.device_info(),
            DeviceInfo {
                model: "Ledger Nano X".to_string(),
                mode: Mode::Normal,
                version: Some("2.2.3".to_string()),
                bootloader_version: Some("1.16".to_string()),
                initialized: Some(true),
                locked: Some(false),
            }
        );
    }

    #[test]
    fn test_empty_version() {
        let info = parse(&["33000004", "00", "04ee000000", "04322e3330", "0101"]);
        assert_eq!(info.version, "0.0.0");
        assert_eq!(info.mcu_version.as_deref(), Some("2.30"));
        assert_eq!(info.bootloader_version, None);
        assert!(info.onboarded && !info.manager_allowed);
    }

    #[test]
    fn test_bootloader() {
        let info = parse(&[
            "05010003",
            "04312e3136",
            "04f4d8aa43",
            "05322e322e33",
            "0433000004",
        ]);
        assert_eq!(info.mode, Mode::Bootloader);
        assert_eq!(info.version, "1.16");
        assert_eq!(info.model, Some(Model::NanoX));
        assert_eq!(
            info.secure_element,
            Some(SecureElement {
                target_id: 0x3300_0004,
                version: Some("2.2.3".to_string())
            })
        );
        assert_eq!(
            info.device_info(),
            DeviceInfo {
                model: "Ledger Nano X".to_string(),
                mode: Mode::Bootloader,
                version: Some("2.2.3".to_string()),
                bootloader_version: Some("1.16".to_string()),
                initialized: None,
                locked: None,
            }
        );
        assert!(matches!(
            info.check_normal_mode(),
            Err(Error::Ledger(LedgerError::InBootloader))
        ));

        // The old formats.
        let info = parse(&["01000001", "03302e36", "00", "0431100002"]);
        assert_eq!(info.model, Some(Model::NanoS));
        assert_eq!(info.secure_element.unwrap().version, None);
        let info = parse(&["01000001", "03302e36", "00"]);
        assert_eq!((info.secure_element.clone(), info.model), (None, None));
        assert_eq!(info.model_name(), "Ledger with the target id 0x01000001");
    }

    #[test]
    fn test_updater() {
        let info = parse(&[
            "33100004",
            &text("1.1.1-osu"),
            "04a6000000",
            &text("5.24\0"),
        ]);
        assert_eq!(info.mode, Mode::Updater);
        assert_eq!(info.version, "1.1.1");
        assert_eq!(info.provider, 1);
        assert_eq!(info.mcu_version.as_deref(), Some("5.24"));
        assert_eq!(info.model, Some(Model::NanoSPlus));
        assert!(info.pin_validated && info.onboarded && !info.manager_allowed);
        assert!(matches!(
            info.check_normal_mode(),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn test_other_models() {
        let flex = parse(&[
            "33300004",
            "05312e342e30",
            "04ee000000",
            "05362e352e32",
            "05352e352e32",
            "0100",
            "0106",
            "0102",
        ]);
        assert_eq!(flex.model, Some(Model::Flex));
        assert_eq!(flex.bootloader_version.as_deref(), Some("5.5.2"));
        assert_eq!(flex.language, Some(0));

        // Too old to have several languages.
        let nano_s_plus = parse(&[
            "33100004",
            &text("1.0.3"),
            "04ee000000",
            &text("4.03"),
            &text("0.11"),
        ]);
        assert_eq!(nano_s_plus.bootloader_version.as_deref(), Some("0.11"));
        assert_eq!(nano_s_plus.language, None);

        let gen5 = parse(&[
            "33400004",
            &text("1.0.0"),
            "04e2000000",
            &text("1.00"),
            &text("1.00"),
            "0102",
        ]);
        assert_eq!(gen5.language, Some(2));
        assert_eq!(gen5.device_info().initialized, Some(false));
        assert_eq!(gen5.device_info().locked, None);

        let nano_s = parse(&["31100004", &text("2.1.0-das"), "04a6000000", &text("2.30")]);
        assert_eq!(nano_s.version, "2.1.0-das");
        assert_eq!(nano_s.provider, 2);
    }

    #[test]
    fn test_missing_last_fields() {
        let info = parse(&["33000004", "05322e322e33", "04ee000000", "04322e3330"]);
        assert_eq!(info.mcu_version.as_deref(), Some("2.30"));
        assert_eq!((info.bootloader_version, info.language), (None, None));
        let info = parse(&["33000004", "05322e322e33", "04ee000000"]);
        assert_eq!(info.mcu_version, None);
    }

    #[test]
    fn test_truncated() {
        for hex in [
            "",
            "3300",
            "330000040532",
            "330000040004ee",
            "3300000401ff0000",
            "05010003000005322e",
            "05010003000000",
            "3300000405322e322e3304ee00000004322e3330043132",
        ] {
            assert!(
                matches!(
                    FirmwareInfo::parse(&bytes(&[hex])),
                    Err(Error::Ledger(LedgerError::InvalidAnswer(_)))
                ),
                "{hex}"
            );
        }
    }

    #[test]
    fn test_read_errors() {
        for (status, message) in [
            (0x5515, "the device is locked"),
            (0x6d07, "the device is not set up"),
            (0x6d06, "the device is not set up"),
            (
                0x6e00,
                "the device has to show its dashboard, without any app open",
            ),
        ] {
            let device = MockDevice::new(move |_| (vec![], status));
            assert_eq!(
                FirmwareInfo::read(&device).unwrap_err().to_string(),
                message
            );
        }
    }

    #[test]
    fn test_coerce_version() {
        for (version, expected) in [
            ("2.1.0-rc1", Some(Version::new(2, 1, 0))),
            ("2.1-rc1.4", Some(Version::new(2, 1, 0))),
            ("1.16", Some(Version::new(1, 16, 0))),
            ("v3", Some(Version::new(3, 0, 0))),
            ("foo 1.2.3.4", Some(Version::new(1, 2, 3))),
            ("1..3", Some(Version::new(1, 0, 0))),
            ("none", None),
            ("1.99999999999", None),
        ] {
            assert_eq!(coerce_version(version), expected, "{version}");
        }
        assert!(is_at_least("2.1.0-lo1", Version::new(2, 1, 0)));
        assert!(!is_at_least("2.0.9", Version::new(2, 1, 0)));
        assert!(!is_at_least("", Version::new(0, 0, 0)));
    }
}
