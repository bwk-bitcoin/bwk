use crate::{
    error::Error,
    trezor::model::{safe_7, Edition, Model},
    update::Mode,
    version::Version,
};
use bwk_hwi::trezor::protos::{features::Capability, Features};

/// What a Trezor tells about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub model: Model,
    pub mode: Mode,
    /// `None` if there is none, or if the bootloader does not tell.
    pub firmware: Option<Version>,
    /// Only known in bootloader mode.
    pub bootloader: Option<Version>,
    pub has_firmware: bool,
    /// Whether the last installation was interrupted, if the bootloader tells.
    pub is_corrupted: Option<bool>,
    /// `None` on a Model One in bootloader mode, and with old firmwares.
    pub vendor: Option<String>,
    pub edition: Option<Edition>,
    pub initialized: Option<bool>,
    pub locked: Option<bool>,
    pub has_pin: Option<bool>,
}

impl State {
    pub fn new(features: &Features) -> Result<Self, Error> {
        let model = model(features)?;
        let version = Version::new(
            features.major_version(),
            features.minor_version(),
            features.patch_version(),
        );
        let vendor = features.fw_vendor.clone();
        if !features.bootloader_mode() {
            return Ok(Self {
                model,
                mode: Mode::Normal,
                firmware: Some(version),
                bootloader: None,
                has_firmware: true,
                is_corrupted: None,
                vendor,
                edition: edition_of_capabilities(features),
                initialized: features.initialized,
                locked: features.unlocked.map(|unlocked| !unlocked),
                has_pin: features.pin_protection,
            });
        }
        let edition = [Edition::Universal, Edition::BitcoinOnly]
            .into_iter()
            .find(|edition| vendor.as_deref() == Some(model.vendor(*edition)))
            // Its vendor is the same for both.
            .filter(|_| !model.has_single_vendor());
        Ok(Self {
            model,
            mode: Mode::Bootloader,
            firmware: features
                .fw_major
                .map(|major| Version::new(major, features.fw_minor(), features.fw_patch())),
            bootloader: Some(version),
            has_firmware: features.firmware_present(),
            is_corrupted: features.firmware_corrupted,
            vendor,
            edition,
            initialized: None,
            locked: None,
            has_pin: None,
        })
    }

    /// The edition an update has to keep.
    ///
    /// It fails if it is not known for sure, or if replacing the firmware would erase the seed.
    pub fn installed_edition(&self) -> Result<Edition, Error> {
        if !self.has_firmware {
            return Err(Error::Unsupported(format!(
                "the {} has no firmware, so its edition is not known, and installing one erases \
                the seed it may still hold. Install it with Trezor Suite",
                self.model.name()
            )));
        }
        let is_official = |vendor| {
            vendor == self.model.vendor(Edition::Universal)
                || vendor == self.model.vendor(Edition::BitcoinOnly)
        };
        match self.vendor.as_deref() {
            Some(vendor) if !is_official(vendor) => return Err(self.unofficial(vendor)),
            _ => {}
        }
        let edition = self.edition.ok_or_else(|| self.unknown_edition())?;
        match self.vendor.as_deref() {
            Some(vendor) if vendor != self.model.vendor(edition) => Err(self.unofficial(vendor)),
            _ => Ok(edition),
        }
    }

    pub fn name(&self) -> String {
        match self.edition {
            Some(edition) => format!("{} {}", self.model.name(), edition.name()),
            None => self.model.name().to_string(),
        }
    }

    fn unofficial(&self, vendor: &str) -> Error {
        Error::Unsupported(format!(
            "the {} runs an unofficial firmware, '{vendor}': replacing it erases the seed",
            self.model.name()
        ))
    }

    fn unknown_edition(&self) -> Error {
        let name = self.model.name();
        Error::Unsupported(match self.mode {
            Mode::Bootloader | Mode::Updater => format!(
                "a {name} in bootloader mode does not tell whether its firmware is Bitcoin-only. \
                Plug it again to start its firmware, or use Trezor Suite if it does not start"
            ),
            Mode::Normal => format!(
                "the firmware of this {name} does not tell whether it is Bitcoin-only, update it \
                with Trezor Suite"
            ),
        })
    }
}

fn model(features: &Features) -> Result<Model, Error> {
    match (features.internal_model(), features.model()) {
        // The old firmwares and bootloaders do not have the internal name.
        ("", "1") => Ok(Model::One),
        ("", "T") => Ok(Model::T),
        ("", "Safe 7") => Err(safe_7()),
        ("", name) => Err(Error::Unsupported(format!("the Trezor '{name}'"))),
        (internal_name, _) => Model::from_internal_name(internal_name),
    }
}

/// `None` for the old firmwares, which have no capabilities.
fn edition_of_capabilities(features: &Features) -> Option<Edition> {
    let has = |capability| {
        features
            .capabilities
            .iter()
            .any(|found| found.enum_value() == Ok(capability))
    };
    match (
        has(Capability::Capability_Bitcoin),
        has(Capability::Capability_Bitcoin_like),
    ) {
        (_, true) => Some(Edition::Universal),
        (true, false) => Some(Edition::BitcoinOnly),
        (false, false) => None,
    }
}

#[cfg(test)]
pub mod tests {
    use crate::{
        error::Error,
        trezor::{
            model::{Edition, Model, UNOFFICIAL_VENDOR},
            state::State,
        },
        update::Mode,
        version::Version,
    };
    use bwk_hwi::trezor::protos::{features::Capability, Features};

    pub fn running(model: Model, version: Version, edition: Edition) -> Features {
        let mut features = Features::new();
        features.set_major_version(version.major);
        features.set_minor_version(version.minor);
        features.set_patch_version(version.patch);
        features.set_internal_model(model.internal_name().to_string());
        features.set_fw_vendor(model.vendor(edition).to_string());
        features.capabilities = vec![Capability::Capability_Bitcoin.into()];
        if edition == Edition::Universal {
            features
                .capabilities
                .push(Capability::Capability_Bitcoin_like.into());
        }
        features
    }

    /// Without a firmware.
    pub fn bootloader(model: Model, version: Version) -> Features {
        let mut features = Features::new();
        features.set_major_version(version.major);
        features.set_minor_version(version.minor);
        features.set_patch_version(version.patch);
        features.set_bootloader_mode(true);
        features.set_firmware_present(false);
        match model {
            Model::One => features.set_model("1".to_string()),
            model => features.set_internal_model(model.internal_name().to_string()),
        }
        features
    }

    fn assert_unsupported(features: &Features, reason: &str) {
        let result = State::new(features).and_then(|state| state.installed_edition());
        assert!(matches!(result, Err(Error::Unsupported(e)) if e.contains(reason)));
    }

    #[test]
    fn test_edition_of_a_firmware() {
        for model in Model::ALL {
            for edition in [Edition::Universal, Edition::BitcoinOnly] {
                let features = running(model, Version::new(2, 9, 0), edition);
                let state = State::new(&features).unwrap();
                assert_eq!(state.installed_edition().unwrap(), edition);
                assert_eq!(state.firmware, Some(Version::new(2, 9, 0)));
                assert_eq!(state.mode, Mode::Normal);
            }
        }
        let mut features = running(Model::T, Version::new(2, 0, 8), Edition::Universal);
        features.capabilities.clear();
        assert_unsupported(&features, "does not tell whether it is Bitcoin-only");
    }

    #[test]
    fn test_edition_of_a_bootloader() {
        for model in Model::ALL {
            for edition in [Edition::Universal, Edition::BitcoinOnly] {
                let mut features = bootloader(model, Version::new(2, 1, 8));
                features.set_firmware_present(true);
                features.set_fw_major(2);
                features.set_fw_minor(9);
                features.set_fw_patch(1);
                if model != Model::One {
                    features.set_fw_vendor(model.vendor(edition).to_string());
                }
                let state = State::new(&features).unwrap();
                assert_eq!(state.firmware, Some(Version::new(2, 9, 1)));
                assert_eq!(state.bootloader, Some(Version::new(2, 1, 8)));
                match model {
                    Model::One | Model::T => {
                        assert_unsupported(&features, "in bootloader mode does not tell")
                    }
                    _ => assert_eq!(state.installed_edition().unwrap(), edition),
                }
            }
        }
    }

    #[test]
    fn test_no_firmware() {
        for model in Model::ALL {
            assert_unsupported(&bootloader(model, Version::new(2, 1, 8)), "has no firmware");
        }
    }

    #[test]
    fn test_unofficial_firmware() {
        for vendor in [UNOFFICIAL_VENDOR, "", "Trezor Bitcoin-only"] {
            let mut features = running(Model::Safe5, Version::new(2, 9, 0), Edition::Universal);
            features.set_fw_vendor(vendor.to_string());
            assert_unsupported(&features, "unofficial firmware");
        }
        let mut features = bootloader(Model::T, Version::new(2, 1, 8));
        features.set_firmware_present(true);
        features.set_fw_vendor(UNOFFICIAL_VENDOR.to_string());
        assert_unsupported(&features, "unofficial firmware");
    }

    #[test]
    fn test_unknown_model() {
        let mut features = Features::new();
        features.set_model("1".to_string());
        assert_eq!(State::new(&features).unwrap().model, Model::One);
        features.set_model("T".to_string());
        assert_eq!(State::new(&features).unwrap().model, Model::T);
        features.set_model("Safe 7".to_string());
        assert_unsupported(&features, "Safe 7 is not supported yet");
        features.set_internal_model("T3W1".to_string());
        assert_unsupported(&features, "Safe 7 is not supported yet");
        features.set_internal_model("T9X9".to_string());
        assert_unsupported(&features, "T9X9");
    }
}
