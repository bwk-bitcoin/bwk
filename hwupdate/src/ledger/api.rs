//! The API Ledger Live uses to find the firmwares and the apps.
//!
//! Ported from https://github.com/LedgerHQ/ledger-live/tree/develop/libs/device-core/src/managerApi

use crate::{
    error::Error,
    http::Client,
    ledger::{
        apps::App,
        error::LedgerError,
        firmware_info::{FirmwareInfo, SecureElement},
        language::LanguagePack,
    },
    update::Mode,
};
use serde::{de::DeserializeOwned, Deserialize, Deserializer};
use serde_json::{json, Value};

/// Ledger releases the firmwares progressively, to a part of the users: this is the salt of the
/// ones without an id, `sha256("|firmwareSalt")` truncated to 6 characters.
///
/// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/device-core/src/managerApi/use-cases/getUserHashes.ts
const FIRMWARE_SALT: &str = "544d89";

const BASE_URL: &str = "https://manager.api.live.ledger.com/api";

/// The version of Ledger Live the requests claim to come from, which the API requires:
/// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/package.json
pub const LIVE_COMMON_VERSION: &str = "38.0.0";

/// The biggest answer, the list of the language packs, is about 500 kB.
const MAX_ANSWER_SIZE: u64 = 16 * 1024 * 1024;

pub struct Api {
    client: Client,
}

#[derive(Debug, Clone, Deserialize)]
struct DeviceVersion {
    id: i64,
}

/// The updater: a temporary OS that installs the final firmware.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OsuFirmware {
    pub perso: String,
    pub firmware: String,
    pub firmware_key: String,
    /// What the device displays before it accepts the updater.
    pub hash: Option<String>,
    pub next_se_firmware_final_version: i64,
}

/// What the device runs once updated.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FinalFirmware {
    pub id: i64,
    /// The version.
    pub name: String,
    pub perso: String,
    pub notes: Option<String>,
    /// To install after the updater. Most of the updaters install the final firmware themselves.
    pub firmware: Option<String>,
    pub firmware_key: Option<String>,
    /// The ids of the MCU firmwares it works with.
    #[serde(default, deserialize_with = "null_as_default")]
    pub mcu_versions: Vec<i64>,
    /// Its size.
    pub bytes: Option<u64>,
}

/// The firmware of the secondary chip.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct McuVersion {
    pub id: i64,
    pub name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub providers: Vec<i64>,
    /// The bootloader it is installed from.
    #[serde(default, deserialize_with = "null_as_default")]
    pub from_bootloader_version: String,
}

#[derive(Debug, Clone, Deserialize)]
struct LanguagePackages {
    language: String,
    language_package_version: Vec<LanguagePackage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LanguagePackage {
    pub apdu_install_url: String,
    /// Its size.
    pub bytes: Option<u64>,
    #[serde(default, deserialize_with = "null_as_default")]
    device_versions: Vec<i64>,
    #[serde(default, deserialize_with = "null_as_default")]
    se_firmware_final_versions: Vec<i64>,
}

/// Ledger Live takes the lists and names that are null for empty ones.
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Deserialize)]
struct LatestFirmware {
    result: String,
    se_firmware_osu_version: Option<OsuFirmware>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    /// The name of the app: `version` is the actual version.
    pub version_name: String,
    pub version: String,
    pub perso: String,
    pub firmware: String,
    pub firmware_key: String,
    /// See [`Self::removal`].
    pub delete: Option<String>,
    pub delete_key: String,
    /// Hex, as the device lists it.
    pub hash: String,
    /// Its size.
    pub bytes: Option<u64>,
    /// `currency`, `tool` or `plugin`.
    pub application_type: Option<String>,
    /// The app it needs.
    pub parent_name: Option<String>,
}

impl AppInfo {
    /// What to install to remove the app, if it can be.
    pub fn removal(&self) -> Option<&str> {
        self.delete.as_deref().filter(|delete| !delete.is_empty())
    }
}

/// What is told about an app from its hash alone.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownApp {
    pub version: String,
    pub bytes: Option<u64>,
    pub application_type: Option<String>,
    pub parent_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareUpdate {
    pub osu: OsuFirmware,
    pub final_firmware: FinalFirmware,
    pub flash_mcu: bool,
    pub mcus: Vec<McuVersion>,
}

impl Api {
    pub fn new() -> Self {
        Self {
            client: Client::new(),
        }
    }

    fn get<T: DeserializeOwned>(&self, path: &str, params: &[(&str, &str)]) -> Result<T, Error> {
        self.client.get_json(&url(path, params), MAX_ANSWER_SIZE)
    }

    /// For what depends on the firmware of the device, which the API may not know.
    fn get_for_firmware<T: DeserializeOwned>(
        &self,
        path: &str,
        params: &[(&str, &str)],
    ) -> Result<T, Error> {
        self.get(path, params).map_err(|error| match error {
            Error::Http {
                source: ureq::Error::StatusCode(404),
                ..
            } => Error::Unsupported("Ledger does not know the firmware of this device".to_string()),
            error => error,
        })
    }

    fn device_version_id(&self, target_id: u32, provider: u32) -> Result<i64, Error> {
        let version: DeviceVersion = self.get_for_firmware(
            "get_device_version",
            &[
                ("provider", &provider.to_string()),
                ("target_id", &target_id.to_string()),
            ],
        )?;
        Ok(version.id)
    }

    fn final_firmware(
        &self,
        version: &str,
        device_version_id: i64,
        provider: u32,
    ) -> Result<FinalFirmware, Error> {
        self.get_for_firmware(
            "get_firmware_version",
            &[
                ("device_version", &device_version_id.to_string()),
                ("version_name", version),
                ("provider", &provider.to_string()),
            ],
        )
    }

    /// The firmware the device runs.
    pub fn current_firmware(&self, info: &FirmwareInfo) -> Result<FinalFirmware, Error> {
        let device_version_id = self.device_version_id(info.target_id, info.provider)?;
        self.final_firmware(&info.version, device_version_id, info.provider)
    }

    /// The firmware of a device in bootloader mode, that tells its version.
    pub fn secure_element_firmware(
        &self,
        secure_element: &SecureElement,
        provider: u32,
    ) -> Result<FinalFirmware, Error> {
        let version = secure_element.version.as_deref().ok_or_else(|| {
            LedgerError::InvalidAnswer("no version of the secure element".to_string())
        })?;
        let device_version_id = self.device_version_id(secure_element.target_id, provider)?;
        self.final_firmware(version, device_version_id, provider)
    }

    /// `None` if the device is up to date. The firmware being installed if an update was
    /// interrupted.
    ///
    /// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/device-core/src/managerApi/use-cases/getLatestFirmwareForDevice.ts
    pub fn latest_firmware(&self, info: &FirmwareInfo) -> Result<Option<FirmwareUpdate>, Error> {
        let device_version_id = self.device_version_id(info.target_id, info.provider)?;
        let osu = match info.mode {
            Mode::Bootloader => return Err(LedgerError::InBootloader.into()),
            Mode::Updater => self.osu(&info.version, device_version_id, info.provider)?,
            Mode::Normal => {
                let current =
                    self.final_firmware(&info.version, device_version_id, info.provider)?;
                let latest: LatestFirmware = self.get(
                    "get_latest_firmware",
                    &[
                        ("salt", FIRMWARE_SALT),
                        ("current_se_firmware_final_version", &current.id.to_string()),
                        ("device_version", &device_version_id.to_string()),
                        ("provider", &info.provider.to_string()),
                    ],
                )?;
                match latest.se_firmware_osu_version {
                    Some(osu) if latest.result != "null" => osu,
                    _ => return Ok(None),
                }
            }
        };
        let id = osu.next_se_firmware_final_version;
        let final_firmware: FinalFirmware =
            self.get(&format!("firmware_final_versions/{id}"), &[])?;
        let mcus = self.mcus()?;
        let current_mcu = mcus
            .iter()
            .find(|mcu| Some(&mcu.name) == info.mcu_version.as_ref())
            .ok_or_else(|| {
                Error::Unsupported(
                    "Ledger does not know the MCU version of this device".to_string(),
                )
            })?;
        Ok(Some(FirmwareUpdate {
            flash_mcu: !final_firmware.mcu_versions.contains(&current_mcu.id),
            osu,
            final_firmware,
            mcus,
        }))
    }

    pub fn mcus(&self) -> Result<Vec<McuVersion>, Error> {
        Ok(parse_mcus(self.get("mcu_versions", &[])?))
    }

    fn osu(
        &self,
        version: &str,
        device_version_id: i64,
        provider: u32,
    ) -> Result<OsuFirmware, Error> {
        self.get_for_firmware(
            "get_osu_version",
            &[
                ("device_version", &device_version_id.to_string()),
                ("version_name", &format!("{version}-osu")),
                ("provider", &provider.to_string()),
            ],
        )
    }

    /// `getLanguagePackagesForDevice` in
    /// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/manager/api.ts
    pub fn language_package(
        &self,
        info: &FirmwareInfo,
        language: &str,
    ) -> Result<LanguagePackage, Error> {
        let device_version_id = self.device_version_id(info.target_id, info.provider)?;
        let firmware = self.final_firmware(&info.version, device_version_id, info.provider)?;
        let packages = self.get("language-package", &[])?;
        find_language_package(packages, language, device_version_id, firmware.id)
            .ok_or_else(|| Error::NoRelease(format!("the language {language} with this firmware")))
    }

    pub fn download_language_pack(
        &self,
        info: &FirmwareInfo,
        language: &str,
    ) -> Result<LanguagePack, Error> {
        let package = self.language_package(info, language)?;
        LanguagePack::parse(
            &self
                .client
                .get(&package.apdu_install_url, MAX_ANSWER_SIZE)?,
        )
    }

    /// In the same order. `None` for the apps Ledger does not know, sideloaded for example.
    pub fn known_apps(&self, hashes: &[String]) -> Result<Vec<Option<KnownApp>>, Error> {
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        let apps: Vec<Option<KnownApp>> =
            self.client
                .post_json(&url("v2/apps/hash", &[]), &json!(hashes), MAX_ANSWER_SIZE)?;
        if apps.len() != hashes.len() {
            return Err(LedgerError::UnexpectedMessage(format!(
                "{} apps for {} hashes",
                apps.len(),
                hashes.len()
            ))
            .into());
        }
        Ok(apps)
    }

    /// The latest version of the apps, for a device that runs the firmware `version`.
    ///
    /// https://github.com/LedgerHQ/ledger-live/blob/5a0a1aa5dc183116839851b79bceb6704f1de4b9/libs/ledger-live-common/src/apps/listApps/v2.ts
    pub fn latest_apps(
        &self,
        target_id: u32,
        version: &str,
        provider: u32,
    ) -> Result<LatestApps, Error> {
        let params = [
            ("provider", provider.to_string()),
            ("target_id", target_id.to_string()),
            ("firmware_version_name", version.to_string()),
        ];
        let params = params
            .each_ref()
            .map(|(name, value)| (*name, value.as_str()));
        let path = "v2/apps/by-target";
        LatestApps::parse(self.get_for_firmware(path, &params)?).map_err(|source| Error::Json {
            url: url(path, &params),
            source,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatestApps {
    apps: Vec<AppInfo>,
}

impl LatestApps {
    /// Only fails for an app in [`App`]: the other ones are skipped if they are invalid.
    pub fn parse(catalog: Vec<Value>) -> Result<Self, serde_json::Error> {
        let is_managed = |entry: &Value| {
            App::ALL
                .iter()
                .any(|app| entry["versionName"] == app.name())
        };
        let mut apps = Vec::new();
        for entry in catalog {
            match AppInfo::deserialize(&entry) {
                Ok(app) => apps.push(app),
                Err(error) if is_managed(&entry) => return Err(error),
                Err(error) => log::warn!("invalid app {entry}: {error}"),
            }
        }
        Ok(Self { apps })
    }

    pub fn find(&self, name: &str) -> Option<&AppInfo> {
        self.apps
            .iter()
            .find(|info| info.version_name.eq_ignore_ascii_case(name))
    }

    pub fn get(&self, app: App) -> Result<&AppInfo, Error> {
        self.find(app.name())
            .ok_or_else(|| Error::NoRelease(format!("the {} app with this firmware", app.name())))
    }
}

/// The first one, as Ledger Live does.
fn find_language_package(
    packages: Vec<LanguagePackages>,
    language: &str,
    device_version_id: i64,
    firmware_id: i64,
) -> Option<LanguagePackage> {
    packages
        .into_iter()
        .filter(|packages| packages.language == language)
        .flat_map(|packages| packages.language_package_version)
        .find(|package| {
            package.device_versions.contains(&device_version_id)
                && package.se_firmware_final_versions.contains(&firmware_id)
        })
}

/// One invalid entry must not prevent the update of all the devices.
fn parse_mcus(entries: Vec<Value>) -> Vec<McuVersion> {
    entries
        .into_iter()
        .filter_map(|entry| match McuVersion::deserialize(&entry) {
            Ok(mcu) => Some(mcu),
            Err(error) => {
                log::warn!("invalid MCU version {entry}: {error}");
                None
            }
        })
        .collect()
}

fn url(path: &str, params: &[(&str, &str)]) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("livecommonversion", LIVE_COMMON_VERSION)
        .extend_pairs(params)
        .finish();
    format!("{BASE_URL}/{path}?{query}")
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            api::{find_language_package, parse_mcus, url, FinalFirmware, LatestApps, OsuFirmware},
            apps::App,
        },
    };
    use serde_json::{json, Value};

    // The apps of a Stax, without most of the others.
    const CATALOG: &str = include_str!("../../tests/data/ledger_apps_stax.json");

    const LANGUAGE_PACKAGES: &str = include_str!("../../tests/data/ledger_language_packages.json");

    #[test]
    fn test_find_language_package() {
        let find = |language, firmware_id| {
            // 17 is a Stax.
            let packages = serde_json::from_str(LANGUAGE_PACKAGES).unwrap();
            find_language_package(packages, language, 17, firmware_id)
                .map(|package| package.apdu_install_url)
        };
        let french = "https://download.languages.ledger.com/stax/french/\
                      bolos_1.10.0_pack_0.0.4_fr.apdu";
        assert_eq!(find("french", 559).as_deref(), Some(french));
        let previous = find("french", 535).unwrap();
        assert_ne!(previous, french);
        assert_eq!(find("french", 1), None);
        assert_eq!(find("klingon", 559), None);
    }

    // The API really answers these nulls.
    #[test]
    fn test_nullable_fields() {
        let firmware: FinalFirmware = serde_json::from_value(json!({
            "id": 521,
            "name": "2.6.0",
            "notes": null,
            "perso": "perso_11",
            "firmware": null,
            "firmware_key": null,
            "mcu_versions": null,
        }))
        .unwrap();
        assert_eq!(firmware.firmware, None);
        assert!(firmware.mcu_versions.is_empty());

        let osu: OsuFirmware = serde_json::from_value(json!({
            "name": "2.2.3-to-2.6.0",
            "perso": "perso_11",
            "firmware": "nanox/2.6.0/upgrade_osu",
            "firmware_key": "nanox/2.6.0/upgrade_osu_key",
            "hash": null,
            "next_se_firmware_final_version": 521,
        }))
        .unwrap();
        assert_eq!(osu.hash, None);
    }

    #[test]
    fn test_parse_mcus() {
        let mcus = parse_mcus(vec![
            json!({"id": 2, "name": "2.30", "providers": null, "from_bootloader_version": null}),
            json!({"id": "three", "name": "1.1"}),
            json!({"id": 4}),
            Value::Null,
            json!({"id": 5, "name": "2.12", "from_bootloader_version": "1.12", "providers": [1]}),
        ]);
        assert_eq!(
            mcus.iter().map(|mcu| mcu.id).collect::<Vec<_>>(),
            vec![2, 5]
        );
        assert_eq!(mcus[0].from_bootloader_version, "");
        assert!(mcus[0].providers.is_empty());
        assert_eq!(mcus[1].providers, vec![1]);
    }

    #[test]
    fn test_latest_apps() {
        let apps = LatestApps::parse(serde_json::from_str(CATALOG).unwrap()).unwrap();
        for app in App::ALL {
            assert_eq!(apps.get(app).unwrap().version_name, app.name());
        }

        assert!(matches!(
            LatestApps::parse(vec![]).unwrap().get(App::Bitcoin),
            Err(Error::NoRelease(_))
        ));
    }

    #[test]
    fn test_invalid_apps() {
        let invalid = |name: &str| vec![Value::Null, json!({"versionName": name})];
        assert!(LatestApps::parse(invalid("Other")).is_ok());
        assert!(LatestApps::parse(invalid("Bitcoin")).is_err());
    }

    #[test]
    fn test_url() {
        assert_eq!(
            url(
                "get_osu_version",
                &[("version_name", "2.1.0-osu"), ("firmware", "nanox/fw_1 2")]
            ),
            "https://manager.api.live.ledger.com/api/get_osu_version\
             ?livecommonversion=38.0.0&version_name=2.1.0-osu&firmware=nanox%2Ffw_1+2"
        );
    }
}
