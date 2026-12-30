//! The API Ledger Live uses to find the firmwares and the apps.
//!
//! Ported from https://github.com/LedgerHQ/ledger-live/tree/develop/libs/device-core/src/managerApi

use crate::{
    error::Error,
    http::Client,
    ledger::{apps::BitcoinApp, error::LedgerError, firmware_info::FirmwareInfo},
    update::Mode,
};
use serde::{de::DeserializeOwned, Deserialize};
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
    /// What to install to remove the app.
    pub delete: Option<String>,
    pub delete_key: String,
    /// Hex, as the device lists it.
    pub hash: String,
}

/// What is told about an app from its hash alone.
#[derive(Debug, Clone, Deserialize)]
pub struct KnownApp {
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareUpdate {
    pub osu: OsuFirmware,
    pub final_firmware: FinalFirmware,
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
        let final_firmware = self.get(&format!("firmware_final_versions/{id}"), &[])?;
        Ok(Some(FirmwareUpdate {
            osu,
            final_firmware,
        }))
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

    /// The latest Bitcoin apps for a device that runs the firmware `version`.
    ///
    /// https://github.com/LedgerHQ/ledger-live/blob/5a0a1aa5dc183116839851b79bceb6704f1de4b9/libs/ledger-live-common/src/apps/listApps/v2.ts
    pub fn bitcoin_apps(
        &self,
        target_id: u32,
        version: &str,
        provider: u32,
    ) -> Result<BitcoinApps, Error> {
        let params = [
            ("provider", provider.to_string()),
            ("target_id", target_id.to_string()),
            ("firmware_version_name", version.to_string()),
        ];
        let params = params
            .each_ref()
            .map(|(name, value)| (*name, value.as_str()));
        let path = "v2/apps/by-target";
        BitcoinApps::parse(self.get_for_firmware(path, &params)?).map_err(|source| Error::Json {
            url: url(path, &params),
            source,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitcoinApps {
    apps: Vec<AppInfo>,
}

impl BitcoinApps {
    /// The other apps are not parsed: they cannot make it fail.
    pub fn parse(catalog: Vec<Value>) -> Result<Self, serde_json::Error> {
        let is_bitcoin = |app: &Value| {
            [BitcoinApp::Mainnet, BitcoinApp::Testnet]
                .iter()
                .any(|bitcoin| app["versionName"] == bitcoin.name())
        };
        let apps = catalog
            .into_iter()
            .filter(is_bitcoin)
            .map(serde_json::from_value)
            .collect::<Result<_, _>>()?;
        Ok(Self { apps })
    }

    pub fn get(&self, app: BitcoinApp) -> Result<&AppInfo, Error> {
        self.apps
            .iter()
            .find(|info| info.version_name == app.name())
            .ok_or_else(|| Error::NoRelease(format!("the {} app with this firmware", app.name())))
    }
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
            api::{url, BitcoinApps},
            apps::BitcoinApp,
        },
    };
    use serde_json::{json, Value};

    // The apps of a Stax, without most of the others.
    const CATALOG: &str = include_str!("../../tests/data/ledger_apps_stax.json");

    #[test]
    fn test_bitcoin_apps() {
        let apps = BitcoinApps::parse(serde_json::from_str(CATALOG).unwrap()).unwrap();
        for app in [BitcoinApp::Mainnet, BitcoinApp::Testnet] {
            assert_eq!(apps.get(app).unwrap().version_name, app.name());
        }

        assert!(matches!(
            BitcoinApps::parse(vec![]).unwrap().get(BitcoinApp::Mainnet),
            Err(Error::NoRelease(_))
        ));
    }

    #[test]
    fn test_invalid_apps() {
        let invalid = |name: &str| vec![Value::Null, json!({"versionName": name})];
        assert!(BitcoinApps::parse(invalid("Other")).is_ok());
        assert!(BitcoinApps::parse(invalid("Bitcoin")).is_err());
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
