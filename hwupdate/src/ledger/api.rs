//! The API Ledger Live uses to find the firmwares and the apps.
//!
//! Ported from https://github.com/LedgerHQ/ledger-live/tree/develop/libs/device-core/src/managerApi

use crate::{error::Error, http::Client, ledger::firmware_info::FirmwareInfo};
use serde::{de::DeserializeOwned, Deserialize};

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

/// What the device runs once updated.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FinalFirmware {
    pub perso: String,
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
    use crate::ledger::api::url;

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
