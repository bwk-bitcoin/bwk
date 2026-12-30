/// See https://github.com/Blockstream/Jade/blob/master/docs/index.rst
use serde::{de::IgnoredAny, Deserialize, Serialize};
use std::collections::BTreeMap;

use super::{JadeError, TransportError};

#[derive(Debug, Serialize, Deserialize)]
pub struct Request<'a, T: Serialize> {
    pub id: &'a str,
    pub method: &'a str,
    pub params: Option<T>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EmptyRequest;

#[derive(Debug, Serialize, Deserialize)]
pub struct Response<T> {
    pub id: String,
    pub seqlen: Option<u32>,
    pub seqnum: Option<u32>,
    pub result: Option<T>,
    pub error: Option<Error>,
}

impl<T> Response<T> {
    pub fn into_result(self) -> Result<T, JadeError> {
        if let Some(e) = self.error {
            return Err(JadeError::Rpc(e));
        }

        self.result
            .ok_or_else(|| TransportError::NoErrorOrResult.into())
    }
}

/// What tells the messages of the device apart, whatever they carry.
#[derive(Debug, Deserialize)]
pub struct MessageHead {
    /// Missing on the logs, which the device sends at any time.
    pub id: Option<String>,
    pub error: Option<IgnoredAny>,
}

impl MessageHead {
    /// The device answers with the id `00` to a request it cannot parse.
    pub fn answers(&self, request_id: &str) -> bool {
        match self.id.as_deref() {
            Some("00") => self.error.is_some(),
            id => id == Some(request_id),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum ErrorCode {
    InvalidRequest = -32600,
    UnknownMethod = -32601,
    BadParameters = -32602,
    InternalError = -32603,
    UserCancelled = -32000,
    ProtocolError = -32001,
    HwLocked = -32002,
    NetworkMismatch = -32003,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Error {
    pub code: i32,
    pub message: Option<String>,
    #[serde(default, with = "serde_bytes")]
    pub data: Option<Vec<u8>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GetXpubParams<'a> {
    pub network: &'a str,
    pub path: Vec<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthUserParams<'a> {
    pub network: &'a str,
    pub epoch: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AuthUserResponse {
    Authenticated(bool),
    PinServerRequired { http_request: PinServerRequest },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PinServerRequest {
    pub params: PinServerRequestParams,
    #[serde(alias = "on-reply")]
    pub onreply: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PinServerRequestParams {
    pub urls: PinServerUrls,
    pub method: String,
    pub accept: String,
    pub data: PinParams,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PinServerUrls {
    Array(Vec<String>),
    Object { url: String, onion: String },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PinParams {
    pub data: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GetInfoResponse {
    #[serde(alias = "JADE_VERSION")]
    pub jade_version: String,
    #[serde(alias = "JADE_STATE")]
    pub jade_state: JadeState,
    #[serde(alias = "JADE_NETWORKS")]
    pub jade_networks: JadeNetworks,
    /// Missing on old firmwares, which only run on the first Jade (`JADE`).
    #[serde(alias = "BOARD_TYPE")]
    pub board_type: Option<String>,
    /// `BLE` or `NORADIO`.
    #[serde(alias = "JADE_CONFIG")]
    pub jade_config: Option<String>,
    /// `SB` (secure boot) on production devices, `DEV` otherwise.
    #[serde(alias = "JADE_FEATURES")]
    pub jade_features: Option<String>,
    #[serde(alias = "JADE_OTA_MAX_CHUNK")]
    pub jade_ota_max_chunk: Option<u32>,
    #[serde(alias = "EFUSEMAC")]
    pub efusemac: Option<String>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JadeState {
    #[serde(alias = "UNINIT")]
    Uninit,
    #[serde(alias = "UNSAVED")]
    Unsaved,
    #[serde(alias = "LOCKED")]
    Locked,
    #[serde(alias = "READY")]
    Ready,
    #[serde(alias = "TEMP")]
    Temp,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JadeNetworks {
    #[serde(alias = "MAIN")]
    Main,
    #[serde(alias = "TEST")]
    Test,
    #[serde(alias = "ALL")]
    All,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DescriptorInfoResponse {
    pub descriptor_len: u32,
    pub num_datavalues: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GetRegisteredDescriptorParams<'a> {
    pub descriptor_name: &'a str,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GetRegisteredDescriptorResponse {
    pub descriptor_name: String,
    pub descriptor: String,
    pub datavalues: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterDescriptorParams<'a> {
    pub network: &'a str,
    pub descriptor_name: &'a str,
    pub descriptor: String,
    pub datavalues: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DescriptorAddressParams<'a> {
    pub network: &'a str,
    pub branch: u32,
    pub pointer: u32,
    pub descriptor_name: &'a str,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SignPsbtParams<'a> {
    pub network: &'a str,
    #[serde(with = "serde_bytes")]
    pub psbt: Vec<u8>,
}

#[derive(Debug, Serialize)]
pub struct OtaParams<'a> {
    /// Size of the uncompressed firmware.
    pub fwsize: u32,
    /// Size of the compressed firmware, the one uploaded.
    pub cmpsize: u32,
    #[serde(with = "serde_bytes")]
    pub cmphash: &'a [u8],
    pub extended_replies: bool,
    /// Displayed by the device for the user to compare.
    #[serde(with = "serde_bytes")]
    pub fwhash: &'a [u8],
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GetExtendedDataParams<'a> {
    pub origid: &'a str,
    pub orig: &'a str,
    pub seqnum: u32,
    pub seqlen: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ResponseBytes {
    pub id: String,
    pub seqlen: Option<u32>,
    pub seqnum: Option<u32>,
    #[serde(with = "serde_bytes")]
    pub result: Option<Vec<u8>>,
    pub error: Option<Error>,
}

#[cfg(test)]
mod tests {
    use crate::jade::api::{ErrorCode, GetInfoResponse, JadeNetworks, JadeState, Response};
    use std::collections::BTreeMap;

    #[test]
    fn test_error_with_data() {
        let reply: Response<bool> =
            serde_cbor::from_slice(include_bytes!("../../tests/data/jade/error_reply.cbor"))
                .unwrap();
        let error = reply.error.unwrap();
        assert_eq!(error.code, ErrorCode::UserCancelled as i32);
        assert_eq!(error.message.as_deref(), Some("Error completing OTA"));
        assert_eq!(error.data.as_deref(), Some(&b"ERR_USERDECLINED"[..]));
    }

    #[test]
    fn test_version_info() {
        let reply: Response<GetInfoResponse> = serde_cbor::from_slice(include_bytes!(
            "../../tests/data/jade/version_info_reply.cbor"
        ))
        .unwrap();
        let info = reply.into_result().unwrap();
        assert_eq!(info.jade_version, "1.0.36");
        assert_eq!(info.jade_state, JadeState::Locked);
        assert_eq!(info.jade_networks, JadeNetworks::Main);
        assert_eq!(info.board_type.as_deref(), Some("JADE_V2"));
        assert_eq!(info.jade_config.as_deref(), Some("BLE"));
        assert_eq!(info.jade_features.as_deref(), Some("SB"));
        assert_eq!(info.jade_ota_max_chunk, Some(4096));
        assert_eq!(info.efusemac.as_deref(), Some("A1B2C3D4E5F6"));
    }

    #[test]
    fn test_version_info_without_update_fields() {
        let mut fields = BTreeMap::from([
            ("JADE_VERSION", "0.1.24"),
            ("JADE_STATE", "READY"),
            ("JADE_NETWORKS", "ALL"),
        ]);
        let info: GetInfoResponse =
            serde_cbor::from_slice(&serde_cbor::to_vec(&fields).unwrap()).unwrap();
        assert_eq!(info.board_type, None);
        assert_eq!(info.jade_ota_max_chunk, None);

        fields.remove("JADE_VERSION");
        let encoded = serde_cbor::to_vec(&fields).unwrap();
        assert!(serde_cbor::from_slice::<GetInfoResponse>(&encoded).is_err());
    }
}
