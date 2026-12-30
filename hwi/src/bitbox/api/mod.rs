//! Rust BitBox hardware wallet client library (sync fork).
//!
//! Fork of bitbox-api (https://github.com/BitBoxSwiss/bitbox-api-rs, Apache-2.0) with async
//! removed.
//!
//! Copyright 2023-2025 Shift Crypto AG, Switzerland.

pub mod btc;
pub mod cardano;
pub mod error;
pub mod eth;
pub mod noise;
pub mod usb;

mod antiklepto;
pub mod communication;
mod constants;
pub mod keypath;
mod u2fframing;
pub mod util;

/// BitBox protobuf messages.
#[allow(clippy::all)]
pub mod pb {
    include!("./shiftcrypto.bitbox02.rs");
}

use crate::bitbox::api::error::{BitBoxError, Error};

use pb::request::Request;
use pb::response::Response;

use noise_protocol::DH;
use prost::Message;

use std::{sync::Mutex, time::Duration};

use communication::{HwwCommunication, Info, Product};
use noise::NoiseConfig;

const OP_I_CAN_HAS_HANDSHAEK: u8 = b'h';
const OP_HER_COMEZ_TEH_HANDSHAEK: u8 = b'H';
const OP_I_CAN_HAS_PAIRIN_VERIFICASHUN: u8 = b'v';
const OP_NOISE_MSG: u8 = b'n';
const _OP_ATTESTATION: u8 = b'a';
const OP_UNLOCK: u8 = b'u';

const RESPONSE_SUCCESS: u8 = 0x00;

type Cipher = noise_rust_crypto::ChaCha20Poly1305;
type HandshakeState =
    noise_protocol::HandshakeState<noise_rust_crypto::X25519, Cipher, noise_rust_crypto::Sha256>;

type CipherState = noise_protocol::CipherState<Cipher>;

/// BitBox client. See `from_hid_device()`.
pub struct BitBox {
    communication: communication::HwwCommunication,
    noise_config: Box<dyn NoiseConfig>,
}

pub type PairingCode = String;

impl BitBox {
    fn from(
        device: Box<dyn communication::ReadWrite>,
        noise_config: Box<dyn NoiseConfig>,
    ) -> Result<BitBox, Error> {
        Ok(BitBox {
            communication: HwwCommunication::from(device)?,
            noise_config,
        })
    }

    /// Creates a new BitBox instance. The provided noise config determines how the pairing
    /// information is persisted. Use `usb::get_any_bitbox02()` to find a BitBox02 HID device.
    ///
    /// Use `crate::bitbox::api::noise::PersistedNoiseConfig::new(...)` to persist the pairing in a
    /// JSON file or provide your own implementation of the `NoiseConfig` trait.
    pub fn from_hid_device(
        device: hidapi::HidDevice,
        noise_config: Box<dyn NoiseConfig>,
    ) -> Result<BitBox, Error> {
        Self::open_hid_device(device, noise_config, None)
    }

    /// Like `from_hid_device()`, but fails if the device stops answering for `read_timeout`.
    ///
    /// The timeout does not limit the user: a device waiting for them keeps answering.
    pub fn from_hid_device_with_timeout(
        device: hidapi::HidDevice,
        noise_config: Box<dyn NoiseConfig>,
        read_timeout: Duration,
    ) -> Result<BitBox, Error> {
        Self::open_hid_device(device, noise_config, Some(read_timeout))
    }

    fn open_hid_device(
        device: hidapi::HidDevice,
        noise_config: Box<dyn NoiseConfig>,
        read_timeout: Option<Duration>,
    ) -> Result<BitBox, Error> {
        let comm = Box::new(communication::U2fHidCommunication::from_hid_device(
            device,
            communication::FIRMWARE_CMD,
            read_timeout,
        ));
        Self::from(comm, noise_config)
    }

    /// What the device tells before it is unlocked and paired.
    pub fn info(&self) -> &Info {
        &self.communication.info
    }

    /// Invokes the device unlock and pairing.
    pub fn unlock_and_pair(self) -> Result<PairingBitBox, Error> {
        self.communication
            .query(&[OP_UNLOCK])
            .or(Err(Error::Unknown))?;
        self.pair()
    }

    fn handshake_query(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let mut framed_msg = vec![OP_HER_COMEZ_TEH_HANDSHAEK];
        framed_msg.extend_from_slice(msg);
        let mut response = self.communication.query(&framed_msg)?;
        if response.is_empty() || response[0] != RESPONSE_SUCCESS {
            return Err(Error::Noise);
        }
        Ok(response.split_off(1))
    }

    fn pair(self) -> Result<PairingBitBox, Error> {
        let mut config_data = self.noise_config.read_config()?;
        let host_static_key = match config_data.get_app_static_privkey() {
            Some(k) => noise_rust_crypto::sensitive::Sensitive::from(k),
            None => {
                let k = noise_rust_crypto::X25519::genkey();
                config_data.set_app_static_privkey(&k[..])?;
                self.noise_config.store_config(&config_data)?;
                k
            }
        };
        let mut host = HandshakeState::new(
            noise_protocol::patterns::noise_xx(),
            true,
            b"Noise_XX_25519_ChaChaPoly_SHA256",
            Some(host_static_key),
            None,
            None,
            None,
        );

        if self
            .communication
            .query(&[OP_I_CAN_HAS_HANDSHAEK])?
            .as_slice()
            != [RESPONSE_SUCCESS]
        {
            return Err(Error::Noise);
        }

        let host_handshake_1 = host.write_message_vec(b"").or(Err(Error::Noise))?;
        let bb02_handshake_1 = self.handshake_query(&host_handshake_1)?;

        host.read_message_vec(&bb02_handshake_1)
            .or(Err(Error::Noise))?;
        let host_handshake_2 = host.write_message_vec(b"").or(Err(Error::Noise))?;

        let bb02_handshake_2 = self.handshake_query(&host_handshake_2)?;
        let remote_static_pubkey = host.get_rs().ok_or(Error::Noise)?;
        let pairing_verfication_required_by_app = !self
            .noise_config
            .read_config()?
            .contains_device_static_pubkey(&remote_static_pubkey);
        let pairing_verification_required_by_device = bb02_handshake_2.as_slice() == [0x01];
        if pairing_verfication_required_by_app || pairing_verification_required_by_device {
            let format_hash = |h| {
                let encoded = base32::encode(base32::Alphabet::RFC4648 { padding: true }, h);
                format!(
                    "{} {}\n{} {}",
                    &encoded[0..5],
                    &encoded[5..10],
                    &encoded[10..15],
                    &encoded[15..20]
                )
            };
            let handshake_hash: [u8; 32] = host.get_hash().try_into().or(Err(Error::Noise))?;
            let pairing_code = format_hash(&handshake_hash);

            Ok(PairingBitBox::from(
                self.communication,
                host,
                self.noise_config,
                Some(pairing_code),
            ))
        } else {
            Ok(PairingBitBox::from(
                self.communication,
                host,
                self.noise_config,
                None,
            ))
        }
    }
}

/// BitBox in the pairing state. Use `get_pairing_code()` to display the pairing code to the user
/// and `wait_confirm()` to proceed to the paired state.
pub struct PairingBitBox {
    communication: communication::HwwCommunication,
    host: HandshakeState,
    noise_config: Box<dyn NoiseConfig>,
    pairing_code: Option<String>,
}

impl PairingBitBox {
    fn from(
        communication: communication::HwwCommunication,
        host: HandshakeState,
        noise_config: Box<dyn NoiseConfig>,
        pairing_code: Option<String>,
    ) -> Self {
        PairingBitBox {
            communication,
            host,
            noise_config,
            pairing_code,
        }
    }

    /// If a pairing code confirmation is required, this returns the pairing code. You must display
    /// it to the user and then call `wait_confirm()` to wait until the user confirms the code on
    /// the BitBox.
    ///
    /// If the BitBox was paired before and the pairing was persisted, the pairing step is
    /// skipped. In this case, `None` is returned. Also in this case, call `wait_confirm()` to
    /// establish the encrypted connection.
    pub fn get_pairing_code(&self) -> Option<String> {
        self.pairing_code.clone()
    }

    /// Proceed to the paired state.
    pub fn wait_confirm(self) -> Result<PairedBitBox, Error> {
        if self.pairing_code.is_some() {
            let response = self
                .communication
                .query(&[OP_I_CAN_HAS_PAIRIN_VERIFICASHUN])?;
            if response.as_slice() != [RESPONSE_SUCCESS] {
                return Err(Error::NoisePairingRejected);
            }

            let remote_static_pubkey = self.host.get_rs().ok_or(Error::Noise)?;
            let mut config_data = self.noise_config.read_config()?;
            config_data.add_device_static_pubkey(&remote_static_pubkey);
            self.noise_config.store_config(&config_data)?;
        }
        Ok(PairedBitBox::from(self.communication, self.host))
    }
}

/// Paired BitBox. This is where you can invoke most API functions like getting xpubs, displaying
/// receive addresses, etc.
pub struct PairedBitBox {
    communication: communication::HwwCommunication,
    noise_send: Mutex<CipherState>,
    noise_recv: Mutex<CipherState>,
}

impl PairedBitBox {
    fn from(communication: communication::HwwCommunication, host: HandshakeState) -> Self {
        let (send, recv) = host.get_ciphers();
        PairedBitBox {
            communication,
            noise_send: Mutex::new(send),
            noise_recv: Mutex::new(recv),
        }
    }

    fn validate_version(&self, comparison: &'static str) -> Result<(), Error> {
        if semver::VersionReq::parse(comparison)
            .or(Err(Error::Unknown))?
            .matches(&self.communication.info.version)
        {
            Ok(())
        } else {
            Err(Error::Version(comparison))
        }
    }

    fn query_proto(&self, request: Request) -> Result<Response, Error> {
        let mut encrypted = vec![OP_NOISE_MSG];
        encrypted.extend_from_slice({
            let mut send = self.noise_send.lock().unwrap();
            let proto_msg = pb::Request {
                request: Some(request),
            };
            &send.encrypt_vec(&proto_msg.encode_to_vec())
        });

        let response = self.communication.query(&encrypted)?;
        if response.is_empty() || response[0] != RESPONSE_SUCCESS {
            return Err(Error::UnexpectedResponse);
        }
        let decrypted = {
            let mut recv = self.noise_recv.lock().unwrap();
            recv.decrypt_vec(&response[1..]).or(Err(Error::Noise))?
        };
        match pb::Response::decode(&decrypted[..]) {
            Ok(pb::Response {
                response: Some(Response::Error(pb::Error { code, .. })),
            }) => match code {
                101 => Err(BitBoxError::InvalidInput.into()),
                102 => Err(BitBoxError::Memory.into()),
                103 => Err(BitBoxError::Generic.into()),
                104 => Err(BitBoxError::UserAbort.into()),
                105 => Err(BitBoxError::InvalidState.into()),
                106 => Err(BitBoxError::Disabled.into()),
                107 => Err(BitBoxError::Duplicate.into()),
                108 => Err(BitBoxError::NoiseEncrypt.into()),
                109 => Err(BitBoxError::NoiseDecrypt.into()),
                _ => Err(BitBoxError::Unknown.into()),
            },
            Ok(pb::Response {
                response: Some(response),
            }) => Ok(response),
            _ => Err(Error::ProtobufDecode),
        }
    }

    pub fn device_info(&self) -> Result<pb::DeviceInfoResponse, Error> {
        match self.query_proto(Request::DeviceInfo(pb::DeviceInfoRequest {}))? {
            Response::DeviceInfo(di) => Ok(di),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Returns which product we are connected to.
    pub fn product(&self) -> Product {
        self.communication.info.product
    }

    fn is_multi_edition(&self) -> bool {
        matches!(
            self.product(),
            Product::BitBox02Multi | Product::BitBox02NovaMulti
        )
    }

    /// Returns the firmware version.
    pub fn version(&self) -> &semver::Version {
        &self.communication.info.version
    }

    /// Returns the hex-encoded 4-byte root fingerprint.
    pub fn root_fingerprint(&self) -> Result<String, Error> {
        match self.query_proto(Request::Fingerprint(pb::RootFingerprintRequest {}))? {
            Response::Fingerprint(pb::RootFingerprintResponse { fingerprint }) => {
                Ok(hex::encode(fingerprint))
            }
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Show recovery words on the Bitbox.
    pub fn show_mnemonic(&self) -> Result<(), Error> {
        match self.query_proto(Request::ShowMnemonic(pb::ShowMnemonicRequest {}))? {
            Response::Success(_) => Ok(()),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Restore from recovery words on the Bitbox.
    pub fn restore_from_mnemonic(&self) -> Result<(), Error> {
        let now = std::time::SystemTime::now();
        let duration_since_epoch = now.duration_since(std::time::UNIX_EPOCH).unwrap();
        match self.query_proto(Request::RestoreFromMnemonic(
            pb::RestoreFromMnemonicRequest {
                timestamp: duration_since_epoch.as_secs() as u32,
                timezone_offset: chrono::Local::now().offset().local_minus_utc(),
            },
        ))? {
            Response::Success(_) => Ok(()),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Reboots into the bootloader once the user confirms on the device.
    ///
    /// The device disconnects without answering, which is the expected outcome here. Being
    /// unplugged looks the same, so check that the bootloader shows up.
    pub fn reboot_to_bootloader(self) -> Result<(), Error> {
        reboot_result(self.query_proto(Request::Reboot(pb::RebootRequest {
            purpose: pb::reboot_request::Purpose::Upgrade as i32,
        })))
    }

    /// Invokes the BIP85-BIP39 workflow on the device, letting the user select the number of words
    /// (12, 28, 24) and an index and display a derived BIP-39 mnemonic.
    pub fn bip85_app_bip39(&self) -> Result<(), Error> {
        self.validate_version(">=9.17.0")?;
        match self.query_proto(Request::Bip85(pb::Bip85Request {
            app: Some(pb::bip85_request::App::Bip39(())),
        }))? {
            Response::Bip85(pb::Bip85Response {
                app: Some(pb::bip85_response::App::Bip39(())),
            }) => Ok(()),
            _ => Err(Error::UnexpectedResponse),
        }
    }
}

fn reboot_result(response: Result<Response, Error>) -> Result<(), Error> {
    match response {
        Ok(Response::Success(_))
        | Err(Error::Communication(communication::Error::Write | communication::Error::Read)) => {
            Ok(())
        }
        Ok(_) => Err(Error::UnexpectedResponse),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use crate::bitbox::api::{
        communication,
        error::{BitBoxError, Error},
        pb::{self, request::Request, response::Response},
        reboot_result,
    };
    use prost::Message;

    #[test]
    fn test_reboot_request() {
        let request = pb::Request {
            request: Some(Request::Reboot(pb::RebootRequest {
                purpose: pb::reboot_request::Purpose::Upgrade as i32,
            })),
        };
        assert_eq!(request.encode_to_vec(), vec![0x92, 0x01, 0x00]);
    }

    #[test]
    fn test_reboot_result() {
        assert!(reboot_result(Ok(Response::Success(pb::Success {}))).is_ok());
        for disconnect in [communication::Error::Read, communication::Error::Write] {
            assert!(reboot_result(Err(disconnect.into())).is_ok());
        }

        assert!(matches!(
            reboot_result(Err(BitBoxError::UserAbort.into())),
            Err(Error::BitBox(BitBoxError::UserAbort))
        ));
        assert!(matches!(
            reboot_result(Err(communication::Error::Timeout.into())),
            Err(Error::Communication(communication::Error::Timeout))
        ));
        assert!(matches!(
            reboot_result(Ok(Response::Fingerprint(pb::RootFingerprintResponse {
                fingerprint: vec![]
            }))),
            Err(Error::UnexpectedResponse)
        ));
    }
}
