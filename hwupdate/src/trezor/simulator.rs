//! A Trezor for the tests, which erases its seed in the same cases as the bootloaders of the
//! trezor-firmware repository.

use crate::{
    error::Error,
    trezor::{
        firmware::Firmware,
        model::{Edition, Model},
        session::{Channel, Usb},
        state::tests::{bootloader, running},
        Trezor,
    },
    version::Version,
};
use blake2::{Blake2s256, Digest};
use bwk_hwi::trezor::{
    protos::{
        button_request::ButtonRequestType, failure::FailureType, reboot_to_bootloader::BootCommand,
        ButtonRequest, Failure, Features, FirmwareErase, FirmwareRequest, FirmwareUpload,
        MessageType, RebootToBootloader, Success,
    },
    ProtoMessage, Software, TrezorMessage, UsbDevice,
};
use std::{
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

const HEADERS_REQUEST_LEN: usize = 8 * 1024;
const CHUNK_LEN: usize = 128 * 1024;
/// The length of the vendor header of the test firmwares.
const VENDOR_HEADER_LEN: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub version: Version,
    pub vendor: String,
    pub fix_version: Version,
    pub is_complete: bool,
}

pub struct State {
    pub model: Model,
    pub edition: Edition,
    pub bootloader: Version,
    pub installed: Option<Installed>,
    pub in_bootloader: bool,
    pub has_seed: bool,
    pub locked: bool,
    /// The bootloader tells whether the firmware is complete.
    pub tells_corrupted: bool,
    /// It speaks THP, as the Safe 7.
    pub is_thp: bool,
    /// What the user refuses: the restart, or the installation.
    pub refused: Option<MessageType>,
    /// Unplugged once this many bytes were received.
    pub unplugged_at: Option<usize>,
    /// Never seen again once updated.
    pub is_lost_once_updated: bool,
    /// The new firmware does not start.
    pub keeps_version: bool,
    /// Listed too once the device restarted.
    pub plugged_on_restart: Option<Trezor>,
    /// Restarts with another firmware than the one it ran.
    pub replaced_on_restart: Option<Installed>,
    pub messages: Vec<MessageType>,
    /// The confirmations asked by the device.
    pub confirmations: usize,
    other: Option<Trezor>,
    address: u8,
    missing: usize,
    is_lost: bool,
    pending_reboot: Option<RebootToBootloader>,
    /// The headers accepted before the restart.
    accepted: Option<Vec<u8>>,
    total: usize,
    received: Vec<u8>,
}

#[derive(Clone)]
pub struct Simulator(Arc<Mutex<State>>);

impl Simulator {
    /// It runs this firmware.
    pub fn new(model: Model, edition: Edition, version: Version, bootloader: Version) -> Self {
        Self(Arc::new(Mutex::new(State {
            model,
            edition,
            bootloader,
            installed: Some(Installed {
                version,
                vendor: model.vendor(edition).to_string(),
                fix_version: version,
                is_complete: true,
            }),
            in_bootloader: false,
            has_seed: true,
            locked: false,
            tells_corrupted: true,
            is_thp: false,
            refused: None,
            unplugged_at: None,
            is_lost_once_updated: false,
            keeps_version: false,
            plugged_on_restart: None,
            replaced_on_restart: None,
            messages: Vec::new(),
            confirmations: 0,
            other: None,
            address: 1,
            missing: 0,
            is_lost: false,
            pending_reboot: None,
            accepted: None,
            total: 0,
            received: Vec::new(),
        })))
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("poisoned")
    }

    pub fn trezor(&self) -> Trezor {
        self.state().trezor()
    }
}

fn message<M: TrezorMessage>(message: M) -> ProtoMessage {
    ProtoMessage::new(M::MESSAGE_TYPE, message.write_to_bytes().unwrap())
}

fn failure(code: FailureType, text: &str) -> ProtoMessage {
    let mut failure = Failure::new();
    failure.set_code(code);
    failure.set_message(text.to_string());
    message(failure)
}

fn success() -> ProtoMessage {
    message(Success::new())
}

fn button_request(code: ButtonRequestType) -> ProtoMessage {
    let mut request = ButtonRequest::new();
    request.set_code(code);
    message(request)
}

impl State {
    fn trezor(&self) -> Trezor {
        Trezor {
            usb: UsbDevice {
                bus: 1,
                address: self.address,
                software: match self.in_bootloader {
                    true => Software::Bootloader,
                    false => Software::Firmware,
                },
            },
        }
    }

    /// Unplug it and plug it again.
    pub fn restart(&mut self) {
        self.address += 1;
        self.missing = 2;
        self.other = self.plugged_on_restart.take();
        self.received.clear();
        self.pending_reboot = None;
        if let Some(installed) = self.replaced_on_restart.take() {
            self.installed = Some(installed);
        }
    }

    /// List it from now on.
    pub fn plug(&mut self) {
        self.missing = 0;
    }

    /// As a bootloader does once it lost its power.
    pub fn forget_confirmation(&mut self) {
        self.accepted = None;
    }

    fn features(&self) -> Features {
        let Some(installed) = &self.installed else {
            return bootloader(self.model, self.bootloader);
        };
        if !self.in_bootloader {
            let mut features = running(self.model, installed.version, self.edition);
            features.set_fw_vendor(installed.vendor.clone());
            features.set_initialized(self.has_seed);
            features.set_unlocked(!self.locked);
            features.set_pin_protection(self.locked);
            return features;
        }
        let mut features = bootloader(self.model, self.bootloader);
        features.set_firmware_present(true);
        features.set_fw_major(installed.version.major);
        features.set_fw_minor(installed.version.minor);
        features.set_fw_patch(installed.version.patch);
        if self.model != Model::One {
            features.set_fw_vendor(installed.vendor.clone());
            if self.tells_corrupted {
                features.set_firmware_corrupted(!installed.is_complete);
            }
        }
        features
    }

    fn answer(&mut self, request: ProtoMessage) -> Result<ProtoMessage, Error> {
        let kind = request.message_type();
        self.messages.push(kind);
        if self.is_thp && !self.in_bootloader {
            return Ok(failure(FailureType::Failure_InvalidProtocol, ""));
        }
        Ok(match (kind, self.in_bootloader) {
            (MessageType::MessageType_GetFeatures, _)
            | (MessageType::MessageType_Initialize, true) => message(self.features()),
            (MessageType::MessageType_RebootToBootloader, false) => {
                self.pending_reboot = Some(request.into_message().unwrap());
                match self.locked {
                    true => button_request(ButtonRequestType::ButtonRequest_PinEntry),
                    false => button_request(ButtonRequestType::ButtonRequest_Other),
                }
            }
            (MessageType::MessageType_ButtonAck, false) => self.acknowledge(),
            (MessageType::MessageType_FirmwareErase, true) => {
                self.erase(request.into_message().unwrap())
            }
            (MessageType::MessageType_FirmwareUpload, true) => {
                self.upload(request.into_message().unwrap())?
            }
            _ => failure(FailureType::Failure_UnexpectedMessage, "Unexpected message"),
        })
    }

    fn acknowledge(&mut self) -> ProtoMessage {
        if self.locked {
            self.locked = false;
            return button_request(ButtonRequestType::ButtonRequest_Other);
        }
        let request = self.pending_reboot.take().unwrap();
        self.confirmations += 1;
        if self.refused == Some(MessageType::MessageType_RebootToBootloader) {
            return failure(FailureType::Failure_ActionCancelled, "Cancelled");
        }
        self.accepted = None;
        if request.boot_command() == BootCommand::INSTALL_UPGRADE {
            let installed = self.installed.as_ref().unwrap();
            let headers = request.firmware_header();
            if !is_upgrade(installed, headers) {
                return failure(FailureType::Failure_DataError, "Not a firmware upgrade.");
            }
            self.accepted = Some(headers.to_vec());
        }
        self.restart();
        self.in_bootloader = true;
        success()
    }

    fn erase(&mut self, request: FirmwareErase) -> ProtoMessage {
        self.total = request.length() as usize;
        self.received.clear();
        if self.model != Model::One {
            return firmware_request(0, HEADERS_REQUEST_LEN);
        }
        self.confirmations += 1;
        if self.refused == Some(MessageType::MessageType_FirmwareErase) {
            return failure(FailureType::Failure_ActionCancelled, "");
        }
        success()
    }

    fn upload(&mut self, request: FirmwareUpload) -> Result<ProtoMessage, Error> {
        if self.model == Model::One {
            return self.upload_at_once(request.payload());
        }
        let payload = request.payload();
        assert_eq!(request.hash(), Blake2s256::digest(payload).as_slice());
        let is_first = self.received.is_empty();
        self.received.extend(payload);
        if is_first {
            if let Some(refusal) = self.check_headers() {
                return Ok(refusal);
            }
        }
        let received = self.received.len();
        if received >= CHUNK_LEN || received == self.total {
            self.install(false);
        }
        if self.is_unplugged() {
            return Err(Error::DeviceNotFound);
        }
        if received < self.total {
            let next = (received / CHUNK_LEN + 1) * CHUNK_LEN;
            return Ok(firmware_request(received, next.min(self.total) - received));
        }
        self.finish();
        Ok(success())
    }

    /// Erase the seed or not, once the user confirmed.
    fn check_headers(&mut self) -> Option<ProtoMessage> {
        if let Some(accepted) = &self.accepted {
            if !self.received.starts_with(accepted) {
                return Some(failure(
                    FailureType::Failure_ProcessError,
                    "Firmware mismatch",
                ));
            }
        } else {
            self.confirmations += 1;
            if self.refused == Some(MessageType::MessageType_FirmwareErase) {
                return Some(failure(FailureType::Failure_ActionCancelled, "Cancelled"));
            }
        }
        let (vendor, version) = headers(&self.received);
        self.has_seed &= self.installed.as_ref().is_some_and(|installed| {
            installed.vendor == vendor && version >= installed.fix_version
        });
        None
    }

    fn upload_at_once(&mut self, payload: &[u8]) -> Result<ProtoMessage, Error> {
        let installed = self.installed.take();
        self.received = payload.to_vec();
        if self.is_unplugged() {
            return Err(Error::DeviceNotFound);
        }
        assert_eq!(self.received.len(), self.total);
        self.install(false);
        let version = self.installed.as_ref().unwrap().version;
        self.has_seed &= installed.is_some_and(|installed| version >= installed.fix_version);
        self.finish();
        Ok(success())
    }

    fn is_unplugged(&mut self) -> bool {
        let is_unplugged = self
            .unplugged_at
            .take_if(|limit| self.received.len() >= *limit)
            .is_some();
        if is_unplugged {
            self.restart();
        }
        is_unplugged
    }

    fn install(&mut self, is_complete: bool) {
        let (vendor, version) = match self.model {
            Model::One => {
                let firmware = Firmware::parse(self.received.clone()).unwrap();
                (
                    self.model.vendor(self.edition).to_string(),
                    firmware.version,
                )
            }
            _ => headers(&self.received),
        };
        self.installed = Some(Installed {
            version,
            vendor,
            fix_version: version,
            is_complete,
        });
    }

    fn finish(&mut self) {
        let firmware = Firmware::parse(self.received.clone()).unwrap();
        assert_eq!(firmware.model, self.model);
        self.install(true);
        if self.keeps_version {
            self.installed.as_mut().unwrap().version = Version::new(2, 9, 0);
        }
        self.is_lost = self.is_lost_once_updated;
        self.restart();
        self.in_bootloader = false;
    }
}

fn headers(data: &[u8]) -> (String, Version) {
    let name_len = usize::from(data[128]);
    let vendor = String::from_utf8(data[129..129 + name_len].to_vec()).unwrap();
    let version = &data[VENDOR_HEADER_LEN + 16..];
    let version = Version::new(version[0].into(), version[1].into(), version[2].into());
    (vendor, version)
}

fn is_upgrade(installed: &Installed, data: &[u8]) -> bool {
    let (vendor, version) = headers(data);
    vendor == installed.vendor && version > installed.version
}

fn firmware_request(offset: usize, length: usize) -> ProtoMessage {
    let mut request = FirmwareRequest::new();
    request.set_offset(offset as u32);
    request.set_length(length as u32);
    message(request)
}

impl Usb for Simulator {
    fn list(&mut self) -> Result<Vec<Trezor>, Error> {
        let mut state = self.state();
        if state.is_lost {
            return Ok(Vec::new());
        }
        if state.missing > 0 {
            state.missing -= 1;
            return Ok(Vec::new());
        }
        let trezor = state.trezor();
        Ok([trezor].into_iter().chain(state.other.clone()).collect())
    }

    fn open(&mut self, trezor: &Trezor) -> Result<Box<dyn Channel>, Error> {
        assert_eq!(*trezor, self.trezor());
        Ok(Box::new(self.clone()))
    }
}

impl Channel for Simulator {
    fn call(&mut self, message: ProtoMessage, _timeout: Duration) -> Result<ProtoMessage, Error> {
        self.state().answer(message)
    }
}
