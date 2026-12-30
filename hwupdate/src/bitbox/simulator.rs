//! A BitBox02 for the tests, with a bootloader that behaves like the one of the bitbox02-firmware
//! repository.

use crate::{
    bitbox::{
        firmware::{Edition, Sighash, MAX_FIRMWARE_LEN, SIGNATURE_DATA_LEN, SIGNING_KEYS_LEN},
        pairing::Pairings,
        usb::{FirmwareInfo, Usb},
        Bitbox,
    },
    error::Error,
    update::{Confirmation, Event, Mode},
    version::Version,
};
use bitcoin::hashes::Hash;
use bwk_hwi::bitbox::api::{
    communication::{Error as CommunicationError, Product, ReadWrite},
    noise::{NoiseConfig, NoiseConfigData},
    util::Threading,
};
use std::{
    ffi::CString,
    sync::{Arc, Mutex, MutexGuard},
};

const CHUNK_LEN: usize = 4096;

pub struct State {
    pub product: Product,
    /// The version of the running firmware, `None` in bootloader mode.
    pub firmware: Option<Version>,
    pub bootloader: Version,
    pub monotonic: u32,
    pub signing_keys: u32,
    pub flash: Vec<u8>,
    /// The number of chunks announced, and the next one.
    loading: Option<(u8, u8)>,
    /// The opcodes received.
    pub commands: Vec<u8>,
    /// Answer this status to this opcode.
    pub failure: Option<(u8, u8)>,
    /// The intermediate firmwares do nothing once started.
    pub is_stuck: bool,
    pub refuses_reboot: bool,
    /// Listed too once the device restarted.
    pub plugged_on_restart: Option<Bitbox>,
    /// How many times the device is missing from the list after a restart.
    pub absence: usize,
    missing: usize,
    other: Option<Bitbox>,
    answer: Option<Vec<u8>>,
}

#[derive(Clone)]
pub struct Simulator(Arc<Mutex<State>>);

impl Simulator {
    pub fn new(product: Product, bootloader: Version, monotonic: u32) -> Self {
        Self(Arc::new(Mutex::new(State {
            product,
            firmware: None,
            bootloader,
            monotonic,
            signing_keys: 3,
            flash: vec![0xff; MAX_FIRMWARE_LEN],
            loading: None,
            commands: Vec::new(),
            failure: None,
            is_stuck: false,
            refuses_reboot: false,
            plugged_on_restart: None,
            absence: 2,
            missing: 0,
            other: None,
            answer: None,
        })))
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("poisoned")
    }

    pub fn bitbox(&self) -> Bitbox {
        let state = self.state();
        let (mode, version) = match state.firmware {
            Some(version) => (Mode::Normal, version),
            None => (Mode::Bootloader, state.bootloader),
        };
        Bitbox {
            path: CString::new("simulator").unwrap(),
            product: state.product,
            mode,
            serial_number: Some(format!("v{version}")),
        }
    }
}

impl State {
    /// Leave the bootloader mode.
    pub fn run_firmware(&mut self, version: Version) {
        self.firmware = Some(version);
    }

    /// Put a firmware in the flash, as if it had been installed.
    pub fn install(&mut self, monotonic: u32, firmware: &[u8]) {
        self.monotonic = monotonic;
        self.flash.fill(0xff);
        self.flash[..firmware.len()].copy_from_slice(firmware);
    }

    fn restart(&mut self) {
        self.missing = self.absence;
        self.other = self.plugged_on_restart.take();
        self.loading = None;
    }

    /// Start the firmware, if the bootloader takes it.
    fn start(&mut self) {
        self.restart();
        let is_erased = self.flash.iter().all(|byte| *byte == 0xff);
        let is_signed =
            Sighash::of_firmware(self.monotonic) == Sighash::of_bootloader(self.bootloader);
        if is_erased || !is_signed {
            return;
        }
        match self.monotonic {
            36 => {
                self.monotonic += u32::from(!self.is_stuck);
                self.firmware = Some(Version::new(9, 17, 1));
            }
            // They install a bootloader that does not take them anymore.
            50 if !self.is_stuck => self.bootloader = Version::new(1, 2, 2),
            56 if !self.is_stuck => self.bootloader = Version::new(1, 2, 3),
            _ => self.firmware = Some(Version::new(9, 30, 0)),
        }
    }

    fn execute(&mut self, opcode: u8, data: &[u8]) -> Result<Vec<u8>, u8> {
        match self.failure {
            Some((failing, status)) if failing == opcode => return Err(status),
            _ => {}
        }
        match opcode {
            b'v' => Ok([
                self.monotonic.to_le_bytes(),
                self.signing_keys.to_le_bytes(),
            ]
            .concat()),
            b'h' => {
                let edition = Edition::new(self.product).unwrap();
                let hash = Sighash::of_bootloader(self.bootloader).hash(
                    edition,
                    self.monotonic,
                    &self.flash,
                );
                Ok([hash.to_byte_array(), [0; 32]].concat())
            }
            b'e' => {
                self.flash.fill(0xff);
                self.loading = Some((data[0], 0));
                Ok(Vec::new())
            }
            b'w' => {
                let (total, next) = self.loading.ok_or(b'L')?;
                if data.len() != 1 + CHUNK_LEN || data[0] != next || next >= total {
                    return Err(b'N');
                }
                self.flash[usize::from(next) * CHUNK_LEN..][..CHUNK_LEN]
                    .copy_from_slice(&data[1..]);
                self.loading = Some((total, next + 1));
                Ok(Vec::new())
            }
            b's' => self.set_signatures(data),
            _ => Err(b'I'),
        }
    }

    fn set_signatures(&mut self, data: &[u8]) -> Result<Vec<u8>, u8> {
        if data.len() != SIGNATURE_DATA_LEN {
            return Err(b'N');
        }
        let version_at = |offset| u32::from_le_bytes(*data[offset..].first_chunk().unwrap());
        let (signing_keys, monotonic) = (version_at(0), version_at(SIGNING_KEYS_LEN));
        if signing_keys < self.signing_keys || monotonic < self.monotonic {
            return Err(b'V');
        }
        if Sighash::of_firmware(monotonic) != Sighash::of_bootloader(self.bootloader) {
            return Err(b'Z');
        }
        self.signing_keys = signing_keys;
        self.monotonic = monotonic;
        Ok(Vec::new())
    }
}

impl Threading for Simulator {}

impl ReadWrite for Simulator {
    fn write(&self, msg: &[u8]) -> Result<usize, CommunicationError> {
        let mut state = self.state();
        let opcode = msg[0];
        state.commands.push(opcode);
        state.answer = match opcode {
            b'r' => {
                state.start();
                None
            }
            _ => Some(match state.execute(opcode, &msg[1..]) {
                Ok(data) => [&[opcode, 0], &data[..]].concat(),
                Err(status) => vec![opcode, status],
            }),
        };
        Ok(msg.len())
    }

    fn read(&self) -> Result<Vec<u8>, CommunicationError> {
        self.state()
            .answer
            .take()
            .ok_or(CommunicationError::Timeout)
    }
}

impl Usb for Simulator {
    fn list(&mut self) -> Result<Vec<Bitbox>, Error> {
        let mut state = self.state();
        if state.missing > 0 {
            state.missing -= 1;
            return Ok(Vec::new());
        }
        let other = state.other.clone();
        drop(state);
        Ok([self.bitbox()].into_iter().chain(other).collect())
    }

    fn firmware_info(&mut self, _bitbox: &Bitbox) -> Result<FirmwareInfo, Error> {
        Ok(FirmwareInfo {
            version: self.state().firmware.unwrap(),
            unlocked: false,
            initialized: Some(true),
        })
    }

    fn open_bootloader(&mut self, _bitbox: &Bitbox) -> Result<Box<dyn ReadWrite>, Error> {
        assert!(self.state().firmware.is_none());
        Ok(Box::new(self.clone()))
    }

    fn enter_bootloader(
        &mut self,
        bitbox: &Bitbox,
        pairings: &Pairings,
        on_event: &mut impl FnMut(Event),
    ) -> Result<(), Error> {
        assert_eq!(bitbox.mode, Mode::Normal);
        let mut state = self.state();
        on_event(Event::Unlock);
        let paired = pairings.read_config().unwrap();
        if paired.device_static_pubkeys.is_empty() {
            on_event(Event::Confirm {
                reason: Confirmation::Pairing,
                compare: Some("code".to_string()),
            });
            pairings
                .store_config(&NoiseConfigData {
                    app_static_privkey: Some([1; 32]),
                    device_static_pubkeys: vec![vec![2; 32]],
                })
                .unwrap();
        }
        if state.refuses_reboot {
            return Err(Error::RefusedOnDevice);
        }
        state.firmware = None;
        state.restart();
        Ok(())
    }
}
