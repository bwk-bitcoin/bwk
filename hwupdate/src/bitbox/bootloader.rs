//! The commands of the BitBox02 bootloader.
//!
//! ```text
//! request   | opcode (1 byte) | data |
//! answer    | opcode (1 byte) | status (1 byte, 0 on success) | data |
//! ```

use crate::{
    bitbox::firmware::{Edition, Sighash, SignedFirmware},
    error::Error,
    update::{Event, Stage},
    version::Version,
};
use bitcoin::hashes::{sha256, Hash};
use bwk_hwi::bitbox::api::communication::{Error as CommunicationError, ReadWrite};

const VERSIONS: u8 = b'v';
const HASHES: u8 = b'h';
const ERASE: u8 = b'e';
const WRITE_CHUNK: u8 = b'w';
const WRITE_SIGNATURE_DATA: u8 = b's';
const REBOOT: u8 = b'r';

const SUCCESS: u8 = 0;
/// The size of what is written at once.
const CHUNK_LEN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Versions {
    /// The monotonic one, which stays when the firmware is erased.
    pub firmware: u32,
    pub signing_keys: u32,
}

pub struct Bootloader {
    device: Box<dyn ReadWrite>,
    edition: &'static Edition,
    version: Version,
}

impl Bootloader {
    /// `device` has to talk to the endpoint of the bootloader.
    pub fn new(device: Box<dyn ReadWrite>, edition: &'static Edition, version: Version) -> Self {
        Self {
            device,
            edition,
            version,
        }
    }

    pub fn version(&self) -> Version {
        self.version
    }

    /// The hash of a firmware, as this bootloader computes and displays it.
    pub fn hash_of(&self, firmware: &SignedFirmware) -> sha256::Hash {
        firmware.sighash(Sighash::of_bootloader(self.version))
    }

    pub fn versions(&self) -> Result<Versions, Error> {
        let answer = self.query(VERSIONS, &[])?;
        let invalid = || Error::Device("invalid versions".to_string());
        let (firmware, rest) = answer.split_first_chunk().ok_or_else(invalid)?;
        let signing_keys = rest.first_chunk().ok_or_else(invalid)?;
        Ok(Versions {
            firmware: u32::from_le_bytes(*firmware),
            signing_keys: u32::from_le_bytes(*signing_keys),
        })
    }

    /// Computed by the device from what is in its flash.
    pub fn firmware_hash(&self) -> Result<sha256::Hash, Error> {
        let display_none = [0, 0];
        self.query(HASHES, &display_none)?
            .first_chunk()
            .map(|hash| sha256::Hash::from_byte_array(*hash))
            .ok_or_else(|| Error::Device("invalid hash of the firmware".to_string()))
    }

    pub fn is_erased(&self) -> Result<bool, Error> {
        let monotonic = self.versions()?.firmware;
        let erased = Sighash::of_bootloader(self.version).hash(self.edition, monotonic, &[]);
        Ok(self.firmware_hash()? == erased)
    }

    /// Whether `firmware` is the installed one, whole.
    pub fn contains(&self, firmware: &SignedFirmware) -> Result<bool, Error> {
        Ok(self.versions()?.firmware == firmware.monotonic
            && self.firmware_hash()? == self.hash_of(firmware))
    }

    /// Fail if the bootloader would refuse `firmware`, which it only does once the installed one
    /// is erased.
    pub fn check(&self, firmware: &SignedFirmware) -> Result<(), Error> {
        if firmware.edition != self.edition {
            return Err(Error::InvalidFirmware(
                "it is for another edition of the BitBox02".to_string(),
            ));
        }
        if Sighash::of_firmware(firmware.monotonic) != Sighash::of_bootloader(self.version) {
            return Err(Error::Unsupported(format!(
                "a firmware with the monotonic version {} on the bootloader v{}",
                firmware.monotonic, self.version
            )));
        }
        let installed = self.versions()?;
        if firmware.monotonic < installed.firmware {
            return Err(Error::Unsupported(format!(
                "a downgrade, from the monotonic version {} to {}",
                installed.firmware, firmware.monotonic
            )));
        }
        if firmware.signing_keys < installed.signing_keys {
            return Err(Error::Unsupported(format!(
                "a downgrade of the signing keys, from the version {} to {}",
                installed.signing_keys, firmware.signing_keys
            )));
        }
        Ok(())
    }

    /// Replace the installed firmware. Call [`Self::check`] first.
    ///
    /// The device checks the signatures once it has the whole firmware. If this fails, it stays
    /// in bootloader mode until a firmware is installed.
    pub fn flash(
        &self,
        firmware: &SignedFirmware,
        on_event: &mut impl FnMut(Event),
    ) -> Result<(), Error> {
        let mut progress = |stage, done, total| on_event(Event::Progress { stage, done, total });
        let chunks = firmware.firmware.chunks(CHUNK_LEN);
        // The largest firmware has 216 of them.
        let total = u8::try_from(chunks.len())
            .map_err(|_| Error::InvalidFirmware("too many chunks".to_string()))?;

        progress(Stage::Erasing, 0, 1);
        self.query(ERASE, &[total])?;
        progress(Stage::Erasing, 1, 1);

        for (index, chunk) in (0..total).zip(chunks) {
            progress(Stage::Firmware, index.into(), total.into());
            let mut data = vec![0xff; 1 + CHUNK_LEN];
            data[0] = index;
            data[1..][..chunk.len()].copy_from_slice(chunk);
            self.query(WRITE_CHUNK, &data)?;
        }
        progress(Stage::Firmware, total.into(), total.into());

        progress(Stage::Verifying, 0, 1);
        self.query(WRITE_SIGNATURE_DATA, &firmware.signature_data)?;
        if !self.contains(firmware)? {
            return Err(Error::Device(
                "the installed firmware is not the one that was sent".to_string(),
            ));
        }
        progress(Stage::Verifying, 1, 1);
        Ok(())
    }

    /// Start the firmware, or the bootloader again if there is no valid one.
    pub fn reboot(self) -> Result<(), Error> {
        // It restarts without answering.
        self.device
            .write(&[REBOOT])
            .map(|_| ())
            .map_err(communication_error)
    }

    fn query(&self, opcode: u8, data: &[u8]) -> Result<Vec<u8>, Error> {
        let answer = self
            .device
            .query(&[&[opcode], data].concat())
            .map_err(communication_error)?;
        match answer.as_slice() {
            [op, SUCCESS, data @ ..] if *op == opcode => Ok(data.to_vec()),
            [op, status, ..] if *op == opcode => Err(status_error(*status)),
            _ => Err(Error::Device(format!(
                "unexpected answer to the command '{}'",
                opcode as char
            ))),
        }
    }
}

pub fn communication_error(error: CommunicationError) -> Error {
    match error {
        CommunicationError::Timeout => Error::Timeout("waiting for the answer of the BitBox02"),
        CommunicationError::Version(version) => Error::Unsupported(format!(
            "this firmware of the BitBox02, {version} is required"
        )),
        error => Error::Communication(error.to_string()),
    }
}

fn status_error(status: u8) -> Error {
    let message = match status {
        b'Z' => "invalid signature",
        b'V' => "the version is lower than the installed one",
        b'N' => "invalid length",
        b'M' => "invalid parameter",
        b'W' => "cannot write the flash",
        b'C' => "the flash does not hold what was written",
        b'A' => "aborted",
        b'E' => "cannot erase the flash",
        b'L' => "the firmware was not erased first",
        b'I' => "unknown command",
        b'U' => "cannot unlock the flash",
        b'K' => "cannot lock the flash",
        status => return Error::Device(format!("unknown error 0x{status:02x}")),
    };
    Error::Device(message.to_string())
}

#[cfg(test)]
mod tests {
    use crate::{
        bitbox::{
            bootloader::{Bootloader, Versions, CHUNK_LEN},
            firmware::{
                tests::{signed_file, v9_26_2_file},
                Edition, SignedFirmware,
            },
            simulator::Simulator,
        },
        error::Error,
        update::{Event, Stage},
        version::Version,
    };
    use bwk_hwi::bitbox::api::{
        communication::{Error as CommunicationError, Product, ReadWrite},
        util::Threading,
    };

    const BTC_ONLY: Product = Product::BitBox02BtcOnly;

    fn connect(simulator: &Simulator) -> Bootloader {
        let (product, version) = {
            let state = simulator.state();
            (state.product, state.bootloader)
        };
        Bootloader::new(
            Box::new(simulator.clone()),
            Edition::new(product).unwrap(),
            version,
        )
    }

    fn v9_26_2() -> SignedFirmware {
        SignedFirmware::parse(&v9_26_2_file()).unwrap()
    }

    #[test]
    fn test_flash() {
        let simulator = Simulator::new(BTC_ONLY, Version::new(1, 0, 6), 37);
        let bootloader = connect(&simulator);
        let firmware = v9_26_2();
        assert!(bootloader.is_erased().unwrap());
        simulator.state().install(37, &[1; 100]);
        assert!(!bootloader.is_erased().unwrap());
        assert!(!bootloader.contains(&firmware).unwrap());
        bootloader.check(&firmware).unwrap();

        let mut events = Vec::new();
        bootloader
            .flash(&firmware, &mut |event| events.push(event))
            .unwrap();
        assert!(bootloader.contains(&firmware).unwrap());
        assert!(!bootloader.is_erased().unwrap());
        assert_eq!(
            bootloader.versions().unwrap(),
            Versions {
                firmware: 50,
                signing_keys: 3
            }
        );
        assert_eq!(
            simulator.state().flash[..firmware.firmware.len()],
            firmware.firmware
        );

        let chunks = firmware.firmware.len().div_ceil(CHUNK_LEN) as u64;
        assert_eq!(chunks, 215);
        assert_eq!(
            events[2],
            Event::Progress {
                stage: Stage::Firmware,
                done: 0,
                total: chunks
            }
        );
        assert_eq!(events.len() as u64, 2 + chunks + 1 + 2);
        assert_eq!(
            events.last(),
            Some(&Event::Progress {
                stage: Stage::Verifying,
                done: 1,
                total: 1
            })
        );

        bootloader.reboot().unwrap();
        assert_eq!(simulator.state().commands.last(), Some(&b'r'));
    }

    #[test]
    fn test_flash_failures() {
        for (opcode, status, message) in [
            (b'e', b'E', "cannot erase the flash"),
            (b'w', b'W', "cannot write the flash"),
            (b's', b'Z', "invalid signature"),
            (b's', b'?', "unknown error 0x3f"),
        ] {
            let simulator = Simulator::new(BTC_ONLY, Version::new(1, 0, 6), 37);
            simulator.state().failure = Some((opcode, status));
            assert!(matches!(
                connect(&simulator).flash(&v9_26_2(), &mut |_| {}),
                Err(Error::Device(error)) if error == message
            ));
        }
    }

    #[test]
    fn test_check() {
        let v1_0_6 = Version::new(1, 0, 6);
        let check = |product, bootloader, installed, signing_keys| {
            let simulator = Simulator::new(product, bootloader, installed);
            simulator.state().signing_keys = signing_keys;
            let result = connect(&simulator).check(&v9_26_2());
            assert!(!simulator.state().commands.contains(&b'e'));
            result
        };
        check(BTC_ONLY, v1_0_6, 0, 0).unwrap();
        check(BTC_ONLY, v1_0_6, 50, 3).unwrap();
        for product in [Product::BitBox02Multi, Product::BitBox02NovaBtcOnly] {
            assert!(matches!(
                check(product, v1_0_6, 0, 0),
                Err(Error::InvalidFirmware(_))
            ));
        }
        for (bootloader, installed, signing_keys) in [
            (v1_0_6, 51, 3),
            (v1_0_6, 50, 4),
            (Version::new(1, 2, 0), 50, 3),
            (Version::new(1, 2, 3), 50, 3),
        ] {
            assert!(matches!(
                check(BTC_ONLY, bootloader, installed, signing_keys),
                Err(Error::Unsupported(_))
            ));
        }
    }

    #[test]
    fn test_check_bootloader_too_old() {
        // v9.30.0 needs the bootloader v1.2.3.
        let file = signed_file(BTC_ONLY, 59, 3, &[1]);
        let firmware = SignedFirmware::parse(&file).unwrap();
        for (bootloader, accepted) in [
            (Version::new(1, 1, 2), false),
            (Version::new(1, 2, 2), false),
            (Version::new(1, 2, 3), true),
        ] {
            let simulator = Simulator::new(BTC_ONLY, bootloader, 50);
            assert_eq!(connect(&simulator).check(&firmware).is_ok(), accepted);
        }
    }

    /// Gives the same answer to everything.
    struct Constant(Vec<u8>);

    impl Threading for Constant {}

    impl ReadWrite for Constant {
        fn write(&self, msg: &[u8]) -> Result<usize, CommunicationError> {
            Ok(msg.len())
        }

        fn read(&self) -> Result<Vec<u8>, CommunicationError> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn test_invalid_answers() {
        for answer in [
            &b""[..],
            b"v",
            b"h\0",
            b"v\0",
            // One byte short.
            b"v\0\x01\0\0\0\x01\0\0",
        ] {
            let bootloader = Bootloader::new(
                Box::new(Constant(answer.to_vec())),
                Edition::new(BTC_ONLY).unwrap(),
                Version::new(1, 0, 6),
            );
            assert!(matches!(bootloader.versions(), Err(Error::Device(_))));
        }

        let mut short_hash = b"h\0".to_vec();
        short_hash.resize(2 + 31, 0);
        let bootloader = Bootloader::new(
            Box::new(Constant(short_hash)),
            Edition::new(BTC_ONLY).unwrap(),
            Version::new(1, 0, 6),
        );
        assert!(matches!(bootloader.firmware_hash(), Err(Error::Device(_))));
    }
}
