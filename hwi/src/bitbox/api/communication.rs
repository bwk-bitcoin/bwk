use crate::bitbox::api::{
    u2fframing::{self, U2FFraming},
    usb::HidDevice,
    util::Threading,
};
use std::time::Duration;
use thiserror::Error;

pub const FIRMWARE_CMD: u8 = 0x80 + 0x40 + 0x01;
pub const BOOTLOADER_CMD: u8 = 0x80 + 0x40 + 0x03;

#[derive(Error, Debug)]
pub enum Error {
    #[error("unknown error")]
    Unknown,
    #[error("write error")]
    Write,
    #[error("read error")]
    Read,
    #[error("timeout waiting for the device")]
    Timeout,
    #[error("u2f framing decoding error")]
    U2fDecode,
    #[error("error querying device info")]
    Info,
    #[error("firmware version {0} required")]
    Version(&'static str),
}

pub trait ReadWrite: Threading {
    fn write(&self, msg: &[u8]) -> Result<usize, Error>;
    fn read(&self) -> Result<Vec<u8>, Error>;

    fn query(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        self.write(msg)?;
        self.read()
    }
}

pub struct U2fHidCommunication {
    read_write: Box<dyn ReadWrite>,
    u2fhid: u2fframing::U2fHid,
}

impl crate::bitbox::api::util::Threading for U2fHidCommunication {}

impl U2fHidCommunication {
    pub fn from(read_write: Box<dyn ReadWrite>, cmd: u8) -> Self {
        U2fHidCommunication {
            read_write,
            u2fhid: u2fframing::U2fHid::new(cmd),
        }
    }

    /// `cmd` is the endpoint, [`FIRMWARE_CMD`] or [`BOOTLOADER_CMD`]. Without a `read_timeout`,
    /// reads block until the device answers.
    pub fn from_hid_device(
        device: hidapi::HidDevice,
        cmd: u8,
        read_timeout: Option<Duration>,
    ) -> Self {
        Self::from(Box::new(HidDevice::new(device, read_timeout)), cmd)
    }
}

impl ReadWrite for U2fHidCommunication {
    fn write(&self, msg: &[u8]) -> Result<usize, Error> {
        let mut buf = [0u8; u2fframing::MAX_LEN];
        let size = self.u2fhid.encode(msg, &mut buf).unwrap();
        for chunk in buf[..size].chunks(64) {
            self.read_write.write(chunk)?;
        }
        Ok(size)
    }

    fn read(&self) -> Result<Vec<u8>, Error> {
        let mut readbuf = self.read_write.read()?;
        loop {
            match self.u2fhid.decode(&readbuf).or(Err(Error::U2fDecode))? {
                Some(d) => {
                    return Ok(d);
                }
                None => {
                    let more = self.read_write.read()?;
                    readbuf.extend_from_slice(&more);
                }
            }
        }
    }
}

// sinve v7.0.0, requets and responses are framed with hww* codes.
// hwwReq* are HWW-level framing opcodes of requests.
// New request.
const HWW_REQ_NEW: u8 = 0x00;
// Poll an outstanding request for completion.
const HWW_REQ_RETRY: u8 = 0x01;
// Cancel any outstanding request.
// const HWW_REQ_CANCEL: u8 = 0x02;
// INFO api call (used to be OP_INFO api call), graduated to the toplevel framing so it works
// the same way for all firmware versions.
const HWW_INFO: u8 = b'i';

// hwwRsp* are HWW-level framing pocodes of responses.

// Request finished, payload is valid.
const HWW_RSP_ACK: u8 = 0x00;
// Request is outstanding, retry later with hwwOpRetry.
const HWW_RSP_NOTREADY: u8 = 0x01;
// Device is busy, request was dropped. Client should retry the exact same msg.
const HWW_RSP_BUSY: u8 = 0x02;
// Bad request.
const HWW_RSP_NACK: u8 = 0x03;

#[derive(PartialEq, Debug, Copy, Clone)]
pub enum Product {
    Unknown,
    BitBox02Multi,
    BitBox02BtcOnly,
    BitBox02NovaMulti,
    BitBox02NovaBtcOnly,
}

#[derive(Debug)]
pub struct Info {
    pub version: semver::Version,
    pub product: Product,
    #[allow(dead_code)]
    pub unlocked: bool,
    // Is None before firmware version 9.20.0.
    #[allow(dead_code)]
    pub initialized: Option<bool>,
}

pub struct HwwCommunication {
    communication: Box<dyn ReadWrite>,
    pub info: Info,
}

fn get_info(communication: &dyn ReadWrite) -> Result<Info, Error> {
    let response = communication.query(&[HWW_INFO])?;
    let (version_str_len, response) = (
        *response.first().ok_or(Error::Info)? as usize,
        response.get(1..).ok_or(Error::Info)?,
    );
    let (version_bytes, response) = (
        response.get(..version_str_len).ok_or(Error::Info)?,
        response.get(version_str_len..).ok_or(Error::Info)?,
    );
    let version_str = std::str::from_utf8(version_bytes)
        .or(Err(Error::Info))?
        .strip_prefix('v')
        .ok_or(Error::Info)?;

    let version = semver::Version::parse(version_str).or(Err(Error::Info))?;
    const PLATFORM_BITBOX02: u8 = 0x00;
    const PLATFORM_BITBOX02_NOVA: u8 = 0x02;
    const BITBOX02_EDITION_MULTI: u8 = 0x00;
    const BITBOX02_EDITION_BTCONLY: u8 = 0x01;
    let platform_byte = *response.first().ok_or(Error::Info)?;
    let edition_byte = *response.get(1).ok_or(Error::Info)?;
    let unlocked_byte = *response.get(2).ok_or(Error::Info)?;
    let initialized_byte = response.get(3);
    Ok(Info {
        version,
        product: match (platform_byte, edition_byte) {
            (PLATFORM_BITBOX02, BITBOX02_EDITION_MULTI) => Product::BitBox02Multi,
            (PLATFORM_BITBOX02, BITBOX02_EDITION_BTCONLY) => Product::BitBox02BtcOnly,
            (PLATFORM_BITBOX02_NOVA, BITBOX02_EDITION_MULTI) => Product::BitBox02NovaMulti,
            (PLATFORM_BITBOX02_NOVA, BITBOX02_EDITION_BTCONLY) => Product::BitBox02NovaBtcOnly,
            _ => Product::Unknown,
        },
        unlocked: match unlocked_byte {
            0x00 => false,
            0x01 => true,
            _ => return Err(Error::Info),
        },
        initialized: match initialized_byte {
            None => None,
            Some(0x00) => Some(false),
            Some(0x01) => Some(true),
            _ => return Err(Error::Info),
        },
    })
}

impl HwwCommunication {
    pub fn from(communication: Box<dyn ReadWrite>) -> Result<Self, Error> {
        let info = get_info(communication.as_ref())?;
        // communication message framing since 7.0.0
        if !semver::VersionReq::parse(">=7.0.0")
            .or(Err(Error::Unknown))?
            .matches(&info.version)
        {
            return Err(Error::Version(">=7.0.0"));
        }

        Ok(HwwCommunication {
            communication,
            info,
        })
    }

    pub fn query(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let mut framed_msg = Vec::from([HWW_REQ_NEW]);
        framed_msg.extend_from_slice(msg);

        let mut response = loop {
            let response = self.communication.query(&framed_msg)?;
            if let Some(&HWW_RSP_BUSY) = response.first() {
                std::thread::sleep(std::time::Duration::from_millis(1000));
                continue;
            }
            break response;
        };
        loop {
            match response.first() {
                Some(&HWW_RSP_ACK) => {
                    return Ok(response.split_off(1));
                }
                Some(&HWW_RSP_BUSY) => {
                    return Err(Error::Info);
                }
                Some(&HWW_RSP_NACK) => {
                    return Err(Error::Info);
                }
                Some(&HWW_RSP_NOTREADY) => {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    response = self.communication.query(&[HWW_REQ_RETRY])?;
                }
                _ => return Err(Error::Info),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::bitbox::api::{
        communication::{Error, ReadWrite, U2fHidCommunication, BOOTLOADER_CMD, FIRMWARE_CMD},
        util::Threading,
    };
    use std::{collections::VecDeque, sync::Mutex};

    /// Answers with the packets it was sent, then times out.
    #[derive(Default)]
    struct Echo {
        packets: Mutex<VecDeque<Vec<u8>>>,
    }

    impl Threading for Echo {}

    impl ReadWrite for Echo {
        fn write(&self, msg: &[u8]) -> Result<usize, Error> {
            self.packets.lock().unwrap().push_back(msg.to_vec());
            Ok(msg.len())
        }

        fn read(&self) -> Result<Vec<u8>, Error> {
            self.packets
                .lock()
                .unwrap()
                .pop_front()
                .ok_or(Error::Timeout)
        }
    }

    #[test]
    fn test_bootloader_endpoint() {
        // A firmware chunk: opcode, index and 4096 bytes.
        let msg: Vec<u8> = (0..4098).map(|i| i as u8).collect();
        let comm = U2fHidCommunication::from(Box::new(Echo::default()), BOOTLOADER_CMD);
        assert_eq!(comm.query(&msg).unwrap(), msg);
        assert!(matches!(comm.read(), Err(Error::Timeout)));
    }

    #[test]
    fn test_answer_from_another_endpoint() {
        let echo = Echo::default();
        let mut packet = vec![0xff, 0x00, 0xff, 0x00, FIRMWARE_CMD, 0x00, 0x01, b'v'];
        packet.resize(64, 0);
        echo.write(&packet).unwrap();
        let comm = U2fHidCommunication::from(Box::new(echo), BOOTLOADER_CMD);
        assert!(matches!(comm.read(), Err(Error::U2fDecode)));
    }
}
