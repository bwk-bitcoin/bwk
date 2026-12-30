//! USB access to the Trezors: listing them, and exchanging protobuf messages.
//!
//! Nothing here knows how to sign: it is what a firmware update needs. The Trezor Safe 7 only
//! speaks another protocol, THP, except in bootloader mode: it answers
//! `Failure_InvalidProtocol` to any message.

use rusb::{DeviceHandle, GlobalContext};
use std::{fmt, time::Duration};
use thiserror::Error;
use trezor_client::transport::{
    error::Error as TransportError,
    protocol::{Link, Protocol, ProtocolV1},
};
pub use trezor_client::{protos, transport::ProtoMessage, TrezorMessage};

const LEGACY_ID: (u16, u16) = (0x534c, 0x0001);
const FIRMWARE_ID: (u16, u16) = (0x1209, 0x53c1);
const BOOTLOADER_ID: (u16, u16) = (0x1209, 0x53c0);

const INTERFACE: u8 = 0;
const ENDPOINT_OUT: u8 = 0x01;
const ENDPOINT_IN: u8 = 0x81;
const PACKET_LEN: usize = 64;
/// A device writing to its flash takes no data in the meantime.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const DRAIN_TIMEOUT: Duration = Duration::from_millis(20);

#[derive(Debug, Error)]
pub enum Error {
    #[error("cannot access the USB devices: {0}")]
    Usb(rusb::Error),
    #[error("the device is not connected")]
    NotConnected,
    #[error("no answer from the device")]
    Timeout,
    #[error("unexpected data from the device: {0}")]
    Protocol(String),
}

impl From<rusb::Error> for Error {
    fn from(error: rusb::Error) -> Self {
        match error {
            rusb::Error::NoDevice => Error::NotConnected,
            rusb::Error::Timeout => Error::Timeout,
            error => Error::Usb(error),
        }
    }
}

impl From<TransportError> for Error {
    fn from(error: TransportError) -> Self {
        match error {
            TransportError::Usb(error) => error.into(),
            error => Error::Protocol(error.to_string()),
        }
    }
}

/// What a Trezor runs, from its USB ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Software {
    Firmware,
    Bootloader,
    /// A Trezor Model One with a firmware or a bootloader from before WebUSB, which only speaks
    /// HID. It cannot be opened.
    Legacy,
}

impl Software {
    fn from_usb_id(id: (u16, u16)) -> Option<Self> {
        match id {
            FIRMWARE_ID => Some(Software::Firmware),
            BOOTLOADER_ID => Some(Software::Bootloader),
            LEGACY_ID => Some(Software::Legacy),
            _ => None,
        }
    }
}

/// A connected Trezor. Its address changes each time it restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbDevice {
    pub bus: u8,
    pub address: u8,
    pub software: Software,
}

impl fmt::Display for UsbDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:03}:{:03}", self.bus, self.address)
    }
}

/// List the connected Trezors from their USB ids, without opening them.
pub fn list() -> Result<Vec<UsbDevice>, Error> {
    Ok(rusb::devices()?
        .iter()
        .filter_map(|device| usb_device(&device))
        .collect())
}

/// `None` if it is not a Trezor.
fn usb_device(device: &rusb::Device<GlobalContext>) -> Option<UsbDevice> {
    // It fails on a device that was just unplugged.
    let descriptor = device.device_descriptor().ok()?;
    let software = Software::from_usb_id((descriptor.vendor_id(), descriptor.product_id()))?;
    Some(UsbDevice {
        bus: device.bus_number(),
        address: device.address(),
        software,
    })
}

struct UsbLink {
    handle: DeviceHandle<GlobalContext>,
    read_timeout: Duration,
}

impl Link for UsbLink {
    fn write_chunk(&mut self, chunk: Vec<u8>) -> Result<(), TransportError> {
        let written = self
            .handle
            .write_interrupt(ENDPOINT_OUT, &chunk, WRITE_TIMEOUT)?;
        match written == chunk.len() {
            true => Ok(()),
            false => Err(TransportError::Usb(rusb::Error::Io)),
        }
    }

    fn read_chunk(&mut self) -> Result<Vec<u8>, TransportError> {
        let mut chunk = vec![0; PACKET_LEN];
        let read = self
            .handle
            .read_interrupt(ENDPOINT_IN, &mut chunk, self.read_timeout)?;
        match read {
            PACKET_LEN => Ok(chunk),
            read => Err(TransportError::UnexpectedChunkSizeFromDevice(read)),
        }
    }
}

/// An open Trezor. Other software cannot use it until this is dropped.
pub struct Connection {
    protocol: ProtocolV1<UsbLink>,
}

impl Connection {
    pub fn open(device: &UsbDevice) -> Result<Self, Error> {
        let handle = rusb::devices()?
            .iter()
            .find(|found| usb_device(found).as_ref() == Some(device))
            .ok_or(Error::NotConnected)?
            .open()?;
        handle.claim_interface(INTERFACE)?;
        let mut link = UsbLink {
            handle,
            read_timeout: DRAIN_TIMEOUT,
        };
        // The answer to a request that another program did not wait for.
        while link.read_chunk().is_ok() {}
        Ok(Self {
            protocol: ProtocolV1 { link },
        })
    }

    /// Send a message and wait for its answer, for `timeout` at most.
    pub fn call(
        &mut self,
        message: ProtoMessage,
        timeout: Duration,
    ) -> Result<ProtoMessage, Error> {
        self.protocol.link.read_timeout = timeout;
        self.protocol.write(message)?;
        Ok(self.protocol.read()?)
    }
}

#[cfg(test)]
mod tests {
    use crate::trezor::{Error, Software, UsbDevice};
    use trezor_client::transport::error::Error as TransportError;

    #[test]
    fn test_software_from_usb_id() {
        for (id, software) in [
            ((0x1209, 0x53c1), Some(Software::Firmware)),
            ((0x1209, 0x53c0), Some(Software::Bootloader)),
            ((0x534c, 0x0001), Some(Software::Legacy)),
            ((0x1209, 0x0001), None),
            ((0x534c, 0x53c1), None),
        ] {
            assert_eq!(Software::from_usb_id(id), software);
        }
    }

    #[test]
    fn test_display() {
        let device = UsbDevice {
            bus: 3,
            address: 112,
            software: Software::Firmware,
        };
        assert_eq!(device.to_string(), "003:112");
    }

    #[test]
    fn test_errors() {
        let error = |usb| Error::from(TransportError::Usb(usb));
        assert!(matches!(error(rusb::Error::NoDevice), Error::NotConnected));
        assert!(matches!(error(rusb::Error::Timeout), Error::Timeout));
        assert!(matches!(
            error(rusb::Error::Access),
            Error::Usb(rusb::Error::Access)
        ));
        assert!(matches!(
            Error::from(TransportError::DeviceBadMagic),
            Error::Protocol(_)
        ));
    }
}
