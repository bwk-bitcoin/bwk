use crate::bitbox::api::constants::{PRODUCT_ID, PRODUCT_ID_DEV_BOOTLOADER, VENDOR_ID};
use std::{sync::Mutex, time::Duration};
use thiserror::Error;

use crate::{
    bitbox::api::communication::{Error as CommunicationError, Product, ReadWrite},
    utils::hid_timeout_ms,
};

const FIRMWARE_PRODUCT_STRING_BITBOX02_MULTI: &str = "BitBox02";
const FIRMWARE_PRODUCT_STRING_BITBOX02_BTCONLY: &str = "BitBox02BTC";
const FIRMWARE_PRODUCT_STRING_BITBOX02_NOVA_MULTI: &str = "BitBox02 Nova Multi";
const FIRMWARE_PRODUCT_STRING_BITBOX02_NOVA_BTCONLY: &str = "BitBox02 Nova BTC-only";

pub(crate) struct HidDevice {
    device: Mutex<hidapi::HidDevice>,
    read_timeout: Option<Duration>,
}

impl crate::bitbox::api::util::Threading for HidDevice {}

impl HidDevice {
    pub(crate) fn new(device: hidapi::HidDevice, read_timeout: Option<Duration>) -> Self {
        HidDevice {
            device: Mutex::new(device),
            read_timeout,
        }
    }

    fn get(&self) -> std::sync::MutexGuard<'_, hidapi::HidDevice> {
        self.device.lock().unwrap()
    }
}

impl ReadWrite for HidDevice {
    fn write(&self, msg: &[u8]) -> Result<usize, CommunicationError> {
        let device = self.get();
        let mut v = vec![0x00];
        v.extend_from_slice(msg);
        #[allow(clippy::needless_borrow)]
        hidapi::HidDevice::write(&device, &v).or(Err(CommunicationError::Write))
    }

    fn read(&self) -> Result<Vec<u8>, CommunicationError> {
        let device = self.get();
        let mut buf = [0u8; 64];
        let res = match self.read_timeout {
            Some(timeout) => device.read_timeout(&mut buf, hid_timeout_ms(timeout)),
            None => device.read(&mut buf),
        }
        .or(Err(CommunicationError::Read))?;
        if res == 0 && self.read_timeout.is_some() {
            return Err(CommunicationError::Timeout);
        }
        Ok(buf[..res].to_vec())
    }
}

#[derive(Error, Debug)]
pub enum UsbError {
    #[error("hid error: {0}")]
    Hid(#[from] hidapi::HidError),
    #[error("could not find device or device is busy")]
    NotFound,
}

/// Returns true if this device is a BitBox02 device (any edition). This does not identify BitBox02
/// bootloaders.
pub fn is_bitbox02(device_info: &hidapi::DeviceInfo) -> bool {
    firmware_product(device_info).is_some()
}

/// The product of a BitBox02 running its firmware, `None` for any other device.
pub fn firmware_product(device_info: &hidapi::DeviceInfo) -> Option<Product> {
    let is_firmware = device_info.vendor_id() == VENDOR_ID
        && device_info.product_id() == PRODUCT_ID
        && (device_info.usage_page() == 0xffff || device_info.interface_number() == 0);
    if !is_firmware {
        return None;
    }
    parse_firmware_product(device_info.product_string()?)
}

fn parse_firmware_product(product_string: &str) -> Option<Product> {
    match product_string {
        FIRMWARE_PRODUCT_STRING_BITBOX02_MULTI => Some(Product::BitBox02Multi),
        FIRMWARE_PRODUCT_STRING_BITBOX02_BTCONLY => Some(Product::BitBox02BtcOnly),
        FIRMWARE_PRODUCT_STRING_BITBOX02_NOVA_MULTI => Some(Product::BitBox02NovaMulti),
        FIRMWARE_PRODUCT_STRING_BITBOX02_NOVA_BTCONLY => Some(Product::BitBox02NovaBtcOnly),
        _ => None,
    }
}

/// The product of a BitBox02 in bootloader mode, `None` for any other device.
pub fn bootloader_product(device_info: &hidapi::DeviceInfo) -> Option<Product> {
    let is_bootloader = device_info.vendor_id() == VENDOR_ID
        && matches!(
            device_info.product_id(),
            PRODUCT_ID | PRODUCT_ID_DEV_BOOTLOADER
        )
        && (device_info.usage_page() == 0xffff || device_info.interface_number() == 0);
    if !is_bootloader {
        return None;
    }
    parse_bootloader_product(device_info.product_string()?)
}

fn parse_bootloader_product(product_string: &str) -> Option<Product> {
    match product_string {
        "bb02-bootloader" => Some(Product::BitBox02Multi),
        "bb02btc-bootloader" => Some(Product::BitBox02BtcOnly),
        "BitBox02 Nova Multi bl" => Some(Product::BitBox02NovaMulti),
        "BitBox02 Nova BTC-only bl" => Some(Product::BitBox02NovaBtcOnly),
        _ => None,
    }
}

/// Returns the first BitBox02 HID device info that is found, or `Err(UsbError::NotFound)` if none
/// is available.
pub fn get_any_bitbox02() -> Result<hidapi::HidDevice, UsbError> {
    let api = hidapi::HidApi::new().unwrap();
    for device_info in api.device_list() {
        if is_bitbox02(device_info) {
            return Ok(device_info.open_device(&api)?);
        }
    }
    Err(UsbError::NotFound)
}

#[cfg(test)]
mod tests {
    use crate::bitbox::api::{
        communication::Product,
        usb::{parse_bootloader_product, parse_firmware_product},
    };

    #[test]
    fn test_parse_firmware_product() {
        for (product_string, product) in [
            ("BitBox02", Some(Product::BitBox02Multi)),
            ("BitBox02BTC", Some(Product::BitBox02BtcOnly)),
            ("BitBox02 Nova Multi", Some(Product::BitBox02NovaMulti)),
            ("BitBox02 Nova BTC-only", Some(Product::BitBox02NovaBtcOnly)),
            ("bb02-bootloader", None),
            ("", None),
        ] {
            assert_eq!(parse_firmware_product(product_string), product);
        }
    }

    #[test]
    fn test_parse_bootloader_product() {
        for (product_string, product) in [
            ("bb02-bootloader", Some(Product::BitBox02Multi)),
            ("bb02btc-bootloader", Some(Product::BitBox02BtcOnly)),
            ("BitBox02 Nova Multi bl", Some(Product::BitBox02NovaMulti)),
            (
                "BitBox02 Nova BTC-only bl",
                Some(Product::BitBox02NovaBtcOnly),
            ),
            ("BitBox02", None),
            ("BitBox02 Nova Multi", None),
            ("", None),
        ] {
            assert_eq!(parse_bootloader_product(product_string), product);
        }
    }
}
