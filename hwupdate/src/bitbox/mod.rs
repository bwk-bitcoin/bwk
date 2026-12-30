//! Update the firmware of a BitBox02, through its bootloader.

use crate::update::Mode;
use bwk_hwi::bitbox::api::{
    communication::Product,
    usb::{bootloader_product, firmware_product},
};
use hidapi::{DeviceInfo, HidApi};
use std::ffi::CString;

pub mod bootloader;
pub mod firmware;
pub mod intermediate;
pub mod release;
#[cfg(test)]
mod simulator;

#[derive(Debug, Clone, PartialEq)]
pub struct Bitbox {
    pub path: CString,
    pub product: Product,
    pub mode: Mode,
}

impl Bitbox {
    pub fn list(hid: &HidApi) -> Vec<Self> {
        hid.device_list().filter_map(Self::from_hid).collect()
    }

    fn from_hid(info: &DeviceInfo) -> Option<Self> {
        let (product, mode) = match firmware_product(info) {
            Some(product) => (product, Mode::Normal),
            None => (bootloader_product(info)?, Mode::Bootloader),
        };
        Some(Self {
            path: info.path().to_owned(),
            product,
            mode,
        })
    }

    pub fn name(&self) -> &'static str {
        match self.product {
            Product::Unknown => "BitBox02 (unknown edition)",
            Product::BitBox02Multi => "BitBox02 Multi",
            Product::BitBox02BtcOnly => "BitBox02 Bitcoin-only",
            Product::BitBox02NovaMulti => "BitBox02 Nova Multi",
            Product::BitBox02NovaBtcOnly => "BitBox02 Nova Bitcoin-only",
        }
    }
}
