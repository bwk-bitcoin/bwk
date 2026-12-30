pub mod firmware;
pub mod releases;
pub mod version;

use bwk_hwi::coldcard::is_coldcard;
use hidapi::HidApi;
use std::ffi::CString;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coldcard {
    pub path: CString,
    /// Needed to open the device.
    pub serial_number: Option<String>,
}

impl Coldcard {
    pub fn list(hid: &HidApi) -> Vec<Self> {
        hid.device_list()
            .filter(|info| is_coldcard(info))
            .map(|info| Self {
                path: info.path().to_owned(),
                serial_number: info.serial_number().map(str::to_string),
            })
            .collect()
    }
}
