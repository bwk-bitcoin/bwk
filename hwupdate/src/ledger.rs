use bwk_hwi::ledger::transport_hidapi::TransportNativeHID;
use hidapi::HidApi;
use std::ffi::CString;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    pub path: CString,
    pub model: Option<Model>,
}

impl Ledger {
    pub fn list(hid: &HidApi) -> Vec<Self> {
        TransportNativeHID::list_ledgers(hid)
            .map(|info| Self {
                path: info.path().to_owned(),
                model: Model::from_usb_product_id(info.product_id()),
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Model {
    NanoS,
    NanoSPlus,
    NanoX,
    Stax,
    Flex,
    NanoGen5,
}

impl Model {
    /// The id is either a legacy one, or has the model in its first byte and the USB interfaces
    /// in the second. Same as `identifyUSBProductId` in the `@ledgerhq/devices` package.
    pub fn from_usb_product_id(product_id: u16) -> Option<Self> {
        match product_id {
            0x0001 => Some(Model::NanoS),
            0x0004 => Some(Model::NanoX),
            0x0005 => Some(Model::NanoSPlus),
            0x0006 => Some(Model::Stax),
            0x0007 => Some(Model::Flex),
            0x0008 => Some(Model::NanoGen5),
            0x1000..=0x10ff => Some(Model::NanoS),
            0x4000..=0x40ff => Some(Model::NanoX),
            0x5000..=0x50ff => Some(Model::NanoSPlus),
            0x6000..=0x60ff => Some(Model::Stax),
            0x7000..=0x70ff => Some(Model::Flex),
            0x8000..=0x80ff => Some(Model::NanoGen5),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Model::NanoS => "Ledger Nano S",
            Model::NanoSPlus => "Ledger Nano S Plus",
            Model::NanoX => "Ledger Nano X",
            Model::Stax => "Ledger Stax",
            Model::Flex => "Ledger Flex",
            Model::NanoGen5 => "Ledger Nano Gen5",
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::ledger::Model;

    #[test]
    fn test_model_from_usb_product_id() {
        for (product_id, model) in [
            (0x0001, Some(Model::NanoS)),
            (0x0004, Some(Model::NanoX)),
            (0x0005, Some(Model::NanoSPlus)),
            (0x0006, Some(Model::Stax)),
            (0x0007, Some(Model::Flex)),
            (0x0008, Some(Model::NanoGen5)),
            (0x1011, Some(Model::NanoS)),
            (0x4011, Some(Model::NanoX)),
            (0x5011, Some(Model::NanoSPlus)),
            (0x6011, Some(Model::Stax)),
            (0x7011, Some(Model::Flex)),
            (0x8011, Some(Model::NanoGen5)),
            (0x0000, None),
            (0x0002, None),
            (0x2011, None),
            (0x9011, None),
        ] {
            assert_eq!(Model::from_usb_product_id(product_id), model);
        }
    }
}
