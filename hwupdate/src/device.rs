#[cfg(feature = "bitbox")]
use crate::bitbox::Bitbox;
#[cfg(feature = "coldcard")]
use crate::coldcard::Coldcard;
#[cfg(feature = "jade")]
use crate::jade::Jade;
#[cfg(feature = "ledger")]
use crate::ledger::Ledger;
use crate::{error::Error, update::Mode};
use bwk_hwi::DeviceKind;
#[cfg(feature = "hidapi")]
use hidapi::HidApi;

/// A connected device. It is not kept open: it restarts during an update, and other software may
/// use it in between.
#[derive(Debug, Clone, PartialEq)]
pub enum Device {
    #[cfg(feature = "ledger")]
    Ledger(Ledger),
    #[cfg(feature = "bitbox")]
    Bitbox(Bitbox),
    #[cfg(feature = "coldcard")]
    Coldcard(Coldcard),
    #[cfg(feature = "jade")]
    Jade(Jade),
}

impl Device {
    pub fn kind(&self) -> DeviceKind {
        match self {
            #[cfg(feature = "ledger")]
            Device::Ledger(_) => DeviceKind::Ledger,
            #[cfg(feature = "bitbox")]
            Device::Bitbox(_) => DeviceKind::BitBox02,
            #[cfg(feature = "coldcard")]
            Device::Coldcard(_) => DeviceKind::Coldcard,
            #[cfg(feature = "jade")]
            Device::Jade(_) => DeviceKind::Jade,
        }
    }

    /// Tells the connected devices apart. It may change when the device is plugged again or
    /// restarts.
    pub fn id(&self) -> String {
        match self {
            #[cfg(feature = "ledger")]
            Device::Ledger(ledger) => ledger.path.to_string_lossy().into_owned(),
            #[cfg(feature = "bitbox")]
            Device::Bitbox(bitbox) => bitbox.path.to_string_lossy().into_owned(),
            #[cfg(feature = "coldcard")]
            Device::Coldcard(coldcard) => coldcard.path.to_string_lossy().into_owned(),
            #[cfg(feature = "jade")]
            Device::Jade(jade) => jade.port.clone(),
        }
    }

    /// `None` if it takes a request to the device to know.
    pub fn model(&self) -> Option<&'static str> {
        match self {
            #[cfg(feature = "ledger")]
            Device::Ledger(ledger) => ledger.model.map(|model| model.name()),
            #[cfg(feature = "bitbox")]
            Device::Bitbox(bitbox) => Some(bitbox.name()),
            #[cfg(feature = "coldcard")]
            Device::Coldcard(_) => None,
            #[cfg(feature = "jade")]
            Device::Jade(_) => None,
        }
    }

    /// `None` if it takes a request to the device to know.
    pub fn mode(&self) -> Option<Mode> {
        match self {
            #[cfg(feature = "ledger")]
            Device::Ledger(_) => None,
            #[cfg(feature = "bitbox")]
            Device::Bitbox(bitbox) => Some(bitbox.mode),
            #[cfg(feature = "coldcard")]
            Device::Coldcard(_) => Some(Mode::Normal),
            #[cfg(feature = "jade")]
            Device::Jade(_) => None,
        }
    }

    /// Whether this may not be a signing device at all: a Jade is only known by the USB ids of
    /// its serial chip, which other devices use too.
    pub fn is_candidate(&self) -> bool {
        match self {
            #[cfg(feature = "ledger")]
            Device::Ledger(_) => false,
            #[cfg(feature = "bitbox")]
            Device::Bitbox(_) => false,
            #[cfg(feature = "coldcard")]
            Device::Coldcard(_) => false,
            #[cfg(feature = "jade")]
            Device::Jade(_) => true,
        }
    }
}

/// List the connected devices from their USB ids, without sending them anything.
pub fn list() -> Result<Vec<Device>, Error> {
    let mut devices = Vec::new();
    #[cfg(feature = "hidapi")]
    let hid = HidApi::new()?;
    #[cfg(feature = "ledger")]
    devices.extend(Ledger::list(&hid).into_iter().map(Device::Ledger));
    #[cfg(feature = "bitbox")]
    devices.extend(Bitbox::list(&hid).into_iter().map(Device::Bitbox));
    #[cfg(feature = "coldcard")]
    devices.extend(Coldcard::list(&hid).into_iter().map(Device::Coldcard));
    #[cfg(feature = "jade")]
    devices.extend(Jade::list()?.into_iter().map(Device::Jade));
    // Some platforms list a HID device once per usage.
    devices.dedup();
    Ok(devices)
}
