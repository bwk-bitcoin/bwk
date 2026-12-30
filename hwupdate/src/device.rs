#[cfg(feature = "bitbox")]
use crate::bitbox::Bitbox;
#[cfg(feature = "coldcard")]
use crate::coldcard::Coldcard;
#[cfg(feature = "jade")]
use crate::jade::Jade;
#[cfg(feature = "ledger")]
use crate::ledger::Ledger;
#[cfg(feature = "trezor")]
use crate::trezor::Trezor;
use crate::{
    error::Error,
    update::{DeviceInfo, Event, Mode, Outcome, UpdateCheck, UpdateOptions},
};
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
    #[cfg(feature = "trezor")]
    Trezor(Trezor),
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
            #[cfg(feature = "trezor")]
            Device::Trezor(_) => DeviceKind::Trezor,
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
            #[cfg(feature = "trezor")]
            Device::Trezor(trezor) => trezor.usb.to_string(),
        }
    }

    /// `None` if only the device tells it: see [`Self::info`].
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
            #[cfg(feature = "trezor")]
            Device::Trezor(_) => None,
        }
    }

    /// `None` if only the device tells it: see [`Self::info`].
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
            #[cfg(feature = "trezor")]
            Device::Trezor(trezor) => trezor.mode(),
        }
    }

    /// Whether this may not be a signing device at all: a Jade is only known by the USB ids of
    /// its serial chip, which other devices use too. Ask the user before calling [`Self::info`],
    /// [`Self::check`] or [`Self::update`], as they could disturb another device.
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
            #[cfg(feature = "trezor")]
            Device::Trezor(_) => false,
        }
    }

    /// Ask the device about itself. Nothing has to be confirmed on it, but a Ledger quits its open
    /// app, which changes its [`Self::id`].
    pub fn info(&self) -> Result<DeviceInfo, Error> {
        match self {
            #[cfg(feature = "ledger")]
            Device::Ledger(ledger) => ledger.info(),
            #[cfg(feature = "bitbox")]
            Device::Bitbox(bitbox) => bitbox.info(),
            #[cfg(feature = "coldcard")]
            Device::Coldcard(coldcard) => coldcard.info(),
            #[cfg(feature = "jade")]
            Device::Jade(jade) => jade.info(),
            #[cfg(feature = "trezor")]
            Device::Trezor(trezor) => trezor.info(),
        }
    }

    /// Compare the installed firmware with the latest release. It asks the device as
    /// [`Self::info`] does.
    pub fn check(&self) -> Result<UpdateCheck, Error> {
        match self {
            #[cfg(feature = "ledger")]
            Device::Ledger(ledger) => ledger.check(),
            #[cfg(feature = "bitbox")]
            Device::Bitbox(bitbox) => bitbox.check(),
            #[cfg(feature = "coldcard")]
            Device::Coldcard(coldcard) => coldcard.check(),
            #[cfg(feature = "jade")]
            Device::Jade(jade) => jade.check(),
            #[cfg(feature = "trezor")]
            Device::Trezor(trezor) => trezor.check(),
        }
    }

    /// Install the latest release. Keep a single device of the vendor connected, as most of them
    /// cannot be told apart once restarted.
    ///
    /// A device that runs its firmware asks its user to confirm, except a Coldcard Mk2 or Mk3
    /// before v4.1.0. One in bootloader mode, or in the middle of an update, may not.
    pub fn update(
        &self,
        options: &UpdateOptions,
        on_event: impl FnMut(Event),
    ) -> Result<Outcome, Error> {
        match self {
            #[cfg(feature = "ledger")]
            Device::Ledger(ledger) => ledger.update(options, on_event),
            #[cfg(feature = "bitbox")]
            Device::Bitbox(bitbox) => bitbox.update(options, on_event),
            #[cfg(feature = "coldcard")]
            Device::Coldcard(coldcard) => coldcard.update(options, on_event),
            #[cfg(feature = "jade")]
            Device::Jade(jade) => jade.update(options, on_event),
            #[cfg(feature = "trezor")]
            Device::Trezor(trezor) => trezor.update(options, on_event),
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
    #[cfg(feature = "trezor")]
    devices.extend(Trezor::list()?.into_iter().map(Device::Trezor));
    // Some platforms list a HID device once per usage.
    devices.dedup();
    Ok(devices)
}

#[cfg(all(test, feature = "coldcard", feature = "jade"))]
mod tests {
    use crate::{
        coldcard::Coldcard, device::Device, error::Error, jade::Jade, update::UpdateOptions,
    };

    #[test]
    fn test_requests_go_to_the_vendor() {
        let no_serial_number = Device::Coldcard(Coldcard {
            path: c"/dev/hidraw0".to_owned(),
            serial_number: None,
        });
        let no_port = Device::Jade(Jade {
            port: "/dev/not-a-port".to_string(),
        });
        for (device, is_expected) in [
            (
                no_serial_number,
                (|e| matches!(e, Error::Unsupported(_))) as fn(&Error) -> bool,
            ),
            (no_port, |e| matches!(e, Error::Serial(_))),
        ] {
            let mut events = Vec::new();
            let update = device.update(&UpdateOptions::default(), |event| events.push(event));
            for error in [
                device.info().unwrap_err(),
                device.check().unwrap_err(),
                update.unwrap_err(),
            ] {
                assert!(is_expected(&error), "{error}");
            }
            assert!(events.is_empty());
        }
    }
}
