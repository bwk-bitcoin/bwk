//! Finding the device again: it gets another path each time it restarts, quits or opens an app,
//! and nothing tells apart two devices of the same model.

use crate::{
    error::Error,
    ledger::{
        apdu::{hid_error, open_app, quit_app, Exchange},
        firmware_info::FirmwareInfo,
        Ledger,
    },
};
use bwk_backoff::Backoff;
use bwk_hwi::ledger::transport_hidapi::TransportNativeHID;
use hidapi::HidApi;
use std::{
    ffi::CStr,
    time::{Duration, Instant},
};

const POLL_MAX_MS: u64 = 500;
const QUIT_APP_TIMEOUT: Duration = Duration::from_secs(20);

pub trait Usb {
    type Device: Exchange;

    fn list(&mut self) -> Result<Vec<Ledger>, Error>;
    fn open(&mut self, ledger: &Ledger) -> Result<Self::Device, Error>;
}

impl Usb for HidApi {
    type Device = TransportNativeHID;

    fn list(&mut self) -> Result<Vec<Ledger>, Error> {
        self.refresh_devices()?;
        Ok(Ledger::list(self))
    }

    fn open(&mut self, ledger: &Ledger) -> Result<Self::Device, Error> {
        let info = TransportNativeHID::list_ledgers(self)
            .find(|info| info.path() == ledger.path.as_c_str())
            .ok_or(Error::DeviceNotFound)?;
        TransportNativeHID::open_device(self, info).map_err(hid_error)
    }
}

pub struct Connected<D> {
    pub device: D,
    pub firmware: FirmwareInfo,
}

impl<D: Exchange> Connected<D> {
    pub fn new(device: D) -> Result<Self, Error> {
        let firmware = FirmwareInfo::read(&device)?;
        Ok(Self { device, firmware })
    }
}

/// Try until there is a value. Only what `attempt` returns as an error stops it early.
pub fn poll<T>(
    timeout: Duration,
    what: &'static str,
    mut attempt: impl FnMut() -> Result<Option<T>, Error>,
) -> Result<T, Error> {
    let deadline = Instant::now() + timeout;
    let mut backoff = Backoff::new_ms(POLL_MAX_MS);
    loop {
        if let Some(value) = attempt()? {
            return Ok(value);
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout(what));
        }
        backoff.snooze();
    }
}

/// Connect to the device at `path`, on its dashboard: an open app is quit.
pub fn connect<U: Usb>(usb: &mut U, path: &CStr) -> Result<Connected<U::Device>, Error> {
    let ledger = usb
        .list()?
        .into_iter()
        .find(|ledger| ledger.path.as_c_str() == path)
        .ok_or(Error::DeviceNotFound)?;
    let device = usb.open(&ledger)?;
    if open_app(&device)?.is_none() {
        return Connected::new(device);
    }
    quit_app(&device)?;
    drop(device);
    poll(
        QUIT_APP_TIMEOUT,
        "waiting for the device to quit its app",
        || {
            let Some(ledger) = find_again(usb.list()?, &ledger) else {
                return Ok(None);
            };
            // The device cannot be opened, or does not answer, while it changes.
            let device = match usb.open(&ledger) {
                Ok(device) if matches!(open_app(&device), Ok(None)) => device,
                _ => return Ok(None),
            };
            Connected::new(device).map(Some)
        },
    )
}

/// The device at the same path, or else the only one if it is of the same model.
fn find_again(ledgers: Vec<Ledger>, ledger: &Ledger) -> Option<Ledger> {
    if ledgers.contains(ledger) {
        return Some(ledger.clone());
    }
    let [other] = <[Ledger; 1]>::try_from(ledgers).ok()?;
    (other.model == ledger.model).then_some(other)
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            error::LedgerError,
            test_utils::{get_version, ledger, MockUsb},
            usb::{connect, find_again, poll},
            Model,
        },
    };
    use std::time::Duration;

    const APP: &[u8] = b"\x01\x07Bitcoin\x052.1.3";
    const DASHBOARD: &[u8] = b"\x01\x05BOLOS\x052.1.3";

    #[test]
    fn test_connect() {
        let mut usb = MockUsb::new(vec![ledger("a", Model::NanoX), ledger("b", Model::Flex)]);
        usb.on_exchange(|_, path, apdu| match (path, apdu[1]) {
            ("b", 0x01) if apdu[0] == 0xb0 => (DASHBOARD.to_vec(), 0x9000),
            ("b", 0x01) => (get_version(0x3330_0004, "1.5.0", "6.8.1"), 0x9000),
            _ => (vec![], 0x6f00),
        });
        let connected = connect(&mut usb, c"b").unwrap();
        assert_eq!(connected.firmware.version, "1.5.0");

        assert!(matches!(
            connect(&mut usb, c"c"),
            Err(Error::DeviceNotFound)
        ));
    }

    #[test]
    fn test_connect_quits_the_app() {
        let mut usb = MockUsb::new(vec![ledger("a", Model::NanoX)]);
        usb.on_exchange(|usb, path, apdu| match (path, apdu[0], apdu[1]) {
            ("a", 0xb0, 0x01) => (APP.to_vec(), 0x9000),
            ("a", 0xb0, 0xa7) => {
                *usb = vec![ledger("b", Model::NanoX)];
                (vec![], 0x9000)
            }
            ("b", 0xb0, 0x01) => (DASHBOARD.to_vec(), 0x9000),
            ("b", 0xe0, 0x01) => (get_version(0x3300_0004, "2.2.3", "2.30"), 0x9000),
            _ => (vec![], 0x6f00),
        });
        let connected = connect(&mut usb, c"a").unwrap();
        assert_eq!(connected.firmware.version, "2.2.3");
    }

    #[test]
    fn test_connect_locked() {
        let mut usb = MockUsb::new(vec![ledger("a", Model::NanoX)]);
        usb.on_exchange(|_, _, _| (vec![], 0x5515));
        assert!(matches!(
            connect(&mut usb, c"a"),
            Err(Error::Ledger(LedgerError::Locked))
        ));
    }

    #[test]
    fn test_find_again() {
        let a = ledger("a", Model::NanoX);
        let b = ledger("b", Model::NanoX);
        let flex = ledger("c", Model::Flex);
        assert_eq!(find_again(vec![b.clone(), a.clone()], &a), Some(a.clone()));
        assert_eq!(find_again(vec![b.clone()], &a), Some(b.clone()));
        assert_eq!(find_again(vec![flex.clone()], &a), None);
        assert_eq!(find_again(vec![b, flex], &a), None);
        assert_eq!(find_again(vec![], &a), None);
    }

    #[test]
    fn test_poll() {
        let mut attempts = 0;
        let value = poll(Duration::from_secs(10), "never", || {
            attempts += 1;
            Ok((attempts == 3).then_some(attempts))
        });
        assert_eq!(value.unwrap(), 3);
        assert!(matches!(
            poll::<()>(Duration::ZERO, "waiting", || Ok(None)),
            Err(Error::Timeout("waiting"))
        ));
        assert!(matches!(
            poll::<()>(Duration::from_secs(10), "waiting", || Err(
                Error::DeviceNotFound
            )),
            Err(Error::DeviceNotFound)
        ));
    }
}
