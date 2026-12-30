//! Finding the device again: it gets another path each time it restarts, quits or opens an app,
//! and nothing tells apart two devices of the same model.

use crate::{
    error::Error,
    ledger::{
        apdu::{hid_error, open_app, quit_app, Exchange},
        error::LedgerError,
        firmware_info::FirmwareInfo,
        Ledger, Model,
    },
    update::{Event, Mode},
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
/// For each restart: the device can take several minutes, and may wait for the user to unlock it.
const RESTART_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 600 });
/// The device may also restart by itself, or not: `potentialAutoFlash` in Ledger Live.
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 20 });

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
    pub ledger: Ledger,
    pub device: D,
    pub firmware: FirmwareInfo,
}

impl<D: Exchange> Connected<D> {
    pub fn new(ledger: Ledger, device: D) -> Result<Self, Error> {
        let firmware = FirmwareInfo::read(&device)?;
        Ok(Self {
            ledger,
            device,
            firmware,
        })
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
        return Connected::new(ledger, device);
    }
    quit_app(&device)?;
    drop(device);
    poll(
        QUIT_APP_TIMEOUT,
        "waiting for the device to quit its app",
        || {
            // The device cannot be listed or opened, or does not answer, while it changes.
            let Some(ledger) = usb.list().ok().and_then(|all| find_again(all, &ledger)) else {
                return Ok(None);
            };
            let device = match usb.open(&ledger) {
                Ok(device) if matches!(open_app(&device), Ok(None)) => device,
                _ => return Ok(None),
            };
            Connected::new(ledger, device).map(Some)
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

/// Like [`connect`], for what restarts the device. The others have to be disconnected: the device
/// could be taken for one of them once restarted.
pub fn connect_alone<U: Usb>(usb: &mut U, path: &CStr) -> Result<Connected<U::Device>, Error> {
    if usb.list()?.len() > 1 {
        return Err(LedgerError::SeveralDevices.into());
    }
    connect(usb, path)
}

/// Like [`connect_alone`], for a device in bootloader mode: it is only asked for its info.
pub fn connect_bootloader<U: Usb>(usb: &mut U, path: &CStr) -> Result<Connected<U::Device>, Error> {
    let connected = connect_only(usb, None)?;
    if connected.ledger.path.as_c_str() != path {
        return Err(Error::DeviceNotFound);
    }
    match connected.firmware.mode {
        Mode::Bootloader => Ok(connected),
        _ => Err(Error::Unsupported(
            "only a device in bootloader mode can be repaired".to_string(),
        )),
    }
}

/// Wait until the device leaves its path, or until it is clear that it does not restart.
pub fn wait_for_disconnect(usb: &mut impl Usb, path: &CStr) -> Result<(), Error> {
    let disconnected = poll(
        DISCONNECT_TIMEOUT,
        "waiting for the device to restart",
        || {
            let ledgers = usb.list().unwrap_or_else(|error| {
                log::debug!("cannot list the devices: {error}");
                Vec::new()
            });
            let connected = ledgers.iter().any(|ledger| ledger.path.as_c_str() == path);
            Ok((!connected).then_some(()))
        },
    );
    match disconnected {
        Err(Error::Timeout(_)) => {
            log::debug!("the device did not restart");
            Ok(())
        }
        result => result,
    }
}

/// Wait for the device to restart in a state that `accept` recognizes.
///
/// Nothing is sent but the request of its info, and only if a single Ledger is connected. A
/// device of another model is never returned.
pub fn wait_for_restart<U: Usb>(
    usb: &mut U,
    model: Option<Model>,
    accept: impl Fn(&FirmwareInfo) -> bool,
    on_event: &mut dyn FnMut(Event),
) -> Result<Connected<U::Device>, Error> {
    let mut told = None;
    poll(RESTART_TIMEOUT, "waiting for the device to restart", || {
        let request = match connect_only(usb, model) {
            Ok(connected) if accept(&connected.firmware) => return Ok(Some(connected)),
            Ok(_) => return Ok(None),
            Err(Error::Ledger(LedgerError::Locked)) => Event::Unlock,
            Err(Error::Ledger(
                error @ (LedgerError::SeveralDevices | LedgerError::AnotherDevice),
            )) => Event::Warning(error.to_string()),
            // It does not answer until it has restarted.
            Err(error) => {
                log::debug!("the device is not ready: {error}");
                return Ok(None);
            }
        };
        if told.as_ref() != Some(&request) {
            on_event(request.clone());
            told = Some(request);
        }
        Ok(None)
    })
}

fn connect_only<U: Usb>(usb: &mut U, model: Option<Model>) -> Result<Connected<U::Device>, Error> {
    let mut ledgers = usb.list()?;
    let ledger = ledgers.pop().ok_or(Error::DeviceNotFound)?;
    if !ledgers.is_empty() {
        return Err(LedgerError::SeveralDevices.into());
    }
    let device = usb.open(&ledger)?;
    let connected = Connected::new(ledger, device)?;
    match (model, connected.firmware.model) {
        (Some(expected), Some(model)) if model != expected => {
            Err(LedgerError::AnotherDevice.into())
        }
        _ => Ok(connected),
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            error::LedgerError,
            test_utils::{get_bootloader_version, get_version, ledger, MockUsb},
            usb::{
                connect, connect_alone, connect_bootloader, find_again, poll, wait_for_disconnect,
                wait_for_restart,
            },
            Model,
        },
        update::Event,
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
        assert_eq!(connected.ledger, ledger("b", Model::NanoX));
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
    fn test_connect_alone() {
        let mut usb = MockUsb::new(vec![ledger("a", Model::NanoX), ledger("b", Model::Flex)]);
        usb.on_exchange(|_, _, _| panic!("nothing has to be sent"));
        assert!(matches!(
            connect_alone(&mut usb, c"a"),
            Err(Error::Ledger(LedgerError::SeveralDevices))
        ));
    }

    #[test]
    fn test_connect_bootloader() {
        let mut usb = MockUsb::new(vec![ledger("a", Model::NanoX)]);
        usb.on_exchange(|_, _, _| (get_bootloader_version("1.16"), 0x9000));
        let connected = connect_bootloader(&mut usb, c"a").unwrap();
        assert_eq!(connected.firmware.version, "1.16");
        assert!(matches!(
            connect_bootloader(&mut usb, c"b"),
            Err(Error::DeviceNotFound)
        ));

        usb.on_exchange(|_, _, _| (get_version(0x3300_0004, "2.2.3", "2.30"), 0x9000));
        assert!(matches!(
            connect_bootloader(&mut usb, c"a"),
            Err(Error::Unsupported(_))
        ));

        usb.plug()(vec![ledger("a", Model::NanoX), ledger("b", Model::Flex)]);
        assert!(matches!(
            connect_bootloader(&mut usb, c"a"),
            Err(Error::Ledger(LedgerError::SeveralDevices))
        ));
    }

    #[test]
    fn test_wait_for_disconnect() {
        let mut usb = MockUsb::new(vec![ledger("b", Model::NanoX)]);
        wait_for_disconnect(&mut usb, c"a").unwrap();
        // It does not restart.
        wait_for_disconnect(&mut usb, c"b").unwrap();
    }

    #[test]
    fn test_wait_until_unlocked() {
        let mut usb = MockUsb::new(vec![ledger("a", Model::NanoX)]);
        let mut attempts = 0;
        usb.on_exchange(move |_, _, _| {
            attempts += 1;
            match attempts {
                1..=3 => (vec![], 0x5515),
                _ => (get_version(0x3300_0004, "2.2.3", "2.30"), 0x9000),
            }
        });
        let mut events = Vec::new();
        let connected = wait_for_restart(&mut usb, Some(Model::NanoX), |_| true, &mut |e| {
            events.push(e)
        });
        assert_eq!(connected.unwrap().firmware.version, "2.2.3");
        assert_eq!(events, vec![Event::Unlock]);
    }

    #[test]
    fn test_wait_never_takes_another_device() {
        let mut several = MockUsb::new(vec![ledger("a", Model::NanoX), ledger("b", Model::NanoX)]);
        several.on_exchange(|_, _, _| panic!("nothing has to be sent"));
        let mut other = MockUsb::new(vec![ledger("a", Model::Flex)]);
        other.on_exchange(|_, _, _| (get_version(0x3330_0004, "1.5.0", "6.8.1"), 0x9000));
        for (mut usb, message) in [
            (
                several,
                "several Ledgers are connected, only connect the one to update",
            ),
            (
                other,
                "another Ledger is connected, connect the one that is being updated",
            ),
        ] {
            let mut events = Vec::new();
            let result = wait_for_restart(&mut usb, Some(Model::NanoX), |_| true, &mut |e| {
                events.push(e)
            });
            assert!(matches!(result, Err(Error::Timeout(_))));
            assert_eq!(events, vec![Event::Warning(message.to_string())]);
        }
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
