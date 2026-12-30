//! Simulated devices.

use crate::{
    error::Error,
    ledger::{
        apdu::{Answer, Exchange},
        api::{AppInfo, FinalFirmware, McuVersion, OsuFirmware},
        hsm::{Hsm, HsmEvent, Session},
        usb::Usb,
        Ledger, Model,
    },
};
use std::{cell::RefCell, ffi::CString, mem, rc::Rc, time::Duration};

type Handler = Box<dyn FnMut(&[u8]) -> (Vec<u8>, u16)>;

pub struct MockDevice {
    handler: RefCell<Handler>,
    sent: RefCell<Vec<Vec<u8>>>,
    timeouts: RefCell<Vec<Option<Duration>>>,
}

impl MockDevice {
    pub fn new(handler: impl FnMut(&[u8]) -> (Vec<u8>, u16) + 'static) -> Self {
        Self {
            handler: RefCell::new(Box::new(handler)),
            sent: RefCell::default(),
            timeouts: RefCell::default(),
        }
    }

    /// Of the commands received so far.
    pub fn timeouts(&self) -> Vec<Option<Duration>> {
        self.timeouts.borrow().clone()
    }

    /// The commands received so far.
    pub fn sent(&self) -> Vec<Vec<u8>> {
        self.sent.borrow().clone()
    }
}

impl Exchange for MockDevice {
    fn exchange(&self, apdu: &[u8], timeout: Option<Duration>) -> Result<Answer, Error> {
        self.timeouts.borrow_mut().push(timeout);
        self.sent.borrow_mut().push(apdu.to_vec());
        let (data, status) = (self.handler.borrow_mut())(apdu);
        Ok(Answer { data, status })
    }
}

/// Gets the connected devices, which it can change, the path of the device and the command.
type UsbHandler = Box<dyn FnMut(&mut Vec<Ledger>, &str, &[u8]) -> (Vec<u8>, u16)>;

struct UsbState {
    ledgers: Vec<Ledger>,
    handler: UsbHandler,
}

pub struct MockUsb {
    state: Rc<RefCell<UsbState>>,
}

impl MockUsb {
    pub fn new(ledgers: Vec<Ledger>) -> Self {
        let handler: UsbHandler = Box::new(|_, _, _| (vec![], 0x6f00));
        Self {
            state: Rc::new(RefCell::new(UsbState { ledgers, handler })),
        }
    }

    pub fn on_exchange(
        &mut self,
        handler: impl FnMut(&mut Vec<Ledger>, &str, &[u8]) -> (Vec<u8>, u16) + 'static,
    ) {
        self.state.borrow_mut().handler = Box::new(handler);
    }

    /// Changes the connected devices.
    pub fn plug(&self) -> impl Fn(Vec<Ledger>) {
        let state_cloned = self.state.clone();
        move |ledgers| state_cloned.borrow_mut().ledgers = ledgers
    }
}

pub struct MockUsbDevice {
    path: CString,
    state: Rc<RefCell<UsbState>>,
}

impl Usb for MockUsb {
    type Device = MockUsbDevice;

    fn list(&mut self) -> Result<Vec<Ledger>, Error> {
        Ok(self.state.borrow().ledgers.clone())
    }

    fn open(&mut self, ledger: &Ledger) -> Result<Self::Device, Error> {
        Ok(MockUsbDevice {
            path: ledger.path.clone(),
            state: self.state.clone(),
        })
    }
}

impl Exchange for MockUsbDevice {
    fn exchange(&self, apdu: &[u8], _timeout: Option<Duration>) -> Result<Answer, Error> {
        let UsbState { ledgers, handler } = &mut *self.state.borrow_mut();
        if !ledgers.iter().any(|ledger| ledger.path == self.path) {
            return Err(Error::DeviceNotFound);
        }
        let (data, status) = handler(ledgers, self.path.to_str().unwrap(), apdu);
        Ok(Answer { data, status })
    }
}

pub fn ledger(path: &str, model: Model) -> Ledger {
    Ledger {
        path: CString::new(path).unwrap(),
        model: Some(model),
    }
}

pub fn app_info(name: &str, version: &str) -> AppInfo {
    AppInfo {
        version_name: name.to_string(),
        version: version.to_string(),
        perso: "perso_11".to_string(),
        firmware: "fw".to_string(),
        firmware_key: "fw_key".to_string(),
        delete: Some("del".to_string()),
        delete_key: "del_key".to_string(),
        hash: "00ff".to_string(),
        bytes: None,
        application_type: None,
        parent_name: None,
    }
}

/// An app in the list of the device.
pub fn app_entry(name: &str, code_hash: u8, hash: u8) -> Vec<u8> {
    let mut entry = vec![(name.len() + 69) as u8, 0x01, 0x02, 0x0a, 0x00];
    entry.extend_from_slice(&[code_hash; 32]);
    entry.extend_from_slice(&[hash; 32]);
    entry.push(name.len() as u8);
    entry.extend_from_slice(name.as_bytes());
    entry
}

pub fn app_list(names: &[&str]) -> Vec<u8> {
    let mut list = vec![0x01];
    list.extend(names.iter().flat_map(|name| app_entry(name, 1, 1)));
    list
}

pub fn osu_firmware() -> OsuFirmware {
    OsuFirmware {
        perso: "perso_11".to_string(),
        firmware: "osu".to_string(),
        firmware_key: "osu_key".to_string(),
        hash: Some("abcd".to_string()),
        next_se_firmware_final_version: 1,
    }
}

pub fn final_firmware(version: &str, mcu_versions: Vec<i64>) -> FinalFirmware {
    FinalFirmware {
        id: 1,
        name: version.to_string(),
        perso: "perso_11".to_string(),
        notes: None,
        firmware: None,
        firmware_key: None,
        mcu_versions,
        bytes: None,
    }
}

pub fn mcu_version(id: i64, name: &str, from_bootloader_version: &str) -> McuVersion {
    McuVersion {
        id,
        name: name.to_string(),
        providers: vec![1],
        from_bootloader_version: from_bootloader_version.to_string(),
    }
}

pub fn get_bootloader_version(version: &str) -> Vec<u8> {
    let mut data = vec![0x05, 0x01, 0x00, 0x03, version.len() as u8];
    data.extend_from_slice(version.as_bytes());
    // No flags, then the firmware 2.2.3 of a Nano X.
    data.extend_from_slice(b"\x00\x052.2.3\x04\x33\x00\x00\x04");
    data
}

/// What a device that is set up and unlocked answers about its firmware.
pub fn get_version(target_id: u32, version: &str, mcu_version: &str) -> Vec<u8> {
    let mut data = target_id.to_be_bytes().to_vec();
    for field in [
        version.as_bytes(),
        &[0xe6, 0x00, 0x00, 0x00],
        mcu_version.as_bytes(),
    ] {
        data.push(field.len() as u8);
        data.extend_from_slice(field);
    }
    data
}

type HsmHandler =
    dyn Fn(&dyn Exchange, Session, &mut dyn FnMut(HsmEvent)) -> Result<Option<String>, Error>;

pub struct MockHsm {
    handler: Box<HsmHandler>,
}

impl MockHsm {
    pub fn new(
        handler: impl Fn(&dyn Exchange, Session, &mut dyn FnMut(HsmEvent)) -> Result<Option<String>, Error>
            + 'static,
    ) -> Self {
        Self {
            handler: Box::new(handler),
        }
    }
}

impl Hsm for MockHsm {
    fn run(
        &self,
        device: &dyn Exchange,
        session: Session,
        on_event: &mut dyn FnMut(HsmEvent),
    ) -> Result<Option<String>, Error> {
        (self.handler)(device, session, on_event)
    }
}

/// A picture for the lock screen, in the format of the device.
pub fn picture(model: Model) -> Vec<u8> {
    let (width, height, format, size): (u16, u16, u8, u32) = match model {
        Model::Stax => (400, 672, 0x20, 134_400),
        Model::Flex => (480, 600, 0x20, 144_000),
        Model::NanoGen5 => (300, 400, 0x00, 15_000),
        model => panic!("{model:?} has no lock screen"),
    };
    let mut picture = width.to_le_bytes().to_vec();
    picture.extend_from_slice(&height.to_le_bytes());
    picture.push(format);
    picture.extend_from_slice(&size.to_le_bytes()[..3]);
    picture.extend((0..size).map(|i| (i % 251) as u8));
    picture
}

pub struct MockScreen {
    pub picture: Vec<u8>,
    loading: Vec<u8>,
    /// The instruction that the user refuses.
    pub refused: Option<u8>,
}

impl MockScreen {
    pub fn new(picture: Vec<u8>) -> Self {
        Self {
            picture,
            loading: vec![],
            refused: None,
        }
    }

    pub fn answer(&mut self, apdu: &[u8]) -> (Vec<u8>, u16) {
        let data = &apdu[5..];
        let number = || u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
        let picture = &self.picture;
        let answer = match apdu[1] {
            ins if self.refused == Some(ins) => return (vec![], 0x5501),
            0x66 if picture.is_empty() => return (vec![], 0x662e),
            // Not the actual hash.
            0x66 => vec![picture.len() as u8, picture[picture.len() / 2]],
            0x64 => (picture.len() as u32).to_be_bytes().to_vec(),
            0x65 => picture[number()..][..usize::from(data[4])].to_vec(),
            0x60 => {
                self.loading = vec![0; number()];
                vec![]
            }
            0x61 => {
                self.loading[number()..][..data.len() - 4].copy_from_slice(&data[4..]);
                vec![]
            }
            0x62 => {
                self.picture = mem::take(&mut self.loading);
                vec![]
            }
            _ => return (vec![], 0x6d00),
        };
        (answer, 0x9000)
    }
}
