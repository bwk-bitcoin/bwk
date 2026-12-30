//! The picture of the lock screen, on the devices with a large screen.
//!
//! It is kept in the format of the device:
//! - the width then the height, on 2 bytes each, little endian,
//! - the number of bits per pixel in the high 4 bits of a byte, 0 for 1 and 2 for 4, then whether
//!   the pixels are compressed in the low 4 bits,
//! - the length of the pixels on 3 bytes, little endian, and the pixels.
//!
//! Ported from `customLockScreenFetch.ts` and `customLockScreenLoad.ts` in
//! https://github.com/LedgerHQ/ledger-live/tree/develop/libs/ledger-live-common/src/hw

use crate::{
    error::Error,
    ledger::{
        apdu::{command, Exchange, ANSWER_TIMEOUT},
        error::LedgerError,
        Model,
    },
    update::{Confirmation, Event, Stage},
};
use bitcoin::hex::DisplayHex;

/// The biggest answer of the device is 240 bytes with the status.
const FETCH_CHUNK_SIZE: u32 = 238;
/// The biggest command has 255 bytes of data, with the offset of the chunk.
const LOAD_CHUNK_SIZE: usize = 251;
const HEADER_SIZE: usize = 8;

const SW_NO_PICTURE: u16 = 0x662e;
/// Of the firmwares without a custom lock screen.
const SW_UNKNOWN_COMMAND: u16 = 0x6d02;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    pub bytes: Vec<u8>,
    /// As the device computes it.
    pub hash: String,
}

struct Screen {
    width: u16,
    height: u16,
    bits_per_pixel: u8,
}

impl Screen {
    /// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/device-core/src/customLockScreen/screenSpecs.ts
    fn of(model: Model) -> Option<Self> {
        let (width, height, bits_per_pixel) = match model {
            Model::Stax => (400, 672, 4),
            Model::Flex => (480, 600, 4),
            Model::NanoGen5 => (300, 400, 1),
            Model::NanoS | Model::NanoSPlus | Model::NanoX => return None,
        };
        Some(Self {
            width,
            height,
            bits_per_pixel,
        })
    }

    fn pixels_size(&self) -> usize {
        let pixels = usize::from(self.width) * usize::from(self.height);
        (pixels * usize::from(self.bits_per_pixel)).div_ceil(8)
    }
}

pub fn has_custom_lock_screen(model: Model) -> bool {
    Screen::of(model).is_some()
}

/// Before a picture is saved or loaded.
pub fn check(picture: &[u8], model: Model) -> Result<(), Error> {
    let invalid = |error: String| {
        Err(LedgerError::InvalidAnswer(format!("picture of the lock screen: {error}")).into())
    };
    let Some(screen) = Screen::of(model) else {
        return invalid(format!("the {} has none", model.name()));
    };
    let Some((header, pixels)) = picture.split_first_chunk::<HEADER_SIZE>() else {
        return invalid(format!("{} bytes only", picture.len()));
    };
    let width = u16::from_le_bytes([header[0], header[1]]);
    let height = u16::from_le_bytes([header[2], header[3]]);
    if (width, height) != (screen.width, screen.height) {
        return invalid(format!("{width}x{height} on a {}", model.name()));
    }
    let bits_per_pixel = header[4] >> 4;
    if bits_per_pixel != if screen.bits_per_pixel == 1 { 0 } else { 2 } {
        return invalid(format!("unknown number of bits per pixel {bits_per_pixel}"));
    }
    let length = u32::from_le_bytes([header[5], header[6], header[7], 0]) as usize;
    if length != pixels.len() {
        return invalid(format!("{} bytes instead of {length}", pixels.len()));
    }
    match header[4] & 0x0f {
        0 if length != screen.pixels_size() => invalid(format!("{length} bytes of pixels")),
        0 | 1 => Ok(()),
        compression => invalid(format!("unknown compression {compression}")),
    }
}

/// `None` if there is no picture.
pub fn fetch_hash(device: &impl Exchange) -> Result<Option<String>, Error> {
    let answer = device.exchange(&command(0xe0, 0x66, 0x00, &[]), Some(ANSWER_TIMEOUT))?;
    if [SW_NO_PICTURE, SW_UNKNOWN_COMMAND].contains(&answer.status) {
        return Ok(None);
    }
    let hash = answer.success()?;
    Ok((!hash.is_empty()).then(|| hash.to_lower_hex_string()))
}

/// 0 if there is no picture. The device does not ask the user.
pub fn fetch_size(device: &impl Exchange) -> Result<u32, Error> {
    let answer = device.exchange(&command(0xe0, 0x64, 0x00, &[]), Some(ANSWER_TIMEOUT))?;
    if [SW_NO_PICTURE, SW_UNKNOWN_COMMAND].contains(&answer.status) {
        return Ok(0);
    }
    let size = answer.success()?;
    let size = size
        .first_chunk()
        .ok_or_else(|| LedgerError::InvalidAnswer("size of the picture".to_string()))?;
    Ok(u32::from_be_bytes(*size))
}

/// `None` if there is no picture. The user has to accept.
pub fn fetch(
    device: &impl Exchange,
    on_event: &mut dyn FnMut(Event),
) -> Result<Option<Picture>, Error> {
    let Some(hash) = fetch_hash(device)? else {
        return Ok(None);
    };
    let total = fetch_size(device)?;
    on_event(Event::Confirm {
        reason: Confirmation::BackupSettings,
        compare: None,
    });
    let mut bytes = Vec::new();
    let mut offset = 0;
    while offset < total {
        let size = FETCH_CHUNK_SIZE.min(total - offset);
        let mut data = offset.to_be_bytes().to_vec();
        data.push(size as u8);
        // The device asks the user on the first chunk.
        let timeout = (offset > 0).then_some(ANSWER_TIMEOUT);
        let chunk = device
            .exchange(&command(0xe0, 0x65, 0x00, &data), timeout)?
            .success()?;
        if chunk.len() != size as usize {
            return Err(LedgerError::InvalidAnswer(format!(
                "{} bytes of the picture instead of {size}",
                chunk.len()
            ))
            .into());
        }
        bytes.extend_from_slice(&chunk);
        offset += size;
        on_event(Event::Progress {
            stage: Stage::BackingUpSettings,
            done: offset.into(),
            total: total.into(),
        });
    }
    Ok(Some(Picture { bytes, hash }))
}

/// The user has to accept, then to confirm the picture.
pub fn load(
    device: &impl Exchange,
    picture: &Picture,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    let bytes = &picture.bytes;
    let total = u32::try_from(bytes.len())
        .map_err(|_| LedgerError::InvalidAnswer("the picture is too big".to_string()))?;
    let confirm = Event::Confirm {
        reason: Confirmation::RestoreSettings,
        compare: None,
    };

    on_event(confirm.clone());
    device
        .exchange(&command(0xe0, 0x60, 0x00, &total.to_be_bytes()), None)?
        .success()?;

    let mut offset: u32 = 0;
    for chunk in bytes.chunks(LOAD_CHUNK_SIZE) {
        let mut data = offset.to_be_bytes().to_vec();
        data.extend_from_slice(chunk);
        device
            .exchange(&command(0xe0, 0x61, 0x00, &data), Some(ANSWER_TIMEOUT))?
            .success()?;
        offset += chunk.len() as u32;
        on_event(Event::Progress {
            stage: Stage::RestoringSettings,
            done: offset.into(),
            total: total.into(),
        });
    }

    on_event(confirm);
    device
        .exchange(&command(0xe0, 0x62, 0x00, &[]), None)?
        .success()?;
    match fetch_hash(device) {
        Ok(Some(hash)) if hash == picture.hash => {}
        hash => log::warn!(
            "the hash of the picture is {hash:?} instead of {}",
            picture.hash
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            error::LedgerError,
            lock_screen::{check, fetch, fetch_size, load, Picture},
            test_utils::{picture, MockDevice, MockScreen},
            Model,
        },
        update::{Confirmation, Event, Stage},
    };
    use std::{cell::RefCell, rc::Rc};

    fn screen_device(screen: &Rc<RefCell<MockScreen>>) -> MockDevice {
        let screen_cloned = screen.clone();
        MockDevice::new(move |apdu| screen_cloned.borrow_mut().answer(apdu))
    }

    #[test]
    fn test_check() {
        for model in [Model::Stax, Model::Flex, Model::NanoGen5] {
            check(&picture(model), model).unwrap();
        }
        let stax = picture(Model::Stax);
        let with = |i: usize, byte| {
            let mut picture = stax.clone();
            picture[i] = byte;
            picture
        };
        for (bytes, model) in [
            (stax.clone(), Model::Flex),
            (stax.clone(), Model::NanoX),
            (stax[..stax.len() - 1].to_vec(), Model::Stax),
            (stax[..4].to_vec(), Model::Stax),
            // The bits per pixel, then the compression.
            (with(4, 0x10), Model::Stax),
            (with(4, 0x25), Model::Stax),
            // Not compressed, with too few pixels.
            ([&stax[..5], &[3, 0, 0, 1, 2, 3]].concat(), Model::Stax),
        ] {
            assert!(check(&bytes, model).is_err());
        }
        // The size of the compressed pixels is not known.
        let compressed = [&stax[..4], &[0x21, 3, 0, 0, 1, 2, 3]].concat();
        check(&compressed, Model::Stax).unwrap();
    }

    #[test]
    fn test_fetch_and_load() {
        let bytes = picture(Model::Stax);
        let screen = Rc::new(RefCell::new(MockScreen::new(bytes.clone())));
        let device = screen_device(&screen);
        let mut events = Vec::new();
        let fetched = fetch(&device, &mut |e| events.push(e)).unwrap().unwrap();
        assert_eq!(fetched.bytes, bytes);
        let total = bytes.len() as u64;
        assert_eq!(
            events.last(),
            Some(&Event::Progress {
                stage: Stage::BackingUpSettings,
                done: total,
                total
            })
        );
        assert_eq!(
            device.sent()[2],
            [0xe0, 0x65, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0xee]
        );

        screen.borrow_mut().picture.clear();
        let device = screen_device(&screen);
        assert_eq!(fetch(&device, &mut |_| {}).unwrap(), None);

        let device = screen_device(&screen);
        let mut events = Vec::new();
        load(&device, &fetched, &mut |e| events.push(e)).unwrap();
        assert_eq!(screen.borrow().picture, bytes);
        let confirm = Event::Confirm {
            reason: Confirmation::RestoreSettings,
            compare: None,
        };
        assert_eq!(events.first(), Some(&confirm));
        assert_eq!(events.last(), Some(&confirm));
        let sent = device.sent();
        assert_eq!(
            sent[1][..9],
            [0xe0, 0x61, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            sent.iter().filter(|apdu| apdu[1] == 0x61).count(),
            bytes.len().div_ceil(251)
        );
        // To accept, and to confirm.
        assert_eq!(device.timeouts().iter().filter(|t| t.is_none()).count(), 2);
    }

    #[test]
    fn test_refused() {
        let bytes = picture(Model::Stax);
        for refused in [0x60, 0x62, 0x65] {
            let mut screen = MockScreen::new(bytes.clone());
            screen.refused = Some(refused);
            let device = screen_device(&Rc::new(RefCell::new(screen)));
            let picture = Picture {
                bytes: bytes.clone(),
                hash: "00".to_string(),
            };
            let result = match refused {
                0x65 => fetch(&device, &mut |_| {}).map(|_| ()),
                _ => load(&device, &picture, &mut |_| {}),
            };
            assert!(matches!(result, Err(Error::RefusedOnDevice)));
        }
    }

    #[test]
    fn test_fetch_errors() {
        let error = |status| {
            let device = MockDevice::new(move |_| (vec![], status));
            fetch(&device, &mut |_| {}).unwrap_err()
        };
        assert!(matches!(error(0x5515), Error::Ledger(LedgerError::Locked)));
        assert!(matches!(
            error(0x662f),
            Error::Ledger(LedgerError::RecoveryMode)
        ));

        // The firmware has no custom lock screen.
        let device = MockDevice::new(|_| (vec![], 0x6d02));
        assert_eq!(fetch(&device, &mut |_| {}).unwrap(), None);
        assert_eq!(fetch_size(&device).unwrap(), 0);
    }
}
