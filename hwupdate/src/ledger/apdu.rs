//! Commands sent to the device, and what it answers.

use crate::{
    error::Error,
    ledger::{error::LedgerError, reader::Reader},
};
use bwk_hwi::ledger::transport_hidapi::{errors::LedgerHIDError, TransportNativeHID};
use std::time::Duration;

/// How long the device can take to answer, unless it waits for the user.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(120);

// https://github.com/LedgerHQ/ledger-live/blob/4d1d7bb3462fd0c986ed587f0cf426afc96850c8/libs/ledgerjs/packages/errors/src/index.ts#L233
pub const SW_OK: u16 = 0x9000;
pub const SW_LOCKED: u16 = 0x5515;
pub const SW_USER_REFUSED: u16 = 0x5501;
pub const SW_CONDITIONS_NOT_SATISFIED: u16 = 0x6985;
pub const SW_NOT_ENOUGH_SPACE: u16 = 0x5102;
pub const SW_CLA_NOT_SUPPORTED: u16 = 0x6e00;
pub const SW_CLA_NOT_SUPPORTED_BOOTLOADER: u16 = 0x6e01;
pub const SW_INS_NOT_SUPPORTED: u16 = 0x6d00;
pub const SW_RECOVERY_MODE: u16 = 0x662f;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub data: Vec<u8>,
    pub status: u16,
}

impl Answer {
    /// The data, if the command succeeded.
    pub fn success(self) -> Result<Vec<u8>, Error> {
        match self.status {
            SW_OK => Ok(self.data),
            status => Err(status_error(status)),
        }
    }
}

/// What a status means whatever the command.
pub fn status_error(status: u16) -> Error {
    match status {
        SW_LOCKED => LedgerError::Locked.into(),
        SW_USER_REFUSED | SW_CONDITIONS_NOT_SATISFIED => Error::RefusedOnDevice,
        SW_NOT_ENOUGH_SPACE => LedgerError::NotEnoughSpace.into(),
        // The commands of the dashboard are unknown to the apps.
        SW_CLA_NOT_SUPPORTED | SW_INS_NOT_SUPPORTED => LedgerError::NotOnDashboard.into(),
        SW_RECOVERY_MODE => LedgerError::RecoveryMode.into(),
        status => LedgerError::Status(status).into(),
    }
}

pub trait Exchange {
    /// `None` waits forever, for the commands the user has to approve.
    fn exchange(&self, apdu: &[u8], timeout: Option<Duration>) -> Result<Answer, Error>;
}

impl Exchange for TransportNativeHID {
    fn exchange(&self, apdu: &[u8], timeout: Option<Duration>) -> Result<Answer, Error> {
        let answer = self.exchange_raw(apdu, timeout).map_err(hid_error)?;
        Ok(Answer {
            data: answer.data().to_vec(),
            status: answer.retcode(),
        })
    }
}

pub fn hid_error(error: LedgerHIDError) -> Error {
    match error {
        LedgerHIDError::DeviceNotFound => Error::DeviceNotFound,
        LedgerHIDError::Timeout => Error::Timeout("waiting for an answer of the device"),
        LedgerHIDError::Hid(error) => error.into(),
        error => Error::Device(error.to_string()),
    }
}

/// `data` has to fit in the length byte.
pub fn command(cla: u8, ins: u8, p1: u8, data: &[u8]) -> Vec<u8> {
    let length = u8::try_from(data.len()).expect("data over 255 bytes");
    let mut apdu = vec![cla, ins, p1, 0x00, length];
    apdu.extend_from_slice(data);
    apdu
}

/// The name of the open app, `None` on the dashboard or if the device cannot tell (in bootloader
/// mode or with an old firmware).
///
/// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/hw/getAppAndVersion.ts
pub fn open_app(device: &impl Exchange) -> Result<Option<String>, Error> {
    let answer = device.exchange(&command(0xb0, 0x01, 0x00, &[]), Some(ANSWER_TIMEOUT))?;
    if [
        SW_CLA_NOT_SUPPORTED,
        SW_CLA_NOT_SUPPORTED_BOOTLOADER,
        SW_INS_NOT_SUPPORTED,
    ]
    .contains(&answer.status)
    {
        return Ok(None);
    }
    let name = parse_app_name(&answer.success()?)?;
    // https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/hw/isDashboardName.ts
    Ok((!["BOLOS", "OLOS\0"].contains(&name.as_str())).then_some(name))
}

fn parse_app_name(data: &[u8]) -> Result<String, Error> {
    let mut reader = Reader::new(data);
    let format = reader.byte("app format")?;
    if format != 1 {
        return Err(LedgerError::InvalidAnswer(format!("unknown app format {format}")).into());
    }
    let name = reader.string("app name")?;
    reader.field("app version")?;
    Ok(name)
}

pub fn quit_app(device: &impl Exchange) -> Result<(), Error> {
    device
        .exchange(&command(0xb0, 0xa7, 0x00, &[]), Some(ANSWER_TIMEOUT))?
        .success()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            apdu::{command, open_app, quit_app, status_error},
            error::LedgerError,
            test_utils::MockDevice,
        },
    };

    fn app_answer(name: &[u8]) -> Vec<u8> {
        let mut data = vec![0x01, name.len() as u8];
        data.extend_from_slice(name);
        data.extend_from_slice(b"\x052.1.3\x01\x02");
        data
    }

    #[test]
    fn test_command() {
        assert_eq!(
            command(0xe0, 0x33, 0xff, &[]),
            [0xe0, 0x33, 0xff, 0x00, 0x00]
        );
        assert_eq!(
            command(0xe0, 0xd8, 0x00, b"ab"),
            [0xe0, 0xd8, 0x00, 0x00, 0x02, b'a', b'b']
        );
    }

    #[test]
    fn test_open_app() {
        for (data, status, expected) in [
            (app_answer(b"Bitcoin"), 0x9000, Some("Bitcoin")),
            (app_answer(b"BOLOS"), 0x9000, None),
            (app_answer(b"OLOS\0"), 0x9000, None),
            (vec![], 0x6e00, None),
            (vec![], 0x6e01, None),
            (vec![], 0x6d00, None),
        ] {
            let device = MockDevice::new(move |_| (data.clone(), status));
            assert_eq!(open_app(&device).unwrap().as_deref(), expected);
            assert_eq!(device.sent(), vec![vec![0xb0, 0x01, 0x00, 0x00, 0x00]]);
        }
    }

    #[test]
    fn test_open_app_invalid() {
        for data in [vec![], vec![0x02, 0x00], vec![0x01, 0x05, b'B']] {
            let device = MockDevice::new(move |_| (data.clone(), 0x9000));
            assert!(matches!(
                open_app(&device),
                Err(Error::Ledger(LedgerError::InvalidAnswer(_)))
            ));
        }
    }

    #[test]
    fn test_quit_app() {
        let device = MockDevice::new(|_| (vec![], 0x9000));
        quit_app(&device).unwrap();
        assert_eq!(device.sent(), vec![vec![0xb0, 0xa7, 0x00, 0x00, 0x00]]);
        let device = MockDevice::new(|_| (vec![], 0x5515));
        assert!(matches!(
            quit_app(&device),
            Err(Error::Ledger(LedgerError::Locked))
        ));
    }

    #[test]
    fn test_status_error() {
        assert!(matches!(status_error(0x5501), Error::RefusedOnDevice));
        assert!(matches!(status_error(0x6985), Error::RefusedOnDevice));
        for (status, message) in [
            (0x5102, "not enough space on the device"),
            (0x662f, "the device is in recovery mode"),
            (0x6f42, "the device answered the status 0x6f42"),
        ] {
            assert_eq!(status_error(status).to_string(), message);
        }
    }
}
