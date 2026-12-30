//! Ported from https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/hw/installLanguage.ts

use crate::{
    error::Error,
    ledger::apdu::{command, status_error, Exchange, ANSWER_TIMEOUT, SW_OK, SW_USER_REFUSED},
    update::{Confirmation, Event, Stage},
};
use bitcoin::hex::FromHex;
use std::str;

/// The language of the firmware: the others are packs to install.
pub const ENGLISH: u8 = 0;

/// The command of a pack that asks the user to accept it.
const START_INSTALL: [u8; 2] = [0xe0, 0x30];
const APDU_HEADER_SIZE: usize = 4;

/// The commands that install a language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanguagePack {
    apdus: Vec<Vec<u8>>,
}

impl LanguagePack {
    /// One command per line, in hex.
    pub fn parse(file: &[u8]) -> Result<Self, Error> {
        let invalid = |error: String| Error::InvalidFirmware(format!("language pack: {error}"));
        let apdus = str::from_utf8(file)
            .map_err(|error| invalid(error.to_string()))?
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| match Vec::from_hex(line) {
                Ok(apdu) if apdu.len() >= APDU_HEADER_SIZE => Ok(apdu),
                Ok(_) => Err(invalid(format!("the command '{line}' is too short"))),
                Err(error) => Err(invalid(error.to_string())),
            })
            .collect::<Result<Vec<_>, _>>()?;
        if apdus.is_empty() {
            return Err(invalid("no command".to_string()));
        }
        Ok(Self { apdus })
    }
}

/// The name of a language in Ledger's API, from its id on the device.
///
/// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/types-live/src/languages.ts
pub fn language_name(id: u8) -> Option<&'static str> {
    match id {
        ENGLISH => Some("english"),
        1 => Some("french"),
        2 => Some("spanish"),
        3 => Some("brazilian"),
        4 => Some("german"),
        5 => Some("russian"),
        6 => Some("turkish"),
        7 => Some("thai"),
        _ => None,
    }
}

/// Replaces the installed languages.
pub fn install(
    device: &impl Exchange,
    pack: &LanguagePack,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    uninstall_all(device)?;
    let total = pack.apdus.len() as u64;
    for (done, apdu) in (1..).zip(&pack.apdus) {
        let asks_user = apdu.starts_with(&START_INSTALL);
        if asks_user {
            on_event(Event::Confirm {
                reason: Confirmation::RestoreSettings,
                compare: None,
            });
        }
        device
            .exchange(apdu, (!asks_user).then_some(ANSWER_TIMEOUT))?
            .success()?;
        on_event(Event::Progress {
            stage: Stage::RestoringSettings,
            done,
            total,
        });
    }
    Ok(())
}

fn uninstall_all(device: &impl Exchange) -> Result<(), Error> {
    let answer = device.exchange(&command(0xe0, 0x33, 0xff, &[]), Some(ANSWER_TIMEOUT))?;
    match answer.status {
        // Ledger Live expects both.
        SW_OK | SW_USER_REFUSED => Ok(()),
        status => Err(status_error(status)),
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            language::{install, LanguagePack},
            test_utils::MockDevice,
        },
        update::{Confirmation, Event, Stage},
    };

    const PACK: &[u8] = b"e03001000400007840\r\ne0310100020102\n\ne032010000\n";

    #[test]
    fn test_parse_invalid_pack() {
        for file in [&b"e0zz"[..], b"e030", b"\xff", b"", b"\n\n"] {
            assert!(matches!(
                LanguagePack::parse(file),
                Err(Error::InvalidFirmware(_))
            ));
        }
    }

    #[test]
    fn test_install() {
        let device = MockDevice::new(|apdu| match apdu[1] {
            0x33 => (vec![], 0x5501),
            _ => (vec![], 0x9000),
        });
        let mut events = Vec::new();
        let pack = LanguagePack::parse(PACK).unwrap();
        install(&device, &pack, &mut |e| events.push(e)).unwrap();
        assert_eq!(
            device.sent(),
            vec![
                vec![0xe0, 0x33, 0xff, 0x00, 0x00],
                vec![0xe0, 0x30, 0x01, 0x00, 0x04, 0x00, 0x00, 0x78, 0x40],
                vec![0xe0, 0x31, 0x01, 0x00, 0x02, 0x01, 0x02],
                vec![0xe0, 0x32, 0x01, 0x00, 0x00],
            ]
        );
        assert_eq!(device.timeouts().iter().filter(|t| t.is_none()).count(), 1);
        let progress = |done| Event::Progress {
            stage: Stage::RestoringSettings,
            done,
            total: 3,
        };
        assert_eq!(
            events,
            vec![
                Event::Confirm {
                    reason: Confirmation::RestoreSettings,
                    compare: None
                },
                progress(1),
                progress(2),
                progress(3),
            ]
        );
    }

    #[test]
    fn test_install_errors() {
        let pack = LanguagePack::parse(PACK).unwrap();
        for (ins, status, message) in [
            (0x30, 0x5501, "refused on the device"),
            (0x31, 0x5102, "not enough space on the device"),
            (0x33, 0x6f42, "the device answered the status 0x6f42"),
        ] {
            let device = MockDevice::new(move |apdu| {
                let status = if apdu[1] == ins { status } else { 0x9000 };
                (vec![], status)
            });
            let error = install(&device, &pack, &mut |_| {}).unwrap_err();
            assert_eq!(error.to_string(), message);
        }
    }
}
