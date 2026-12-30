use crate::{
    error::Error,
    ledger::apdu::{command, Exchange},
    update::{Confirmation, Event},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitcoinApp {
    Mainnet,
    /// For all the test networks.
    Testnet,
}

impl BitcoinApp {
    pub fn name(&self) -> &'static str {
        match self {
            BitcoinApp::Mainnet => "Bitcoin",
            BitcoinApp::Testnet => "Bitcoin Test",
        }
    }
}

/// https://github.com/LedgerHQ/ledger-live/blob/5a0a1aa5dc183116839851b79bceb6704f1de4b9/libs/ledger-live-common/src/hw/openApp.ts
pub fn open(
    device: &impl Exchange,
    app: BitcoinApp,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    on_event(Event::Confirm {
        reason: Confirmation::OpenApp,
        compare: None,
    });
    device
        .exchange(&command(0xe0, 0xd8, 0x00, app.name().as_bytes()), None)?
        .success()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            apps::{open, BitcoinApp},
            test_utils::MockDevice,
        },
        update::{Confirmation, Event},
    };

    #[test]
    fn test_open() {
        let device = MockDevice::new(|_| (vec![], 0x9000));
        let mut events = Vec::new();
        open(&device, BitcoinApp::Testnet, &mut |e| events.push(e)).unwrap();
        assert_eq!(
            device.sent(),
            vec![b"\xe0\xd8\x00\x00\x0cBitcoin Test".to_vec()]
        );
        assert_eq!(
            events,
            vec![Event::Confirm {
                reason: Confirmation::OpenApp,
                compare: None
            }]
        );

        let device = MockDevice::new(|_| (vec![], 0x5501));
        assert!(matches!(
            open(&device, BitcoinApp::Mainnet, &mut |_| {}),
            Err(Error::RefusedOnDevice)
        ));
    }
}
