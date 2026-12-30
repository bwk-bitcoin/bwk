use crate::{
    error::Error,
    ledger::{
        apdu::Exchange,
        error::LedgerError,
        hsm::{Hsm, HsmEvent, Session},
    },
    update::{Confirmation, Event},
};

const GENUINE: &str = "0000";

/// `perso` comes from the firmware the device runs.
///
/// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/hw/genuineCheck.ts
pub fn check(
    device: &impl Exchange,
    hsm: &impl Hsm,
    target_id: u32,
    perso: &str,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    let session = Session::Genuine { target_id, perso };
    let result = hsm.run(device, session, &mut |event| {
        if event == HsmEvent::PermissionRequested {
            on_event(Event::Confirm {
                reason: Confirmation::VendorAccess,
                compare: None,
            });
        }
    })?;
    match result {
        Some(result) if result == GENUINE => Ok(()),
        result => Err(LedgerError::NotGenuine(result.unwrap_or_default()).into()),
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            error::LedgerError,
            genuine::check,
            hsm::HsmEvent,
            test_utils::{MockDevice, MockHsm},
        },
        update::{Confirmation, Event},
    };

    #[test]
    fn test_check() {
        let device = MockDevice::new(|_| (vec![], 0x9000));
        let hsm = MockHsm::new(|_, _, on_event| {
            on_event(HsmEvent::PermissionRequested);
            Ok(Some("0000".to_string()))
        });
        let mut events = Vec::new();
        check(&device, &hsm, 1, "perso_11", &mut |e| events.push(e)).unwrap();
        assert_eq!(
            events,
            vec![Event::Confirm {
                reason: Confirmation::VendorAccess,
                compare: None
            }]
        );
    }

    #[test]
    fn test_not_genuine() {
        let device = MockDevice::new(|_| (vec![], 0x9000));
        for (result, expected) in [(Some("0001".to_string()), "0001"), (None, "")] {
            let hsm = MockHsm::new(move |_, _, _| Ok(result.clone()));
            assert!(matches!(
                check(&device, &hsm, 1, "perso_11", &mut |_| {}),
                Err(Error::Ledger(LedgerError::NotGenuine(result))) if result == expected
            ));
        }
    }
}
