use crate::{error::CliError, output::describe};
use bwk_hwupdate::device::Device;

/// Without an `id`, take the only device.
///
/// A candidate is never taken without its `id`: opening its port could disturb something else.
pub fn select(
    devices: Vec<Device>,
    id: Option<&str>,
    what: &'static str,
) -> Result<Device, CliError> {
    if let Some(id) = id {
        return devices
            .into_iter()
            .find(|device| device.id() == id)
            .ok_or_else(|| CliError::UnknownId {
                what,
                id: id.to_string(),
            });
    }
    let listed = describe_all(&devices);
    let (candidates, mut known): (Vec<_>, Vec<_>) =
        devices.into_iter().partition(Device::is_candidate);
    match (known.pop(), known.is_empty(), candidates.is_empty()) {
        (Some(device), true, _) => Ok(device),
        (Some(_), false, _) => Err(CliError::Several(listed)),
        (None, _, true) => Err(CliError::NotFound(what)),
        (None, _, false) => Err(CliError::OnlyCandidates(listed)),
    }
}

/// Like [`select`], among the devices that `pick` takes: the others are ignored.
pub fn select_vendor<T>(
    mut devices: Vec<Device>,
    id: Option<&str>,
    what: &'static str,
    pick: impl Fn(&Device) -> Option<T>,
) -> Result<T, CliError> {
    devices.retain(|device| pick(device).is_some());
    pick(&select(devices, id, what)?).ok_or(CliError::NotFound(what))
}

fn describe_all(devices: &[Device]) -> String {
    let lines: Vec<_> = devices
        .iter()
        .map(|device| format!("  {}", describe(device)))
        .collect();
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use crate::{
        error::CliError,
        select::{select, select_vendor},
    };
    use bwk_hwupdate::{
        coldcard::Coldcard,
        device::Device,
        jade::Jade,
        ledger::{Ledger, Model},
    };

    fn ledger() -> Device {
        Device::Ledger(Ledger {
            path: c"/dev/hidraw1".to_owned(),
            model: Some(Model::NanoX),
        })
    }

    fn coldcard() -> Device {
        Device::Coldcard(Coldcard {
            path: c"/dev/hidraw2".to_owned(),
            serial_number: None,
        })
    }

    fn jade(port: &str) -> Device {
        Device::Jade(Jade {
            port: port.to_string(),
        })
    }

    #[test]
    fn test_only_device() {
        for devices in [
            vec![ledger()],
            vec![ledger(), jade("COM3")],
            vec![jade("COM3"), ledger(), jade("COM4")],
        ] {
            assert_eq!(select(devices, None, "device").unwrap(), ledger());
        }
    }

    #[test]
    fn test_not_found() {
        let error = select(vec![], None, "Ledger").unwrap_err();
        assert_eq!(
            error.to_string(),
            "no Ledger found: connect it and unlock it, `hwupdate list` has to show it"
        );
    }

    #[test]
    fn test_several() {
        let devices = vec![ledger(), coldcard(), jade("COM3")];
        let error = select(devices, None, "device").unwrap_err();
        assert_eq!(
            error.to_string(),
            "several devices are connected, choose one with --device:\n  \
             ledger /dev/hidraw1 (Ledger Nano X)\n  \
             coldcard /dev/hidraw2\n  \
             jade COM3, maybe: other devices use the same USB ids"
        );
    }

    #[test]
    fn test_candidates_are_never_taken_without_their_id() {
        for ports in [&["COM3"][..], &["COM3", "COM4"]] {
            let devices = ports.iter().map(|port| jade(port)).collect();
            let error = select(devices, None, "device").unwrap_err();
            assert!(matches!(
                error,
                CliError::OnlyCandidates(listed)
                    if ports.iter().all(|port| listed.contains(&format!("jade {port}")))
            ));
        }
        let devices = vec![ledger(), jade("COM3"), jade("COM4")];
        assert_eq!(
            select(devices, Some("COM4"), "device").unwrap(),
            jade("COM4")
        );
    }

    #[test]
    fn test_by_id() {
        let devices = || vec![ledger(), coldcard()];
        assert_eq!(
            select(devices(), Some("/dev/hidraw2"), "device").unwrap(),
            coldcard()
        );
        // Even if there is only one device.
        for devices in [devices(), vec![ledger()], vec![]] {
            let error = select(devices, Some("/dev/hidraw3"), "device").unwrap_err();
            assert_eq!(
                error.to_string(),
                "no device has the id '/dev/hidraw3', `hwupdate list` shows the ids"
            );
        }
    }

    #[test]
    fn test_select_vendor() {
        let select_ledger = |devices, id| {
            select_vendor(devices, id, "Ledger", |device| match device {
                Device::Ledger(ledger) => Some(Device::Ledger(ledger.clone())),
                _ => None,
            })
        };
        let devices = || vec![coldcard(), ledger(), jade("COM3")];
        for id in [None, Some("/dev/hidraw1")] {
            assert_eq!(select_ledger(devices(), id).unwrap(), ledger());
        }
        for id in ["/dev/hidraw2", "COM3"] {
            assert!(matches!(
                select_ledger(devices(), Some(id)),
                Err(CliError::UnknownId { what: "Ledger", .. })
            ));
        }
        assert!(matches!(
            select_ledger(vec![coldcard(), jade("COM3")], None),
            Err(CliError::NotFound("Ledger"))
        ));
    }
}
