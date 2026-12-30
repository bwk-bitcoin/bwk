use bwk_hwupdate::{
    device::Device,
    ledger::InstalledApp,
    update::{DeviceInfo, Mode, Outcome, UpdateCheck},
};

pub fn describe(device: &Device) -> String {
    let mut line = format!("{} {}", device.kind(), device.id());
    if let Some(model) = device.model() {
        line.push_str(&format!(" ({model})"));
    }
    if device.mode() == Some(Mode::Bootloader) {
        line.push_str(", in bootloader mode");
    }
    if device.is_candidate() {
        line.push_str(", maybe: other devices use the same USB ids");
    }
    line
}

/// What the device does not tell is left out.
pub fn describe_info(info: &DeviceInfo) -> String {
    let mode = match info.mode {
        Mode::Normal => "normal",
        Mode::Bootloader => "bootloader",
        Mode::Updater => "in the middle of an update",
    };
    let fields = [
        ("Model", Some(info.model.as_str())),
        ("Mode", Some(mode)),
        ("Firmware", info.version.as_deref()),
        ("Bootloader", info.bootloader_version.as_deref()),
        ("Set up", info.initialized.map(yes_or_no)),
        ("Locked", info.locked.map(yes_or_no)),
    ];
    lines(&fields)
}

pub fn describe_check(check: &UpdateCheck) -> String {
    let fields = [
        ("Installed", Some(known(check.installed.as_deref()))),
        ("Latest", Some(check.latest.as_str())),
        (
            "Update available",
            Some(check.update_available.map_or("unknown", yes_or_no)),
        ),
        ("Hash", check.hash.as_deref()),
        ("Release notes", check.release_notes.as_deref()),
    ];
    lines(&fields)
}

pub fn describe_outcome(outcome: &Outcome) -> String {
    match outcome {
        Outcome::AlreadyUpToDate { version } => format!("Already up to date: {version}."),
        Outcome::Updated { version } => format!("Updated to {version}."),
        Outcome::Unverified { version } => format!(
            "The device took the update to {version}, but did not come back to tell the version \
             it runs. Unlock it, then see `hwupdate info`."
        ),
    }
}

pub fn describe_app(app: &InstalledApp) -> String {
    match &app.version {
        Some(version) => format!("{} {version}", app.name),
        None => format!("{} (unknown version)", app.name),
    }
}

fn lines(fields: &[(&str, Option<&str>)]) -> String {
    let lines: Vec<_> = fields
        .iter()
        .filter_map(|(name, value)| value.map(|value| format!("{name}: {value}")))
        .collect();
    lines.join("\n")
}

pub fn known(version: Option<&str>) -> &str {
    version.unwrap_or("unknown")
}

fn yes_or_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

#[cfg(test)]
mod tests {
    use crate::output::{describe_app, describe_check, describe_info, describe_outcome};
    use bwk_hwupdate::{
        ledger::InstalledApp,
        update::{DeviceInfo, Mode, Outcome, UpdateCheck},
    };

    #[test]
    fn test_describe_info() {
        let mut info = DeviceInfo {
            model: "Ledger Nano X".to_string(),
            mode: Mode::Normal,
            version: Some("2.2.3".to_string()),
            bootloader_version: Some("1.16".to_string()),
            initialized: Some(true),
            locked: Some(false),
        };
        assert_eq!(
            describe_info(&info),
            "Model: Ledger Nano X\nMode: normal\nFirmware: 2.2.3\nBootloader: 1.16\n\
             Set up: yes\nLocked: no"
        );
        info = DeviceInfo {
            mode: Mode::Bootloader,
            version: None,
            initialized: None,
            locked: None,
            ..info
        };
        assert_eq!(
            describe_info(&info),
            "Model: Ledger Nano X\nMode: bootloader\nBootloader: 1.16"
        );
    }

    #[test]
    fn test_describe_check() {
        let mut check = UpdateCheck {
            installed: Some("2.2.3".to_string()),
            latest: "2.4.0".to_string(),
            update_available: Some(true),
            hash: Some("abcd".to_string()),
            release_notes: Some("Faster".to_string()),
        };
        assert_eq!(
            describe_check(&check),
            "Installed: 2.2.3\nLatest: 2.4.0\nUpdate available: yes\nHash: abcd\n\
             Release notes: Faster"
        );
        check = UpdateCheck {
            installed: None,
            update_available: None,
            hash: None,
            release_notes: None,
            ..check
        };
        assert_eq!(
            describe_check(&check),
            "Installed: unknown\nLatest: 2.4.0\nUpdate available: unknown"
        );
    }

    #[test]
    fn test_describe_app() {
        for (version, expected) in [
            (Some("2.4.0"), "Bitcoin 2.4.0"),
            (None, "Bitcoin (unknown version)"),
        ] {
            let app = InstalledApp {
                name: "Bitcoin".to_string(),
                version: version.map(str::to_string),
                update_available: None,
                size: None,
                is_coin: true,
                needs: None,
                can_remove: true,
            };
            assert_eq!(describe_app(&app), expected);
        }
    }

    #[test]
    fn test_describe_outcome() {
        let version = "2.4.0".to_string();
        for (outcome, expected) in [
            (
                Outcome::AlreadyUpToDate {
                    version: version.clone(),
                },
                "Already up to date: 2.4.0.",
            ),
            (
                Outcome::Updated {
                    version: version.clone(),
                },
                "Updated to 2.4.0.",
            ),
            (
                Outcome::Unverified { version },
                "The device took the update to 2.4.0, but did not come back to tell the version it \
                 runs. Unlock it, then see `hwupdate info`.",
            ),
        ] {
            assert_eq!(describe_outcome(&outcome), expected);
        }
    }
}
