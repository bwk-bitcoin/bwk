//! Install a firmware.
//!
//! The device first installs a temporary OS, the updater, that installs the final firmware. It may
//! restart in bootloader mode in between, for the firmware of its secondary chip: the MCU.
//!
//! Ported from https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/deviceSDK/tasks/updateFirmware.ts

use crate::{
    error::Error,
    ledger::{
        apdu::Exchange,
        api::{FinalFirmware, FirmwareUpdate, McuVersion},
        error::LedgerError,
        firmware_info::{coerce_version, is_at_least, FirmwareInfo, DEFAULT_PROVIDER},
        hsm::{Hsm, HsmEvent, Session},
        mcu::{self, FlashTarget},
        usb::{wait_for_disconnect, wait_for_restart, Connected, Usb},
        Model,
    },
    update::{Confirmation, Event, Mode, Stage},
    version::Version,
};

/// Of the MCU or its bootloader, before giving up.
pub const MAX_FLASHES: usize = 5;

/// `isUsbUpdateSupported` in Ledger Live:
/// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/hw/isFirmwareUpdateVersionSupported.ts
pub fn check_supported(info: &FirmwareInfo) -> Result<(), Error> {
    match info.mode {
        Mode::Bootloader => return Err(LedgerError::InBootloader.into()),
        // It has to be possible to finish an update.
        Mode::Updater => return Ok(()),
        Mode::Normal => {}
    }
    let min = match info.model {
        None => {
            return Err(Error::Unsupported(format!(
                "{} is an unknown model",
                info.model_name()
            )))
        }
        Some(Model::NanoS) => Version::new(1, 6, 1),
        Some(Model::NanoX) => Version::new(1, 3, 0),
        Some(Model::NanoSPlus | Model::Stax) => Version::new(1, 0, 0),
        Some(Model::Flex | Model::NanoGen5) => Version::new(0, 0, 0),
    };
    if !is_at_least(&info.version, min) {
        return Err(Error::Unsupported(format!(
            "the firmware {} is too old to be updated over USB, at least {min} is needed: use \
             Ledger Live",
            info.version
        )));
    }
    Ok(())
}

/// What is needed once the device has restarted, when it is too late to fail.
pub fn check_installable(update: &FirmwareUpdate) -> Result<(), Error> {
    let firmware = &update.final_firmware;
    // A device in bootloader mode does not tell its provider.
    let has_mcu = || mcu::latest_for_firmware(&update.mcus, firmware, DEFAULT_PROVIDER).is_some();
    if update.flash_mcu && !has_mcu() {
        return Err(LedgerError::UnknownMcu.into());
    }
    if has_final_firmware(firmware) && firmware.firmware_key.is_none() {
        return Err(Error::InvalidFirmware(format!(
            "no key for the firmware {}",
            firmware.name
        )));
    }
    Ok(())
}

/// Whether the updater leaves the final firmware to us.
fn has_final_firmware(firmware: &FinalFirmware) -> bool {
    firmware
        .firmware
        .as_ref()
        .is_some_and(|name| !name.is_empty())
}

/// `connected` has to be the only device: see [`wait_for_restart`].
pub fn update<U: Usb>(
    usb: &mut U,
    hsm: &impl Hsm,
    connected: Connected<U::Device>,
    update: &FirmwareUpdate,
    on_event: &mut dyn FnMut(Event),
) -> Result<Connected<U::Device>, Error> {
    check_supported(&connected.firmware)?;
    check_installable(update)?;
    let model = connected.firmware.model;
    let version = &update.final_firmware.name;
    on_event(Event::Installing {
        version: version.clone(),
        intermediate: false,
        hash: None,
    });

    // The updater already runs if an update was interrupted.
    if connected.firmware.mode == Mode::Normal {
        install_updater(hsm, &connected, update, on_event)?;
        restart(usb, connected, on_event)?;
    } else {
        drop(connected);
    }

    if update.flash_mcu {
        flash_mcu(usb, hsm, model, update, on_event)?;
    } else {
        // The device may flash its MCU by itself, and restart.
        let connected = wait_for_restart(usb, model, |_| true, on_event)?;
        if connected.firmware.mode != Mode::Updater {
            restart(usb, connected, on_event)?;
        }
    }

    if has_final_firmware(&update.final_firmware) {
        let connected = wait_for_restart(usb, model, |_| true, on_event)?;
        if connected.firmware.mode != Mode::Updater {
            return Err(Error::Device(
                "the updater does not run, the firmware cannot be installed".to_string(),
            ));
        }
        install_final_firmware(hsm, &connected, &update.final_firmware, on_event)?;
        restart(usb, connected, on_event)?;
    }

    // The previous firmware can still answer for a while.
    let is_updated = |info: &FirmwareInfo| {
        info.mode == Mode::Normal && coerce_version(&info.version) == coerce_version(version)
    };
    wait_for_restart(usb, model, is_updated, on_event)
}

fn restart<U: Usb>(
    usb: &mut U,
    connected: Connected<U::Device>,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    on_event(Event::WaitingForReboot);
    let path = connected.ledger.path.clone();
    drop(connected);
    wait_for_disconnect(usb, &path)
}

fn install_updater<D: Exchange>(
    hsm: &impl Hsm,
    connected: &Connected<D>,
    update: &FirmwareUpdate,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    let info = &connected.firmware;
    let displayed = update
        .osu
        .hash
        .as_deref()
        .filter(|hash| !hash.is_empty())
        .map(|hash| displayed_hash(hash, info.model, &info.version));
    let session = Session::InstallUpdater {
        target_id: info.target_id,
        osu: &update.osu,
    };
    hsm.run(&connected.device, session, &mut |event| {
        on_event(match event {
            // The user has to accept once the device has everything but the last command.
            HsmEvent::Progress { done, total } if done + 1 == total => Event::Confirm {
                reason: Confirmation::Update,
                compare: displayed.clone(),
            },
            event => event.for_stage(Stage::Firmware),
        })
    })?;
    Ok(())
}

fn install_final_firmware<D: Exchange>(
    hsm: &impl Hsm,
    connected: &Connected<D>,
    firmware: &FinalFirmware,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    let (Some(name), Some(key)) = (&firmware.firmware, &firmware.firmware_key) else {
        return Err(Error::InvalidFirmware(format!(
            "the firmware {} is incomplete",
            firmware.name
        )));
    };
    let session = Session::InstallFirmware {
        target_id: connected.firmware.target_id,
        perso: &firmware.perso,
        firmware: name,
        firmware_key: key,
    };
    hsm.run(&connected.device, session, &mut |event| {
        on_event(event.for_stage(Stage::Firmware))
    })?;
    Ok(())
}

/// Until the device leaves the bootloader mode: its bootloader may have to be updated first.
fn flash_mcu<U: Usb>(
    usb: &mut U,
    hsm: &impl Hsm,
    model: Option<Model>,
    update: &FirmwareUpdate,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    let in_bootloader = |info: &FirmwareInfo| info.mode == Mode::Bootloader;
    let connected = wait_for_restart(usb, model, in_bootloader, on_event)?;
    let target = |info: &FirmwareInfo, mcus: &[McuVersion]| {
        mcu::update_target(&info.version, mcus, &update.final_firmware, info.provider)
            .ok_or_else(|| LedgerError::UnknownMcu.into())
    };
    leave_bootloader(
        usb,
        hsm,
        connected,
        model,
        |info| target(info, &update.mcus),
        on_event,
    )?;
    Ok(())
}

/// Flash what `target` tells for the bootloader of the device, until it leaves this mode.
pub fn leave_bootloader<U: Usb>(
    usb: &mut U,
    hsm: &impl Hsm,
    mut connected: Connected<U::Device>,
    model: Option<Model>,
    mut target: impl FnMut(&FirmwareInfo) -> Result<FlashTarget, Error>,
    on_event: &mut dyn FnMut(Event),
) -> Result<Connected<U::Device>, Error> {
    for _ in 0..MAX_FLASHES {
        if connected.firmware.mode != Mode::Bootloader {
            return Ok(connected);
        }
        let target = target(&connected.firmware)?;
        log::info!(
            "flash the version {} from the bootloader {}",
            target.version,
            connected.firmware.version
        );
        let session = Session::Flash {
            target_id: connected.firmware.target_id,
            version: &target.version,
        };
        hsm.run(&connected.device, session, &mut |event| {
            on_event(event.for_stage(target.stage))
        })?;
        restart(usb, connected, on_event)?;
        connected = wait_for_restart(usb, model, |_| true, on_event)?;
    }
    match connected.firmware.mode {
        Mode::Bootloader => Err(LedgerError::TooManyFlashes.into()),
        _ => Ok(connected),
    }
}

/// The hash the way the device displays it, for the user to compare: on several lines, separated
/// by spaces here, or only its ends.
///
/// `formatHashName` in https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/manager/index.ts
fn displayed_hash(hash: &str, model: Option<Model>, version: &str) -> String {
    let hash: Vec<char> = hash.to_uppercase().chars().collect();
    let on_lines = |length: usize| {
        let lines: Vec<String> = hash
            .chunks(length)
            .map(|line| line.iter().collect())
            .collect();
        lines.join(" ")
    };
    let whole = || hash.iter().collect();
    let ends = || match hash.len() {
        0..=8 => whole(),
        len => hash[..4]
            .iter()
            .chain(&['.'; 3])
            .chain(&hash[len - 4..])
            .collect(),
    };
    match model {
        Some(Model::NanoS) => match coerce_version(version) {
            Some(version) if version < Version::new(1, 6, 0) => ends(),
            Some(_) => on_lines(16),
            None => whole(),
        },
        Some(Model::NanoX) => on_lines(17),
        Some(_) => whole(),
        None => ends(),
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            api::FirmwareUpdate,
            error::LedgerError,
            firmware::{check_installable, check_supported, displayed_hash, update},
            firmware_info::FirmwareInfo,
            hsm::{HsmEvent, Session},
            test_utils::{
                final_firmware, get_bootloader_version, get_version, ledger, mcu_version,
                osu_firmware, MockHsm, MockUsb,
            },
            usb::connect_alone,
            Model,
        },
        update::{Confirmation, Event, Stage},
    };
    use std::{cell::RefCell, rc::Rc};

    const TARGET_ID: u32 = 0x3300_0004;

    fn updater() -> Vec<u8> {
        get_version(TARGET_ID, "2.4.0-osu", "2.30")
    }

    fn updated() -> Vec<u8> {
        get_version(TARGET_ID, "2.4.0", "2.40")
    }

    fn firmware_update(flash_mcu: bool) -> FirmwareUpdate {
        FirmwareUpdate {
            osu: osu_firmware(),
            final_firmware: final_firmware("2.4.0", vec![1]),
            flash_mcu,
            mcus: vec![mcu_version(1, "2.40", "1.16")],
        }
    }

    struct Updated {
        version: Result<String, Error>,
        events: Vec<Event>,
        /// The endpoint and the version or the firmware of each session.
        sessions: Vec<String>,
    }

    /// The device goes to the next of its `states`, at another path, after each session.
    fn run(states: Vec<Vec<u8>>, firmware_update: &FirmwareUpdate) -> Updated {
        let restarts = Rc::new(RefCell::new(0));
        let mut usb = MockUsb::new(vec![ledger("0", Model::NanoX)]);
        let restarts_cloned = restarts.clone();
        usb.on_exchange(move |_, _, apdu| match apdu[0] {
            0xb0 => (vec![], 0x6e00),
            _ => (states[*restarts_cloned.borrow()].clone(), 0x9000),
        });
        let sessions = Rc::new(RefCell::new(Vec::new()));
        let sessions_cloned = sessions.clone();
        let plug = usb.plug();
        let hsm = MockHsm::new(move |_, session, on_event| {
            let name = match session {
                Session::InstallUpdater { osu, .. } => osu.firmware.clone(),
                Session::InstallFirmware { firmware, .. } => firmware.to_string(),
                Session::Flash { version, .. } => version.to_string(),
                session => panic!("{session:?}"),
            };
            sessions_cloned.borrow_mut().push(name);
            for done in 0..=2 {
                on_event(HsmEvent::Progress { done, total: 2 });
            }
            *restarts.borrow_mut() += 1;
            plug(vec![ledger(&restarts.borrow().to_string(), Model::NanoX)]);
            Ok(None)
        });
        let mut events = Vec::new();
        let version = connect_alone(&mut usb, c"0")
            .and_then(|connected| {
                update(&mut usb, &hsm, connected, firmware_update, &mut |e| {
                    events.push(e)
                })
            })
            .map(|connected| connected.firmware.version);
        let sessions = sessions.borrow().clone();
        Updated {
            version,
            events,
            sessions,
        }
    }

    fn progress(stage: Stage, done: u64) -> Event {
        Event::Progress {
            stage,
            done,
            total: 2,
        }
    }

    #[test]
    fn test_update() {
        let done = run(
            vec![get_version(TARGET_ID, "2.2.3", "2.30"), updated()],
            &firmware_update(false),
        );
        assert_eq!(done.version.unwrap(), "2.4.0");
        assert_eq!(done.sessions, vec!["osu"]);
        assert_eq!(
            done.events,
            vec![
                Event::Installing {
                    version: "2.4.0".to_string(),
                    intermediate: false,
                    hash: None
                },
                progress(Stage::Firmware, 0),
                Event::Confirm {
                    reason: Confirmation::Update,
                    compare: Some("ABCD".to_string())
                },
                progress(Stage::Firmware, 2),
                Event::WaitingForReboot,
                Event::WaitingForReboot,
            ]
        );
    }

    #[test]
    fn test_update_with_mcu() {
        let done = run(
            vec![
                get_version(TARGET_ID, "2.2.3", "2.30"),
                get_bootloader_version("1.12"),
                get_bootloader_version("1.16"),
                updated(),
            ],
            &firmware_update(true),
        );
        assert_eq!(done.version.unwrap(), "2.4.0");
        assert_eq!(done.sessions, vec!["osu", "1.16", "2.40"]);
        assert!(done.events.contains(&progress(Stage::Bootloader, 1)));
        assert!(done.events.contains(&progress(Stage::Mcu, 1)));
    }

    #[test]
    fn test_resume_with_final_firmware() {
        let mut firmware_update = firmware_update(false);
        firmware_update.final_firmware.firmware = Some("final".to_string());
        firmware_update.final_firmware.firmware_key = Some("final_key".to_string());
        let done = run(vec![updater(), updated()], &firmware_update);
        assert_eq!(done.version.unwrap(), "2.4.0");
        assert_eq!(done.sessions, vec!["final"]);
    }

    #[test]
    fn test_too_many_flashes() {
        let mut states = vec![get_version(TARGET_ID, "2.2.3", "2.30")];
        states.extend((0..6).map(|_| get_bootloader_version("1.16")));
        let done = run(states, &firmware_update(true));
        assert!(matches!(
            done.version,
            Err(Error::Ledger(LedgerError::TooManyFlashes))
        ));
        assert_eq!(done.sessions.len(), 6);
    }

    #[test]
    fn test_still_on_the_previous_firmware() {
        let previous = get_version(TARGET_ID, "2.2.3", "2.30");
        let done = run(vec![previous.clone(), previous], &firmware_update(false));
        assert!(matches!(done.version, Err(Error::Timeout(_))));
    }

    #[test]
    fn test_nothing_is_installed_if_it_cannot_finish() {
        let mut no_mcu = firmware_update(true);
        no_mcu.mcus.clear();
        let mut no_key = firmware_update(false);
        no_key.final_firmware.firmware = Some("final".to_string());
        for firmware_update in [no_mcu, no_key] {
            assert!(check_installable(&firmware_update).is_err());
            let done = run(
                vec![get_version(TARGET_ID, "2.2.3", "2.30")],
                &firmware_update,
            );
            assert!(done.version.is_err());
            assert!(done.sessions.is_empty());
        }
    }

    #[test]
    fn test_check_supported() {
        let info =
            |target_id, version| FirmwareInfo::parse(&get_version(target_id, version, "")).unwrap();
        for (target_id, version, supported) in [
            (0x3300_0004, "2.2.3", true),
            (0x3300_0004, "1.2.9", false),
            (0x3110_0004, "1.6.1", true),
            (0x3110_0004, "1.5.5", false),
            (0x3110_0004, "1.5.5-osu", true),
            (0x3310_0004, "0.9.0", false),
            (0x3330_0004, "0.0.1", true),
            (0x3990_0004, "1.0.0", false),
        ] {
            let result = check_supported(&info(target_id, version));
            assert_eq!(result.is_ok(), supported, "{target_id:#x} {version}");
        }
        let bootloader = FirmwareInfo::parse(&get_bootloader_version("1.16")).unwrap();
        assert!(matches!(
            check_supported(&bootloader),
            Err(Error::Ledger(LedgerError::InBootloader))
        ));
    }

    #[test]
    fn test_displayed_hash() {
        let hash = "0123456789abcdef".repeat(4);
        let whole = hash.to_uppercase();
        for (model, version, expected) in [
            (
                Some(Model::NanoX),
                "2.2.3",
                "0123456789ABCDEF0 123456789ABCDEF01 23456789ABCDEF012 3456789ABCDEF",
            ),
            (
                Some(Model::NanoS),
                "1.6.0",
                "0123456789ABCDEF 0123456789ABCDEF 0123456789ABCDEF 0123456789ABCDEF",
            ),
            (Some(Model::NanoS), "1.5.5", "0123...CDEF"),
            (Some(Model::NanoS), "invalid", &whole),
            (None, "1.0.0", "0123...CDEF"),
            (Some(Model::NanoSPlus), "1.1.0", &whole),
            (Some(Model::Stax), "1.1.0", &whole),
            (Some(Model::Flex), "1.1.0", &whole),
            (Some(Model::NanoGen5), "1.1.0", &whole),
        ] {
            assert_eq!(displayed_hash(&hash, model, version), expected);
        }
        assert_eq!(displayed_hash("abcd1234", None, "1.0.0"), "ABCD1234");
    }
}
