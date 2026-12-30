//! Update the firmware of a Ledger, and the apps listed in [`App`].
//!
//! What to install comes from the API of Ledger Live. The device only accepts it from Ledger's
//! server, whose commands are relayed to the device.

mod apdu;
mod api;
mod apps;
mod backup;
mod error;
mod firmware;
mod firmware_info;
mod genuine;
mod hsm;
mod inventory;
mod language;
#[cfg(test)]
mod live;
mod lock_screen;
mod mcu;
mod reader;
mod repair;
mod restore;
mod storage;
#[cfg(test)]
mod test_utils;
mod usb;

pub use apps::App;
pub use error::LedgerError;
pub use inventory::{Apps, AvailableApp, InstalledApp};
pub use repair::RepairHint;
pub use storage::Storage;

use crate::{
    error::Error,
    ledger::{
        apdu::Exchange,
        api::{Api, FirmwareUpdate},
        backup::{Backup, BackupStore},
        firmware_info::FirmwareInfo,
        hsm::LedgerHsm,
        inventory::Inventory,
        usb::{connect, connect_alone, connect_bootloader, Connected},
    },
    update::{DeviceInfo, Event, Mode, Outcome, UpdateCheck, UpdateOptions},
};
use bwk_hwi::ledger::transport_hidapi::TransportNativeHID;
use hidapi::HidApi;
use serde::{Deserialize, Serialize};
use std::{ffi::CString, path::Path};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    pub path: CString,
    pub model: Option<Model>,
}

impl Ledger {
    pub fn list(hid: &HidApi) -> Vec<Self> {
        TransportNativeHID::list_ledgers(hid)
            .map(|info| Self {
                path: info.path().to_owned(),
                model: Model::from_usb_product_id(info.product_id()),
            })
            .collect()
    }

    /// An open app is quit: only the dashboard tells about the firmware.
    pub fn info(&self) -> Result<DeviceInfo, Error> {
        let unknown = |initialized, locked| DeviceInfo {
            model: self
                .model
                .map_or("Ledger", |model| model.name())
                .to_string(),
            mode: Mode::Normal,
            version: None,
            bootloader_version: None,
            initialized,
            locked,
        };
        match connect(&mut HidApi::new()?, &self.path) {
            Ok(connected) => Ok(connected.firmware.device_info()),
            Err(Error::Ledger(LedgerError::Locked)) => Ok(unknown(None, Some(true))),
            Err(Error::Ledger(LedgerError::NotInitialized)) => Ok(unknown(Some(false), None)),
            Err(error) => Err(error),
        }
    }

    /// Fails in bootloader mode, see [`LedgerError::InBootloader`].
    pub fn check(&self) -> Result<UpdateCheck, Error> {
        let info = connect(&mut HidApi::new()?, &self.path)?.firmware;
        let update = Api::new().latest_firmware(&info)?;
        Ok(update_check(info, update))
    }

    /// Install the latest firmware, or finish an interrupted update.
    ///
    /// The device has to be the only Ledger connected: it cannot be told apart from another one of
    /// the same model once restarted.
    ///
    /// The update erases its apps, and maybe its language and the picture of its lock screen. The
    /// apps in [`App`] and these settings are restored, from a backup that is kept in
    /// [`UpdateOptions::data_dir`] until then: see [`Self::restore_settings`]. What cannot be
    /// restored is told with a warning, and so is the [`App::lost_data`] before it is erased.
    pub fn update(
        &self,
        options: &UpdateOptions,
        mut on_event: impl FnMut(Event),
    ) -> Result<Outcome, Error> {
        let mut usb = HidApi::new()?;
        let connected = connect_alone(&mut usb, &self.path)?;
        firmware::check_supported(&connected.firmware)?;
        on_event(Event::FetchingReleases);
        let api = Api::new();
        let Some(update) = api.latest_firmware(&connected.firmware)? else {
            if options.force {
                on_event(Event::Warning(
                    "Ledger does not let install the same firmware again".to_string(),
                ));
            }
            on_event(Event::Done);
            return Ok(Outcome::AlreadyUpToDate {
                version: connected.firmware.version,
            });
        };
        firmware::check_installable(&update)?;
        on_event(Event::Updating {
            model: connected.firmware.model_name(),
            installed: installed_version(&connected.firmware),
            latest: update.final_firmware.name.clone(),
        });
        let mut store = options
            .data_dir
            .as_deref()
            .map(BackupStore::open)
            .transpose()?;
        let backup = match connected.firmware.mode {
            Mode::Updater => resumed_backup(&connected.firmware, store.as_ref(), &mut on_event)?,
            _ => {
                let backup = Backup::create(&connected.device, &connected.firmware, &mut on_event)?;
                warn_missing_apps(&api, &connected.firmware, &update, &backup, &mut on_event)?;
                warn_lost_data(&backup.apps, &mut on_event);
                if let Some(store) = &mut store {
                    store.save(&backup)?;
                }
                Some(backup)
            }
        };

        let updated = firmware::update(&mut usb, &LedgerHsm, connected, &update, &mut on_event)?;
        if let Some(backup) = &backup {
            let restored = restore::restore(
                &updated.device,
                &updated.firmware,
                backup,
                &LedgerHsm,
                &api,
                &mut on_event,
            );
            if let (true, Some(store)) = (restored, &mut store) {
                forget(store, backup, &mut on_event);
            }
        }
        on_event(Event::Done);
        Ok(Outcome::Updated {
            version: updated.firmware.version,
        })
    }

    /// Restore the latest backup of a device of this model, that an interrupted update left in the
    /// [`UpdateOptions::data_dir`]. [`LedgerError::PartlyRestored`] if something is missing.
    pub fn restore_settings(
        &self,
        data_dir: &Path,
        mut on_event: impl FnMut(Event),
    ) -> Result<(), Error> {
        let mut store = BackupStore::open(data_dir)?;
        let connected = connect(&mut HidApi::new()?, &self.path)?;
        connected.firmware.check_normal_mode()?;
        let backup = connected
            .firmware
            .model
            .and_then(|model| store.latest(model))
            .ok_or(LedgerError::NoBackup)?;
        let restored = restore::restore(
            &connected.device,
            &connected.firmware,
            &backup,
            &LedgerHsm,
            &Api::new(),
            &mut on_event,
        );
        if !restored {
            return Err(LedgerError::PartlyRestored.into());
        }
        store.remove(&backup)?;
        on_event(Event::Done);
        Ok(())
    }

    /// Get the device out of its bootloader, where an interrupted update leaves it. It may then
    /// still have to be updated.
    ///
    /// As for [`Self::update`], the device has to be the only Ledger connected.
    pub fn repair(
        &self,
        hint: Option<RepairHint>,
        mut on_event: impl FnMut(Event),
    ) -> Result<DeviceInfo, Error> {
        let mut usb = HidApi::new()?;
        let connected = connect_bootloader(&mut usb, &self.path)?;
        on_event(Event::FetchingReleases);
        let api = Api::new();
        let provider = connected.firmware.provider;
        let repaired = repair::repair(
            &mut usb,
            &LedgerHsm,
            connected,
            hint,
            &api.mcus()?,
            |se| api.secure_element_firmware(se, provider),
            &mut on_event,
        )?;
        on_event(Event::Done);
        Ok(repaired.firmware.device_info())
    }

    /// Ask Ledger's server whether the device is genuine: [`LedgerError::NotGenuine`] if not.
    pub fn check_genuine(&self, mut on_event: impl FnMut(Event)) -> Result<(), Error> {
        let connected = connect(&mut HidApi::new()?, &self.path)?;
        let info = &connected.firmware;
        info.check_normal_mode()?;
        let perso = Api::new().current_firmware(info)?.perso;
        genuine::check(
            &connected.device,
            &LedgerHsm,
            info.target_id,
            &perso,
            &mut on_event,
        )?;
        on_event(Event::Done);
        Ok(())
    }

    /// The installed apps, the ones that can be, and the space they take: in one connection, with at most one
    /// confirmation on the device.
    pub fn apps(&self, mut on_event: impl FnMut(Event)) -> Result<Apps, Error> {
        let connected = connect(&mut HidApi::new()?, &self.path)?;
        let api = Api::new();
        let inventory = inventory(&connected, &api, &mut on_event)?;
        let storage = inventory.storage(&connected.device, &connected.firmware, &api);
        on_event(Event::Done);
        Ok(inventory.apps(storage))
    }

    pub fn install_app(&self, app: App, mut on_event: impl FnMut(Event)) -> Result<(), Error> {
        let connected = connect(&mut HidApi::new()?, &self.path)?;
        let api = Api::new();
        let inventory = inventory(&connected, &api, &mut on_event)?;
        if inventory.installed_version(app).is_some() {
            return Err(LedgerError::AppAlreadyInstalled.into());
        }
        let storage = inventory.storage(&connected.device, &connected.firmware, &api);
        inventory.check_room(app, storage)?;
        apps::install(
            &connected.device,
            &LedgerHsm,
            connected.firmware.target_id,
            inventory.latest.get(app)?,
            &mut on_event,
        )?;
        on_event(Event::Done);
        Ok(())
    }

    /// The app is removed then installed again: if it is interrupted in between, install it.
    ///
    /// This erases the [`App::lost_data`]: [`LedgerError::DataLoss`] if there is some and
    /// `accept_data_loss` is not set. An app that is up to date is not touched.
    pub fn update_app(
        &self,
        app: App,
        accept_data_loss: bool,
        mut on_event: impl FnMut(Event),
    ) -> Result<Outcome, Error> {
        let connected = connect(&mut HidApi::new()?, &self.path)?;
        let api = Api::new();
        let inventory = inventory(&connected, &api, &mut on_event)?;
        let installed = inventory
            .installed_version(app)
            .ok_or(LedgerError::AppNotInstalled)?;
        let latest = inventory.latest.get(app)?;
        if installed.is_older_than(latest) == Some(true) {
            let storage = inventory.storage(&connected.device, &connected.firmware, &api);
            inventory.check_room(app, storage)?;
        }
        let outcome = apps::update(
            &connected.device,
            &LedgerHsm,
            connected.firmware.target_id,
            &installed,
            latest,
            accept_data_loss,
            &mut on_event,
        )?;
        on_event(Event::Done);
        Ok(outcome)
    }

    /// Remove any installed app, given its name: see [`Apps::installed`]. What it stores on the
    /// device is erased, so ask the user before: see [`App::lost_data`] and
    /// [`InstalledApp::is_coin`].
    ///
    /// The other apps are never removed: [`LedgerError::NeededBy`] if some need it.
    pub fn remove_app(&self, name: &str, mut on_event: impl FnMut(Event)) -> Result<(), Error> {
        let connected = connect(&mut HidApi::new()?, &self.path)?;
        let inventory = inventory(&connected, &Api::new(), &mut on_event)?;
        apps::remove(
            &connected.device,
            &LedgerHsm,
            connected.firmware.target_id,
            inventory.removable(name)?,
            &mut on_event,
        )?;
        on_event(Event::Done);
        Ok(())
    }

    pub fn open_app(&self, app: App, mut on_event: impl FnMut(Event)) -> Result<(), Error> {
        let connected = connect(&mut HidApi::new()?, &self.path)?;
        connected.firmware.check_normal_mode()?;
        apps::open(&connected.device, app, &mut on_event)?;
        on_event(Event::Done);
        Ok(())
    }
}

/// The settings cannot be read from a device in the middle of an update.
fn resumed_backup(
    info: &FirmwareInfo,
    store: Option<&BackupStore>,
    on_event: &mut dyn FnMut(Event),
) -> Result<Option<Backup>, Error> {
    let backup = match (store, info.model) {
        (Some(store), Some(model)) => store.latest_to_resume(model)?,
        _ => None,
    };
    if backup.is_none() {
        on_event(Event::Warning(
            "no recent backup of the settings: they will not be restored".to_string(),
        ));
    }
    Ok(backup)
}

/// Before the update, that erases them.
fn warn_missing_apps(
    api: &Api,
    info: &FirmwareInfo,
    update: &FirmwareUpdate,
    backup: &Backup,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    if backup.apps.is_empty() {
        return Ok(());
    }
    let version = &update.final_firmware.name;
    let available = api.latest_apps(info.target_id, version, info.provider)?;
    for app in &backup.apps {
        if available.get(*app).is_err() {
            on_event(Event::Warning(format!(
                "the {} app is not available for the firmware {version}, it will be missing",
                app.name()
            )));
        }
    }
    Ok(())
}

/// Before the update, that the user can still refuse on the device.
fn warn_lost_data(apps: &[App], on_event: &mut dyn FnMut(Event)) {
    for app in apps {
        if let Some(lost) = app.lost_data() {
            on_event(Event::Warning(format!(
                "the update of the firmware empties the {} app, which loses {lost}",
                app.name()
            )));
        }
    }
}

/// The device is updated and restored: nothing else can fail.
fn forget(store: &mut BackupStore, backup: &Backup, on_event: &mut dyn FnMut(Event)) {
    if let Err(error) = store.remove(backup) {
        on_event(Event::Warning(format!(
            "the backup of the settings is not removed: {error}"
        )));
    }
}

fn inventory(
    connected: &Connected<impl Exchange>,
    api: &Api,
    on_event: &mut dyn FnMut(Event),
) -> Result<Inventory, Error> {
    connected.firmware.check_normal_mode()?;
    Inventory::read(&connected.device, &connected.firmware, api, on_event)
}

/// The updater has the version of the firmware it installs.
fn installed_version(info: &FirmwareInfo) -> Option<String> {
    (info.mode == Mode::Normal).then(|| info.version.clone())
}

fn update_check(info: FirmwareInfo, update: Option<FirmwareUpdate>) -> UpdateCheck {
    let installed = installed_version(&info);
    match update {
        Some(update) => UpdateCheck {
            installed,
            latest: update.final_firmware.name,
            update_available: Some(true),
            hash: update.osu.hash,
            release_notes: update.final_firmware.notes,
        },
        None => UpdateCheck {
            installed,
            latest: info.version,
            update_available: Some(false),
            hash: None,
            release_notes: None,
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Model {
    NanoS,
    NanoSPlus,
    NanoX,
    Stax,
    Flex,
    NanoGen5,
}

impl Model {
    /// The id is either a legacy one, or has the model in its first byte and the USB interfaces
    /// in the second. Same as `identifyUSBProductId` in the `@ledgerhq/devices` package.
    pub fn from_usb_product_id(product_id: u16) -> Option<Self> {
        match product_id {
            0x0001 => Some(Model::NanoS),
            0x0004 => Some(Model::NanoX),
            0x0005 => Some(Model::NanoSPlus),
            0x0006 => Some(Model::Stax),
            0x0007 => Some(Model::Flex),
            0x0008 => Some(Model::NanoGen5),
            0x1000..=0x10ff => Some(Model::NanoS),
            0x4000..=0x40ff => Some(Model::NanoX),
            0x5000..=0x50ff => Some(Model::NanoSPlus),
            0x6000..=0x60ff => Some(Model::Stax),
            0x7000..=0x70ff => Some(Model::Flex),
            0x8000..=0x80ff => Some(Model::NanoGen5),
            _ => None,
        }
    }

    /// Same as `identifyTargetId` in the `@ledgerhq/devices` package.
    pub fn from_target_id(target_id: u32) -> Option<Self> {
        match target_id >> 16 {
            0x3110 => Some(Model::NanoS),
            0x3300 => Some(Model::NanoX),
            0x3310 => Some(Model::NanoSPlus),
            0x3320 => Some(Model::Stax),
            0x3330 => Some(Model::Flex),
            0x3340 => Some(Model::NanoGen5),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Model::NanoS => "Ledger Nano S",
            Model::NanoSPlus => "Ledger Nano S Plus",
            Model::NanoX => "Ledger Nano X",
            Model::Stax => "Ledger Stax",
            Model::Flex => "Ledger Flex",
            Model::NanoGen5 => "Ledger Nano Gen5",
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        ledger::{
            api::{FinalFirmware, FirmwareUpdate},
            firmware_info::FirmwareInfo,
            test_utils::{final_firmware, get_version, osu_firmware},
            update_check, warn_lost_data, App, Model,
        },
        update::{Event, UpdateCheck},
    };

    #[test]
    fn test_update_check() {
        let info =
            |version| FirmwareInfo::parse(&get_version(0x3300_0004, version, "2.30")).unwrap();
        let update = FirmwareUpdate {
            osu: osu_firmware(),
            final_firmware: FinalFirmware {
                notes: Some("notes".to_string()),
                ..final_firmware("2.4.0", vec![])
            },
            flash_mcu: false,
            mcus: vec![],
        };
        let available = UpdateCheck {
            installed: Some("2.2.3".to_string()),
            latest: "2.4.0".to_string(),
            update_available: Some(true),
            hash: Some("abcd".to_string()),
            release_notes: Some("notes".to_string()),
        };
        assert_eq!(update_check(info("2.2.3"), Some(update.clone())), available);
        assert_eq!(
            update_check(info("2.4.0-osu"), Some(update)),
            UpdateCheck {
                installed: None,
                ..available
            }
        );
        assert_eq!(
            update_check(info("2.4.0"), None),
            UpdateCheck {
                installed: Some("2.4.0".to_string()),
                latest: "2.4.0".to_string(),
                update_available: Some(false),
                hash: None,
                release_notes: None,
            }
        );
    }

    #[test]
    fn test_warn_lost_data() {
        let mut events = Vec::new();
        warn_lost_data(&App::ALL, &mut |event| events.push(event));
        let [Event::Warning(pgp), Event::Warning(security_key)] = events.as_slice() else {
            panic!("{events:?}");
        };
        assert!(pgp.contains("the OpenPGP app"), "{pgp}");
        assert!(
            security_key.contains("the Security Key app"),
            "{security_key}"
        );
    }

    #[test]
    fn test_model_from_usb_product_id() {
        for (product_id, model) in [
            (0x0001, Some(Model::NanoS)),
            (0x0004, Some(Model::NanoX)),
            (0x0005, Some(Model::NanoSPlus)),
            (0x0006, Some(Model::Stax)),
            (0x0007, Some(Model::Flex)),
            (0x0008, Some(Model::NanoGen5)),
            (0x1011, Some(Model::NanoS)),
            (0x4011, Some(Model::NanoX)),
            (0x5011, Some(Model::NanoSPlus)),
            (0x6011, Some(Model::Stax)),
            (0x7011, Some(Model::Flex)),
            (0x8011, Some(Model::NanoGen5)),
            (0x0000, None),
            (0x0002, None),
            (0x2011, None),
            (0x9011, None),
        ] {
            assert_eq!(Model::from_usb_product_id(product_id), model);
        }
    }

    #[test]
    fn test_model_from_target_id() {
        for (target_id, model) in [
            (0x3110_0004, Some(Model::NanoS)),
            (0x3300_0004, Some(Model::NanoX)),
            (0x3310_0004, Some(Model::NanoSPlus)),
            (0x3320_0004, Some(Model::Stax)),
            (0x3330_0004, Some(Model::Flex)),
            (0x3340_0004, Some(Model::NanoGen5)),
            // The target id of an MCU.
            (0x0501_0003, None),
        ] {
            assert_eq!(Model::from_target_id(target_id), model);
        }
    }
}
