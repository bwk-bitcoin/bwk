//! Give back its settings to a device that was updated.

use crate::{
    error::Error,
    ledger::{
        apdu::Exchange,
        api::{Api, BitcoinApps},
        apps::{self, BitcoinApp, DELAY_BETWEEN_APPS},
        backup::Backup,
        error::LedgerError,
        firmware_info::FirmwareInfo,
        hsm::Hsm,
        language::{self, language_name, LanguagePack, ENGLISH},
        lock_screen::{self, Picture},
    },
    update::Event,
};
use std::thread;

/// What is available for the firmware of the device.
pub trait Catalog {
    fn apps(&self, info: &FirmwareInfo) -> Result<BitcoinApps, Error>;
    fn language_pack(&self, info: &FirmwareInfo, language: &str) -> Result<LanguagePack, Error>;
}

impl Catalog for Api {
    fn apps(&self, info: &FirmwareInfo) -> Result<BitcoinApps, Error> {
        self.bitcoin_apps(info.target_id, &info.version, info.provider)
    }

    fn language_pack(&self, info: &FirmwareInfo, language: &str) -> Result<LanguagePack, Error> {
        self.download_language_pack(info, language)
    }
}

/// Whether everything is restored: what is not is told with a warning.
pub fn restore(
    device: &impl Exchange,
    info: &FirmwareInfo,
    backup: &Backup,
    hsm: &impl Hsm,
    catalog: &impl Catalog,
    on_event: &mut dyn FnMut(Event),
) -> bool {
    // In the order of Ledger Live.
    let language = restore_language(device, info, backup.language, catalog, on_event);
    let language = is_restored("the language", language, on_event);
    let picture = restore_picture(device, info, backup.lock_screen.as_ref(), on_event);
    let picture = is_restored("the picture of the lock screen", picture, on_event);
    let apps = restore_apps(device, info, &backup.apps, hsm, catalog, on_event);
    let apps = is_restored("the apps", apps, on_event);
    language && picture && apps
}

fn is_restored(what: &str, result: Result<(), Error>, on_event: &mut dyn FnMut(Event)) -> bool {
    if let Err(error) = &result {
        on_event(Event::Warning(format!("cannot restore {what}: {error}")));
    }
    result.is_ok()
}

fn restore_language(
    device: &impl Exchange,
    info: &FirmwareInfo,
    language: Option<u8>,
    catalog: &impl Catalog,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    let Some(id) = language.filter(|id| *id != ENGLISH && Some(*id) != info.language) else {
        return Ok(());
    };
    let name = language_name(id)
        .ok_or_else(|| Error::Unsupported(format!("the language {id} is unknown")))?;
    let pack = catalog.language_pack(info, name)?;
    language::install(device, &pack, on_event)
}

fn restore_picture(
    device: &impl Exchange,
    info: &FirmwareInfo,
    picture: Option<&Picture>,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    let (Some(picture), Some(model)) = (picture, info.model) else {
        return Ok(());
    };
    lock_screen::check(&picture.bytes, model)?;
    if lock_screen::fetch_hash(device)?.as_ref() == Some(&picture.hash) {
        return Ok(());
    }
    lock_screen::load(device, picture, on_event)
}

/// The Bitcoin apps do not need any other app.
fn restore_apps(
    device: &impl Exchange,
    info: &FirmwareInfo,
    apps: &[BitcoinApp],
    hsm: &impl Hsm,
    catalog: &impl Catalog,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    if apps.is_empty() {
        return Ok(());
    }
    let installed = apps::list(device, info, on_event)?;
    let available = catalog.apps(info)?;
    let missing = apps
        .iter()
        .filter(|app| apps::find(&installed, **app).is_none());
    let mut result = Ok(());
    for (i, app) in missing.enumerate() {
        if i > 0 {
            thread::sleep(DELAY_BETWEEN_APPS);
        }
        let installed = available
            .get(*app)
            .and_then(|latest| apps::install(device, hsm, info.target_id, latest, on_event));
        match installed {
            Ok(()) | Err(Error::Ledger(LedgerError::AppAlreadyInstalled)) => {}
            // The next one can still be installed.
            Err(error) if result.is_ok() => result = Err(error),
            Err(error) => on_event(Event::Warning(format!(
                "cannot restore the {} app: {error}",
                app.name()
            ))),
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            api::BitcoinApps,
            apps::BitcoinApp,
            backup::Backup,
            error::LedgerError,
            firmware_info::FirmwareInfo,
            hsm::Session,
            language::LanguagePack,
            lock_screen::Picture,
            restore::{restore, Catalog},
            test_utils::{app_list, get_version, picture, MockDevice, MockHsm, MockScreen},
            Model,
        },
        update::Event,
    };
    use serde_json::json;
    use std::{cell::RefCell, rc::Rc};

    struct MockCatalog {
        apps: Vec<&'static str>,
    }

    impl Catalog for MockCatalog {
        fn apps(&self, _info: &FirmwareInfo) -> Result<BitcoinApps, Error> {
            let app = |name| {
                json!({
                    "versionName": name, "version": "2.4.0", "perso": "", "firmware": "",
                    "firmwareKey": "", "delete": null, "deleteKey": "", "hash": "",
                })
            };
            Ok(BitcoinApps::parse(self.apps.iter().map(app).collect()).unwrap())
        }

        fn language_pack(&self, _: &FirmwareInfo, language: &str) -> Result<LanguagePack, Error> {
            assert_eq!(language, "french");
            LanguagePack::parse(b"e030010000")
        }
    }

    struct Restored {
        complete: bool,
        warnings: Vec<String>,
        installed: Vec<String>,
        picture: Vec<u8>,
        /// The instructions received by the device.
        instructions: Vec<u8>,
    }

    /// On an updated Stax. `refused` is an instruction, or 0 for the Bitcoin app.
    fn run(
        backup: &Backup,
        catalog: &MockCatalog,
        installed: &'static [&'static str],
        refused: Option<u8>,
    ) -> Restored {
        let mut screen = MockScreen::new(vec![]);
        screen.refused = refused;
        let screen = Rc::new(RefCell::new(screen));
        let screen_cloned = screen.clone();
        let device = MockDevice::new(move |apdu| match apdu[1] {
            ins if refused == Some(ins) => (vec![], 0x5501),
            0xde if !installed.is_empty() => (app_list(installed), 0x9000),
            0xde | 0xdf | 0x30 | 0x33 => (vec![], 0x9000),
            _ => screen_cloned.borrow_mut().answer(apdu),
        });
        let sessions = Rc::new(RefCell::new(Vec::new()));
        let sessions_cloned = sessions.clone();
        let hsm = MockHsm::new(move |_, session, _| {
            let Session::InstallApp { app, .. } = session else {
                panic!("{session:?}");
            };
            sessions_cloned.borrow_mut().push(app.version_name.clone());
            if refused == Some(0x00) && app.version_name == "Bitcoin" {
                return Err(LedgerError::NotEnoughSpace.into());
            }
            Ok(None)
        });
        let info = FirmwareInfo::parse(&get_version(0x3320_0004, "1.10.0", "5.31.1")).unwrap();
        let mut warnings = Vec::new();
        let complete = restore(&device, &info, backup, &hsm, catalog, &mut |event| {
            if let Event::Warning(warning) = event {
                warnings.push(warning);
            }
        });
        let picture = screen.borrow().picture.clone();
        let installed = sessions.borrow().clone();
        Restored {
            complete,
            warnings,
            installed,
            picture,
            instructions: device.sent().iter().map(|apdu| apdu[1]).collect(),
        }
    }

    fn backup() -> Backup {
        Backup {
            created_at: 1,
            model: Model::Stax,
            apps: vec![BitcoinApp::Mainnet, BitcoinApp::Testnet],
            language: Some(1),
            lock_screen: Some(Picture {
                bytes: picture(Model::Stax),
                hash: "00".to_string(),
            }),
        }
    }

    fn catalog() -> MockCatalog {
        MockCatalog {
            apps: vec!["Bitcoin", "Bitcoin Test"],
        }
    }

    #[test]
    fn test_restore() {
        let restored = run(&backup(), &catalog(), &[], None);
        assert!(restored.complete, "{:?}", restored.warnings);
        assert_eq!(restored.installed, vec!["Bitcoin", "Bitcoin Test"]);
        assert_eq!(restored.picture, picture(Model::Stax));
        assert!(restored.instructions.contains(&0x30));
    }

    #[test]
    fn test_nothing_to_restore() {
        let backup = Backup {
            apps: vec![],
            language: Some(0),
            lock_screen: None,
            ..backup()
        };
        let restored = run(&backup, &catalog(), &[], None);
        assert!(restored.complete);
        assert_eq!(restored.instructions, Vec::<u8>::new());
    }

    #[test]
    fn test_app_still_installed() {
        let restored = run(&backup(), &catalog(), &["Bitcoin"], None);
        assert!(restored.complete);
        assert_eq!(restored.installed, vec!["Bitcoin Test"]);
    }

    #[test]
    fn test_each_part_is_independent() {
        for (refused, warning) in [
            (0x30, "cannot restore the language: refused on the device"),
            (
                0x60,
                "cannot restore the picture of the lock screen: refused on the device",
            ),
            (0xde, "cannot restore the apps: refused on the device"),
            (
                0x00,
                "cannot restore the apps: not enough space on the device",
            ),
        ] {
            let restored = run(&backup(), &catalog(), &[], Some(refused));
            assert!(!restored.complete);
            assert_eq!(restored.warnings, vec![warning]);
            assert_eq!(restored.installed.is_empty(), refused == 0xde);
        }
    }

    #[test]
    fn test_app_not_available() {
        let restored = run(&backup(), &MockCatalog { apps: vec![] }, &[], None);
        assert!(!restored.complete);
        assert_eq!(restored.warnings.len(), 2);
        assert!(restored.installed.is_empty());
    }
}
