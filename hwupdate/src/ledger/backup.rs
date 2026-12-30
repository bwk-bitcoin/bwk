//! The settings that an update erases, kept until they are restored.

use crate::{
    error::Error,
    ledger::{
        apdu::Exchange,
        apps::{self, BitcoinApp},
        error::LedgerError,
        firmware_info::FirmwareInfo,
        lock_screen::{self, has_custom_lock_screen, Picture},
        Model,
    },
    update::Event,
};
use bitcoin::hex::{DisplayHex, FromHex};
use bwk_persist::{
    backend::json::JsonBackend,
    storage::{ram::RamStore, Store},
    PersistError, DEVICE_BACKUPS_STORE_KEY,
};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    fs, io,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// For the backups: they are only readable by the user because of its permissions.
const BACKUPS_DIR: &str = "ledger";

/// To finish an interrupted update, after which nothing tells whose backup it is but the model.
pub const RESUME_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backup {
    /// In seconds since the Unix epoch.
    pub created_at: u64,
    pub model: Model,
    pub apps: Vec<BitcoinApp>,
    /// The id of the language, if the firmware has several.
    pub language: Option<u8>,
    pub lock_screen: Option<Picture>,
}

impl Backup {
    /// What cannot be backed up, or that the user refuses, is told with a warning: it does not
    /// prevent the update.
    pub fn create(
        device: &impl Exchange,
        info: &FirmwareInfo,
        on_event: &mut dyn FnMut(Event),
    ) -> Result<Self, Error> {
        let model = info
            .model
            .ok_or_else(|| Error::Unsupported("backup of an unknown model".to_string()))?;
        let apps = installed_apps(device, info, on_event).unwrap_or_else(|error| {
            on_event(Event::Warning(format!(
                "the apps will have to be installed again by hand, they cannot be listed: {error}"
            )));
            Vec::new()
        });
        let lock_screen = picture(device, info, model, on_event).unwrap_or_else(|error| {
            on_event(Event::Warning(format!(
                "the picture of the lock screen may be lost, it cannot be backed up: {error}"
            )));
            None
        });
        Ok(Self {
            created_at: now()?,
            model,
            apps,
            language: info.language,
            lock_screen,
        })
    }
}

fn installed_apps(
    device: &impl Exchange,
    info: &FirmwareInfo,
    on_event: &mut dyn FnMut(Event),
) -> Result<Vec<BitcoinApp>, Error> {
    let mut listed = apps::list(device, info, on_event)?;
    listed.retain(|app| app.is_official);
    Ok([BitcoinApp::Mainnet, BitcoinApp::Testnet]
        .into_iter()
        .filter(|app| apps::find(&listed, *app).is_some())
        .collect())
}

fn picture(
    device: &impl Exchange,
    info: &FirmwareInfo,
    model: Model,
    on_event: &mut dyn FnMut(Event),
) -> Result<Option<Picture>, Error> {
    if !info.onboarded || !has_custom_lock_screen(model) {
        return Ok(None);
    }
    let picture = lock_screen::fetch(device, on_event)?;
    if let Some(picture) = &picture {
        lock_screen::check(&picture.bytes, model)?;
    }
    Ok(picture)
}

fn now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|now| now.as_secs())
        .map_err(|_| Error::Unsupported("the clock of this computer is before 1970".to_string()))
}

/// Hex is much smaller than a list of numbers.
impl Serialize for Picture {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        HexPicture {
            bytes: self.bytes.to_lower_hex_string(),
            hash: self.hash.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Picture {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let picture = HexPicture::deserialize(deserializer)?;
        Ok(Self {
            bytes: Vec::from_hex(&picture.bytes).map_err(de::Error::custom)?,
            hash: picture.hash,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct HexPicture {
    bytes: String,
    hash: String,
}

/// By date.
pub struct BackupStore {
    store: RamStore<JsonBackend, u64, Backup>,
}

impl BackupStore {
    /// Fails if any backup is corrupted.
    pub fn open(data_dir: &Path) -> Result<Self, Error> {
        let dir = data_dir.join(BACKUPS_DIR);
        create_private_dir(&dir).map_err(|source| LedgerError::BackupDir {
            path: dir.display().to_string(),
            source,
        })?;
        let store = JsonBackend::open(dir)
            .and_then(|backend| {
                RamStore::open(
                    backend,
                    DEVICE_BACKUPS_STORE_KEY,
                    encode_date,
                    decode_date,
                    encode_backup,
                    decode_backup,
                )
            })
            .map_err(LedgerError::Backup)?;
        Ok(Self { store })
    }

    pub fn save(&mut self, backup: &Backup) -> Result<(), Error> {
        self.store
            .insert(backup.created_at, backup.clone())
            .and_then(|_| self.store.flush())
            .map_err(LedgerError::Backup)?;
        Ok(())
    }

    pub fn remove(&mut self, backup: &Backup) -> Result<(), Error> {
        self.store
            .remove(&backup.created_at)
            .and_then(|_| self.store.flush())
            .map_err(LedgerError::Backup)?;
        Ok(())
    }

    pub fn latest(&self, model: Model) -> Option<Backup> {
        self.store
            .values_ref()
            .rfind(|backup| backup.model == model)
            .cloned()
    }

    pub fn latest_to_resume(&self, model: Model) -> Result<Option<Backup>, Error> {
        let oldest = now()?.saturating_sub(RESUME_MAX_AGE.as_secs());
        Ok(self
            .latest(model)
            .filter(|backup| backup.created_at >= oldest))
    }
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn encode_date(date: &u64) -> String {
    date.to_string()
}

fn decode_date(date: &str) -> Result<u64, PersistError> {
    date.parse()
        .map_err(|_| PersistError::Serde(format!("invalid date '{date}'")))
}

fn encode_backup(backup: &Backup) -> Result<Vec<u8>, PersistError> {
    serde_json::to_vec(backup).map_err(|error| PersistError::Serde(error.to_string()))
}

fn decode_backup(bytes: &[u8]) -> Result<Backup, PersistError> {
    serde_json::from_slice(bytes).map_err(|error| PersistError::Serde(error.to_string()))
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            apps::BitcoinApp,
            backup::{now, Backup, BackupStore, RESUME_MAX_AGE},
            error::LedgerError,
            firmware_info::FirmwareInfo,
            lock_screen::Picture,
            test_utils::{app_list, get_version, picture, MockDevice, MockScreen},
            Model,
        },
        update::Event,
    };
    use bwk_persist::PersistError;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use temp_dir::TempDir;

    fn backup(created_at: u64, model: Model) -> Backup {
        Backup {
            created_at,
            model,
            apps: vec![BitcoinApp::Mainnet],
            language: Some(1),
            lock_screen: Some(Picture {
                bytes: vec![0, 1, 0xff],
                hash: "abcd".to_string(),
            }),
        }
    }

    #[test]
    fn test_store() {
        let dir = TempDir::new().unwrap();
        let now = now().unwrap();
        let older = backup(now - 10, Model::Stax);
        let stax = backup(now - 5, Model::Stax);
        let flex = backup(now, Model::Flex);
        let mut store = BackupStore::open(dir.path()).unwrap();
        for backup in [&stax, &older, &flex] {
            store.save(backup).unwrap();
        }
        drop(store);

        let mut store = BackupStore::open(dir.path()).unwrap();
        assert_eq!(store.latest(Model::Stax), Some(stax.clone()));
        assert_eq!(store.latest(Model::NanoX), None);
        store.remove(&stax).unwrap();
        drop(store);
        let store = BackupStore::open(dir.path()).unwrap();
        assert_eq!(store.latest(Model::Stax), Some(older));
    }

    #[test]
    fn test_too_old_to_resume() {
        let dir = TempDir::new().unwrap();
        let mut store = BackupStore::open(dir.path()).unwrap();
        let now = now().unwrap();
        let recent = backup(now - 60, Model::Stax);
        let old = backup(now - RESUME_MAX_AGE.as_secs() - 60, Model::Flex);
        store.save(&recent).unwrap();
        store.save(&old).unwrap();
        assert_eq!(store.latest_to_resume(Model::Stax).unwrap(), Some(recent));
        assert_eq!(store.latest_to_resume(Model::Flex).unwrap(), None);
        assert_eq!(store.latest(Model::Flex), Some(old));
    }

    #[cfg(unix)]
    #[test]
    fn test_private() {
        let dir = TempDir::new().unwrap();
        let backups = dir.child("ledger");
        fs::create_dir(&backups).unwrap();
        fs::set_permissions(&backups, fs::Permissions::from_mode(0o755)).unwrap();
        BackupStore::open(dir.path()).unwrap();
        let mode = fs::metadata(&backups).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn test_corrupted() {
        for content in [
            "{",
            r#"{"1": {}}"#,
            r#"{"yesterday": null}"#,
            r#"{"1": {"created_at": 1, "model": "Stax", "apps": [], "language": null,
                "lock_screen": {"bytes": "zz", "hash": ""}}}"#,
        ] {
            let dir = TempDir::new().unwrap();
            fs::create_dir(dir.child("ledger")).unwrap();
            fs::write(dir.child("ledger/device_backups.json"), content).unwrap();
            assert!(matches!(
                BackupStore::open(dir.path()),
                Err(Error::Ledger(LedgerError::Backup(PersistError::Serde(_))))
            ));
        }
    }

    #[test]
    fn test_cannot_create_dir() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.child("file"), "").unwrap();
        assert!(matches!(
            BackupStore::open(&dir.child("file")),
            Err(Error::Ledger(LedgerError::BackupDir { .. }))
        ));
    }

    fn stax() -> FirmwareInfo {
        let mut info = FirmwareInfo::parse(&get_version(0x3320_0004, "1.9.0", "5.31.1")).unwrap();
        info.language = Some(1);
        info
    }

    fn device(mut screen: MockScreen, mut apps: Vec<Vec<u8>>) -> MockDevice {
        MockDevice::new(move |apdu| match apdu[1] {
            0xde | 0xdf => (apps.pop().unwrap_or_default(), 0x9000),
            _ => screen.answer(apdu),
        })
    }

    #[test]
    fn test_create() {
        let bytes = picture(Model::Stax);
        let screen = MockScreen::new(bytes.clone());
        let device = device(screen, vec![app_list(&["Ethereum", "Bitcoin Test"])]);
        let mut warnings = Vec::new();
        let backup = Backup::create(&device, &stax(), &mut |event| {
            if let Event::Warning(warning) = event {
                warnings.push(warning);
            }
        })
        .unwrap();
        assert_eq!(backup.model, Model::Stax);
        assert_eq!(backup.apps, vec![BitcoinApp::Testnet]);
        assert_eq!(backup.language, Some(1));
        assert_eq!(backup.lock_screen.unwrap().bytes, bytes);
        assert_eq!(warnings, Vec::<String>::new());
    }

    #[test]
    fn test_create_refused() {
        let mut screen = MockScreen::new(picture(Model::Stax));
        screen.refused = Some(0x65);
        let device = MockDevice::new(move |apdu| match apdu[1] {
            0xde => (vec![], 0x5501),
            _ => screen.answer(apdu),
        });
        let mut warnings = 0;
        let backup = Backup::create(&device, &stax(), &mut |event| {
            warnings += usize::from(matches!(event, Event::Warning(_)));
        })
        .unwrap();
        assert_eq!((backup.apps, backup.lock_screen), (vec![], None));
        assert_eq!(warnings, 2);
    }
}
