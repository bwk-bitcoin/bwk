//! The pairing of a BitBox02 with this computer, kept so that the user confirms it only once.

use crate::error::Error;
use bwk_hwi::bitbox::api::{
    noise::{ConfigError, NoiseConfig, NoiseConfigData},
    util::Threading,
};
use bwk_persist::{
    backend::{json::JsonBackend, noop::NoopBackend, PersistenceBackend},
    storage::{ram::RamStore, Store},
    PersistError, PAIRINGS_STORE_KEY,
};
use std::{
    fs, io,
    path::Path,
    sync::{Arc, Mutex},
};

const DIRECTORY: &str = "bitbox";
const ROW: &str = "bitbox02";

type PairingStore = RamStore<Arc<dyn PersistenceBackend>, String, NoiseConfigData>;

/// The clones share the same pairings.
#[derive(Clone)]
pub struct Pairings(Arc<Mutex<PairingStore>>);

impl Pairings {
    /// Without a `data_dir`, they are only kept in memory.
    pub fn open(data_dir: Option<&Path>) -> Result<Self, Error> {
        let backend: Arc<dyn PersistenceBackend> = match data_dir {
            Some(data_dir) => {
                let directory = data_dir.join(DIRECTORY);
                create_private_dir(&directory)
                    .map_err(|e| Error::Storage(format!("{}: {e}", directory.display())))?;
                Arc::new(JsonBackend::open(directory).map_err(storage_error)?)
            }
            None => Arc::new(NoopBackend),
        };
        let store = RamStore::open(
            backend,
            PAIRINGS_STORE_KEY,
            |key: &String| key.clone(),
            |key| Ok(key.to_string()),
            |pairings| serde_json::to_vec(pairings).map_err(|e| PersistError::Serde(e.to_string())),
            |bytes| serde_json::from_slice(bytes).map_err(|e| PersistError::Serde(e.to_string())),
        )
        .map_err(storage_error)?;
        Ok(Self(Arc::new(Mutex::new(store))))
    }
}

fn storage_error(error: PersistError) -> Error {
    Error::Storage(error.to_string())
}

/// The pairings hold a private key.
#[cfg(unix)]
fn create_private_dir(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    const USER_ONLY: u32 = 0o700;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(USER_ONLY)
        .create(directory)?;
    // It may exist already.
    fs::set_permissions(directory, fs::Permissions::from_mode(USER_ONLY))
}

#[cfg(not(unix))]
fn create_private_dir(directory: &Path) -> io::Result<()> {
    fs::create_dir_all(directory)
}

impl Threading for Pairings {}

impl NoiseConfig for Pairings {
    fn read_config(&self) -> Result<NoiseConfigData, ConfigError> {
        let store = self.0.lock().expect("poisoned");
        // Nothing is paired yet if there is no row.
        Ok(store.get_ref(&ROW.to_string()).cloned().unwrap_or_default())
    }

    fn store_config(&self, pairings: &NoiseConfigData) -> Result<(), ConfigError> {
        let mut store = self.0.lock().expect("poisoned");
        store
            .insert(ROW.to_string(), pairings.clone())
            .and_then(|_| store.flush())
            .map_err(|e| ConfigError(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use crate::{bitbox::pairing::Pairings, error::Error};
    use bwk_hwi::bitbox::api::noise::{NoiseConfig, NoiseConfigData};
    use std::fs;
    use temp_dir::TempDir;

    const KEY: [u8; 32] = [7; 32];

    fn pairings() -> NoiseConfigData {
        NoiseConfigData {
            app_static_privkey: Some(KEY),
            device_static_pubkeys: vec![vec![1, 2, 3]],
        }
    }

    #[test]
    fn test_persisted() {
        let data_dir = TempDir::new().unwrap();
        let store = Pairings::open(Some(data_dir.path())).unwrap();
        let empty = store.read_config().unwrap();
        assert_eq!(empty.app_static_privkey, None);
        store.store_config(&pairings()).unwrap();
        drop(store);

        let read = Pairings::open(Some(data_dir.path()))
            .unwrap()
            .read_config()
            .unwrap();
        assert_eq!(read.app_static_privkey, Some(KEY));
        assert_eq!(read.device_static_pubkeys, [[1, 2, 3]]);
    }

    #[cfg(unix)]
    #[test]
    fn test_only_readable_by_the_user() {
        use std::os::unix::fs::PermissionsExt;

        let data_dir = TempDir::new().unwrap();
        let directory = data_dir.path().join("bitbox");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        Pairings::open(Some(data_dir.path())).unwrap();
        let mode = fs::metadata(&directory).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn test_in_memory() {
        let store = Pairings::open(None).unwrap();
        store.clone().store_config(&pairings()).unwrap();
        assert_eq!(store.read_config().unwrap().app_static_privkey, Some(KEY));
        let other = Pairings::open(None).unwrap();
        assert_eq!(other.read_config().unwrap().app_static_privkey, None);
    }

    #[test]
    fn test_corrupt() {
        for content in [
            "not json",
            r#"{"bitbox02": {"app_static_privkey": [1, 2], "device_static_pubkeys": []}}"#,
        ] {
            let data_dir = TempDir::new().unwrap();
            let directory = data_dir.path().join("bitbox");
            fs::create_dir(&directory).unwrap();
            fs::write(directory.join("pairings.json"), content).unwrap();
            assert!(matches!(
                Pairings::open(Some(data_dir.path())),
                Err(Error::Storage(_))
            ));
        }
    }

    #[test]
    fn test_unusable_directory() {
        let data_dir = TempDir::new().unwrap();
        fs::write(data_dir.path().join("bitbox"), "").unwrap();
        assert!(matches!(
            Pairings::open(Some(data_dir.path())),
            Err(Error::Storage(_))
        ));
    }
}
