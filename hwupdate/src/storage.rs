//! What is kept about the devices between two runs.

use crate::error::Error;
use bwk_persist::{backend::json::JsonBackend, PersistError};
use std::{fs, io, path::Path};

/// Open a directory of `data_dir` that only the user can read.
pub fn open_private(data_dir: &Path, name: &str) -> Result<JsonBackend, Error> {
    let directory = data_dir.join(name);
    create_private_dir(&directory)
        .map_err(|e| Error::Storage(format!("{}: {e}", directory.display())))?;
    Ok(JsonBackend::open(directory)?)
}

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

impl From<PersistError> for Error {
    fn from(error: PersistError) -> Self {
        Error::Storage(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use crate::{error::Error, storage::open_private};
    use std::fs;
    use temp_dir::TempDir;

    #[cfg(unix)]
    #[test]
    fn test_only_readable_by_the_user() {
        use std::os::unix::fs::PermissionsExt;

        let data_dir = TempDir::new().unwrap();
        let mode = |name| {
            let metadata = fs::metadata(data_dir.child(name)).unwrap();
            metadata.permissions().mode() & 0o777
        };
        open_private(data_dir.path(), "new").unwrap();
        assert_eq!(mode("new"), 0o700);

        let existing = data_dir.child("existing");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
        open_private(data_dir.path(), "existing").unwrap();
        assert_eq!(mode("existing"), 0o700);
    }

    #[test]
    fn test_unusable_directory() {
        let data_dir = TempDir::new().unwrap();
        let file = data_dir.child("file");
        fs::write(&file, "").unwrap();
        assert!(matches!(
            open_private(data_dir.path(), "file"),
            Err(Error::Storage(message)) if message.starts_with(&file.display().to_string())
        ));
    }
}
