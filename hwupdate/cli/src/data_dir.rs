use crate::error::CliError;
use std::{env, path::PathBuf};

const NAME: &str = "hwupdate";

/// In the standard data directory of the platform.
pub fn data_dir() -> Result<PathBuf, CliError> {
    base_dir()
        .filter(|base| base.is_absolute())
        .map(|base| base.join(NAME))
        .ok_or(CliError::NoDataDir)
}

/// Not the roaming directory: the pairings are for this computer.
#[cfg(windows)]
fn base_dir() -> Option<PathBuf> {
    env::var_os("LOCALAPPDATA").map(PathBuf::from)
}

#[cfg(target_os = "macos")]
fn base_dir() -> Option<PathBuf> {
    env::home_dir().map(|home| home.join("Library/Application Support"))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn base_dir() -> Option<PathBuf> {
    xdg_data_home(
        env::var_os("XDG_DATA_HOME").map(PathBuf::from),
        env::home_dir(),
    )
}

/// The XDG base directory specification ignores a relative path.
#[cfg(not(any(windows, target_os = "macos")))]
fn xdg_data_home(data_home: Option<PathBuf>, home: Option<PathBuf>) -> Option<PathBuf> {
    data_home
        .filter(|path| path.is_absolute())
        .or_else(|| home.map(|home| home.join(".local/share")))
}

#[cfg(all(test, not(any(windows, target_os = "macos"))))]
mod tests {
    use crate::data_dir::xdg_data_home;
    use std::path::PathBuf;

    #[test]
    fn test_xdg_data_home() {
        let home = Some("/home/user");
        for (data_home, home, expected) in [
            (Some("/data"), home, Some("/data")),
            (Some("data"), home, Some("/home/user/.local/share")),
            (Some(""), home, Some("/home/user/.local/share")),
            (None, home, Some("/home/user/.local/share")),
            (None, None, None),
        ] {
            assert_eq!(
                xdg_data_home(data_home.map(PathBuf::from), home.map(PathBuf::from)),
                expected.map(PathBuf::from)
            );
        }
    }
}
