#[cfg(feature = "ledger")]
use crate::ledger::LedgerError;
use bitcoin::hashes::sha256;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("request to {url} failed: {source}")]
    Http { url: String, source: ureq::Error },
    #[error("the answer of {url} is over {max_size} bytes")]
    TooBig { url: String, max_size: u64 },
    #[error("unexpected answer from {url}: {source}")]
    Json {
        url: String,
        source: serde_json::Error,
    },
    #[error("the file at {url} has the hash {actual}, {expected} was published")]
    WrongHash {
        url: String,
        expected: sha256::Hash,
        actual: sha256::Hash,
    },
    #[error("invalid version '{0}'")]
    InvalidVersion(String),
    #[error("no release found for {0}")]
    NoRelease(String),
    #[error("cannot read the list of releases: {0}")]
    InvalidReleases(String),
    #[error("the installed version, {installed}, may be newer than the latest release, {latest}")]
    Downgrade { installed: String, latest: String },
    #[error("invalid firmware: {0}")]
    InvalidFirmware(String),
    #[error("not supported: {0}")]
    Unsupported(String),
    #[error("the device is not connected")]
    DeviceNotFound,
    #[error("several {0} are connected, keep only the one to update")]
    SeveralDevices(&'static str),
    #[error("timeout {0}")]
    Timeout(&'static str),
    #[error("refused on the device")]
    RefusedOnDevice,
    #[error("the device still runs {0} after the update")]
    NotUpdated(String),
    #[error("cannot talk to the device: {0}")]
    Communication(String),
    #[error("the device answered: {0}")]
    Device(String),
    #[error("cannot use the data kept about the device: {0}")]
    Storage(String),
    #[cfg(feature = "hidapi")]
    #[error("cannot access the USB devices: {0}")]
    Hid(#[from] hidapi::HidError),
    #[cfg(feature = "ledger")]
    #[error(transparent)]
    Ledger(#[from] LedgerError),
    #[error("cannot access the serial ports: {0}")]
    Serial(String),
}
