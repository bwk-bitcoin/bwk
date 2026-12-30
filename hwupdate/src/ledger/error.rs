use bwk_persist::PersistError;
use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("the device is locked")]
    Locked,
    #[error("the device is not set up")]
    NotInitialized,
    #[error("the device is in recovery mode")]
    RecoveryMode,
    #[error("the device has to show its dashboard, without any app open")]
    NotOnDashboard,
    #[error("the device is in bootloader mode, probably after an interrupted update: repair it")]
    InBootloader,
    #[error("several Ledgers are connected, only connect the one to update")]
    SeveralDevices,
    #[error("another Ledger is connected, connect the one that is being updated")]
    AnotherDevice,
    #[error("cannot find the MCU firmware to install")]
    UnknownMcu,
    #[error("the MCU was flashed several times, without success")]
    TooManyFlashes,
    #[error("not enough space on the device")]
    NotEnoughSpace,
    #[error("the app is already installed")]
    AppAlreadyInstalled,
    #[error("the app is not installed")]
    AppNotInstalled,
    #[error("the app needs another app")]
    MissingDependency,
    #[error("the device answered the status {0:#06x}")]
    Status(u16),
    #[error("invalid answer from the device: {0}")]
    InvalidAnswer(String),
    #[error("cannot connect to Ledger's server: {0}")]
    Connection(#[source] io::Error),
    #[error("cannot talk to Ledger's server: {0}")]
    WebSocket(#[source] Box<tungstenite::Error>),
    #[error("Ledger's server closed the connection too early")]
    ConnectionClosed,
    #[error("Ledger's server failed: {0}")]
    Server(String),
    #[error("unexpected message from Ledger's server: {0}")]
    UnexpectedMessage(String),
    #[error("this device is NOT genuine, Ledger's server answered '{0}'")]
    NotGenuine(String),
    #[error("cannot use the backups of the settings: {0}")]
    Backup(#[source] PersistError),
    #[error("cannot use the directory {path} for the backups: {source}")]
    BackupDir { path: String, source: io::Error },
    #[error("no backup of the settings of this model")]
    NoBackup,
    #[error("some settings are not restored, their backup is kept")]
    PartlyRestored,
}
