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
    #[error("another Ledger is connected, connect the one that is being updated")]
    AnotherDevice,
    #[error("cannot find the MCU firmware to install")]
    UnknownMcu,
    #[error("the MCU was flashed several times, without success")]
    TooManyFlashes,
    #[error("not enough space on the device")]
    NotEnoughSpace,
    #[error(
        "the {app} app needs {needed_kb} kB and only {free_kb} kB are free on the device: remove \
         another app first"
    )]
    NoRoom {
        app: String,
        needed_kb: u64,
        free_kb: u64,
    },
    #[error("the app is already installed")]
    AppAlreadyInstalled,
    #[error("the app is not installed")]
    AppNotInstalled,
    #[error(
        "nothing tells the installed version of the {0} app. Remove it then install it to have the \
         latest one"
    )]
    UnknownAppVersion(&'static str),
    #[error("the update of the {app} app erases {lost}")]
    DataLoss {
        app: &'static str,
        lost: &'static str,
    },
    #[error("other apps need it, remove them first: {0}")]
    NeededBy(String),
    #[error("another app needs it, remove that one first")]
    StillNeeded,
    #[error("Ledger does not publish the {0} app for this device: its server cannot remove it")]
    NotRemovable(String),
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
    #[error("no backup of the settings of this model")]
    NoBackup,
    #[error("some settings are not restored, their backup is kept")]
    PartlyRestored,
}
