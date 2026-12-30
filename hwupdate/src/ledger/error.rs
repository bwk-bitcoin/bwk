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
    #[error("not enough space on the device")]
    NotEnoughSpace,
    #[error("the device answered the status {0:#06x}")]
    Status(u16),
    #[error("invalid answer from the device: {0}")]
    InvalidAnswer(String),
}
