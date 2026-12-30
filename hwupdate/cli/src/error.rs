use bwk_hwupdate::{error::Error, ledger::LedgerError};

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error(transparent)]
    Device(Error),
    #[error("no {0} found: connect it and unlock it, `hwupdate list` has to show it")]
    NotFound(&'static str),
    #[error("several devices are connected, choose one with --device:\n{0}")]
    Several(String),
    #[error(
        "no device found, except what may be a Jade. It may also be something else, that opening \
         its serial port could disturb: choose it with --device only if it is a Jade:\n{0}"
    )]
    OnlyCandidates(String),
    #[error("no {what} has the id '{id}', `hwupdate list` shows the ids")]
    UnknownId { what: &'static str, id: String },
    #[error("the update of the {app} app erases {lost}. Accept it with --accept-data-loss")]
    DataLoss {
        app: &'static str,
        lost: &'static str,
    },
    #[error("removing the {app} app erases {lost}. Accept it with --accept-data-loss")]
    RemovalNotAccepted { app: String, lost: &'static str },
    #[error("cannot find the home directory, to keep the data of the devices")]
    NoDataDir,
}

impl From<Error> for CliError {
    /// The library does not know the options.
    fn from(error: Error) -> Self {
        match error {
            Error::Ledger(LedgerError::DataLoss { app, lost }) => CliError::DataLoss { app, lost },
            error => CliError::Device(error),
        }
    }
}
