//! The messages exchanged with a Trezor.

use crate::{
    error::Error,
    trezor::{model::safe_7, state::State, Trezor},
    update::Mode,
};
use bwk_hwi::trezor::{
    self,
    protos::{failure::FailureType, Failure, GetFeatures, Initialize, MessageType},
    Connection, ProtoMessage, TrezorMessage,
};
use std::time::Duration;

const FEATURES_TIMEOUT: Duration = Duration::from_secs(5);

/// The connected Trezors.
pub trait Usb {
    fn list(&mut self) -> Result<Vec<Trezor>, Error>;
    fn open(&mut self, trezor: &Trezor) -> Result<Box<dyn Channel>, Error>;
}

/// An open Trezor.
pub trait Channel {
    fn call(&mut self, message: ProtoMessage, timeout: Duration) -> Result<ProtoMessage, Error>;
}

pub struct RealUsb;

impl Usb for RealUsb {
    fn list(&mut self) -> Result<Vec<Trezor>, Error> {
        Trezor::list()
    }

    fn open(&mut self, trezor: &Trezor) -> Result<Box<dyn Channel>, Error> {
        Ok(Box::new(Connection::open(&trezor.usb)?))
    }
}

impl Channel for Connection {
    fn call(&mut self, message: ProtoMessage, timeout: Duration) -> Result<ProtoMessage, Error> {
        Ok(Connection::call(self, message, timeout)?)
    }
}

impl From<trezor::Error> for Error {
    fn from(error: trezor::Error) -> Self {
        match error {
            trezor::Error::NotConnected => Error::DeviceNotFound,
            trezor::Error::Timeout => Error::Timeout("waiting for the answer of the Trezor"),
            error => Error::Communication(error.to_string()),
        }
    }
}

pub struct Session {
    channel: Box<dyn Channel>,
    mode: Mode,
}

impl Session {
    pub fn open(usb: &mut impl Usb, trezor: &Trezor) -> Result<Self, Error> {
        let mode = trezor.mode().ok_or_else(|| {
            Error::Unsupported(
                "this Trezor Model One is too old, update it with Trezor Suite first".to_string(),
            )
        })?;
        Ok(Self {
            channel: usb.open(trezor)?,
            mode,
        })
    }

    /// Nothing has to be confirmed on the device.
    pub fn state(&mut self) -> Result<State, Error> {
        let features = match self.mode {
            // It would end the session of another program.
            Mode::Normal => self.call(&GetFeatures::new(), FEATURES_TIMEOUT),
            // The bootloader of the Model One needs it before an update.
            Mode::Bootloader | Mode::Updater => self.call(&Initialize::new(), FEATURES_TIMEOUT),
        }?;
        State::new(&parse(features, MessageType::MessageType_Features)?)
    }

    /// Send a message and wait for its answer. A `Failure` is an error.
    pub fn call<M: TrezorMessage>(
        &mut self,
        message: &M,
        timeout: Duration,
    ) -> Result<ProtoMessage, Error> {
        let payload = message
            .write_to_bytes()
            .map_err(|e| Error::Communication(e.to_string()))?;
        let answer = self
            .channel
            .call(ProtoMessage::new(M::MESSAGE_TYPE, payload), timeout)?;
        match answer.message_type() {
            MessageType::MessageType_Failure => {
                Err(failure(&parse(answer, MessageType::MessageType_Failure)?))
            }
            _ => Ok(answer),
        }
    }
}

/// Fail if the message does not have the type `expected`.
pub fn parse<M: TrezorMessage>(message: ProtoMessage, expected: MessageType) -> Result<M, Error> {
    match message.message_type() {
        found if found == expected => message
            .into_message()
            .map_err(|e| Error::Communication(e.to_string())),
        found => Err(Error::Communication(format!(
            "unexpected answer {found:?}, instead of {expected:?}"
        ))),
    }
}

fn failure(failure: &Failure) -> Error {
    match failure.code() {
        FailureType::Failure_ActionCancelled | FailureType::Failure_PinCancelled => {
            Error::RefusedOnDevice
        }
        // Only the Safe 7 speaks another protocol.
        FailureType::Failure_InvalidProtocol => safe_7(),
        code if failure.message().is_empty() => Error::Device(format!("{code:?}")),
        _ => Error::Device(failure.message().to_string()),
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        trezor::session::{failure, parse},
    };
    use bwk_hwi::trezor::{
        protos::{failure::FailureType, Failure, MessageType, Success},
        ProtoMessage,
    };

    fn error(code: FailureType, message: &str) -> Error {
        let mut answer = Failure::new();
        answer.set_code(code);
        answer.set_message(message.to_string());
        failure(&answer)
    }

    #[test]
    fn test_failure() {
        for code in [
            FailureType::Failure_ActionCancelled,
            FailureType::Failure_PinCancelled,
        ] {
            assert!(matches!(error(code, "Cancelled"), Error::RefusedOnDevice));
        }
        assert!(matches!(
            error(FailureType::Failure_InvalidProtocol, ""),
            Error::Unsupported(e) if e.contains("Safe 7")
        ));
        assert!(matches!(
            error(FailureType::Failure_ProcessError, "Wrong model"),
            Error::Device(e) if e == "Wrong model"
        ));
        assert!(matches!(
            error(FailureType::Failure_ProcessError, ""),
            Error::Device(e) if e == "Failure_ProcessError"
        ));
    }

    #[test]
    fn test_parse_unexpected_answer() {
        let message = ProtoMessage::new(MessageType::MessageType_ButtonRequest, Vec::new());
        assert!(matches!(
            parse::<Success>(message, MessageType::MessageType_Success),
            Err(Error::Communication(e)) if e.contains("ButtonRequest")
        ));
    }
}
