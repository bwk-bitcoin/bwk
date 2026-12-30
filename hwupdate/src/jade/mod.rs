pub mod releases;
mod update;

use crate::{
    error::Error,
    jade::releases::FirmwareServer,
    update::{DeviceInfo, Mode, UpdateCheck},
    version::Version,
};
use bwk_hwi::jade::{
    self,
    api::{ErrorCode, GetInfoResponse, JadeState},
    pinserver, JadeError, SerialTransport, TransportError,
};
use std::{cmp::Ordering, io, time::Duration};

/// The PIN server a Jade uses by default. We only relay its requests to this one, so that a device
/// cannot make this computer send requests anywhere else.
const PIN_SERVER_URLS: [&str; 2] = ["https://j8d.io/get_pin", "https://j8d.io/set_pin"];
/// The device answers this request at once.
const INFO_TIMEOUT: Duration = Duration::from_secs(10);

/// A serial port that may be a Jade, see [`Device::is_candidate`](crate::device::Device::is_candidate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jade {
    pub port: String,
}

impl Jade {
    pub fn list() -> Result<Vec<Self>, Error> {
        let ports = SerialTransport::enumerate_potential_ports()
            .map_err(|e| Error::Serial(e.to_string()))?;
        Ok(ports
            .into_iter()
            .filter(|port| !is_dial_in(port))
            .map(|port| Self { port })
            .collect())
    }

    /// Opens the port: do not call it on a port used by something else than a Jade.
    pub fn info(&self) -> Result<DeviceInfo, Error> {
        let info = self.open()?.get_info_with_timeout(INFO_TIMEOUT)?;
        let hardware = Hardware::new(&info)?;
        Ok(DeviceInfo {
            model: hardware.name(),
            mode: Mode::Normal,
            version: Some(info.jade_version),
            bootloader_version: None,
            initialized: Some(info.jade_state != JadeState::Uninit),
            locked: Some(info.jade_state == JadeState::Locked),
        })
    }

    pub fn check(&self) -> Result<UpdateCheck, Error> {
        self.check_from(&FirmwareServer::default())
    }

    fn check_from(&self, server: &FirmwareServer) -> Result<UpdateCheck, Error> {
        let info = self.open()?.get_info_with_timeout(INFO_TIMEOUT)?;
        let hardware = Hardware::new(&info)?;
        let latest = server.latest(&hardware.target, &hardware.config)?;
        Ok(UpdateCheck {
            update_available: compare(&info.jade_version, latest.version)
                .map(|installed| installed == Ordering::Less),
            installed: Some(info.jade_version),
            latest: latest.version.to_string(),
            hash: Some(latest.firmware_hash.to_string()),
            release_notes: None,
        })
    }

    fn open(&self) -> Result<jade::Jade<SerialTransport>, Error> {
        let transport = SerialTransport::new(self.port.clone()).map_err(JadeError::from)?;
        let urls = PIN_SERVER_URLS.map(str::to_string).to_vec();
        Ok(jade::Jade::new(transport).with_pin_server_urls(urls))
    }
}

/// Compare an installed version to a release. `None` if it is a development or beta build of this
/// same release (`1.0.36-3-gabcdef` or `1.0.39-beta2`), or not a version.
fn compare(installed: &str, release: Version) -> Option<Ordering> {
    let (version, is_release) = match installed.split_once(['-', '+']) {
        Some((version, _)) => (version, false),
        None => (installed, true),
    };
    match version.parse::<Version>().ok()?.cmp(&release) {
        Ordering::Equal if !is_release => None,
        ordering => Some(ordering),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Model {
    Jade,
    JadeV1Dot1,
    JadePlus,
    JadeCore,
}

impl Model {
    /// `None` for the boards that are not made by Blockstream, whose firmware is not published.
    pub fn from_board_type(board_type: &str) -> Option<Self> {
        match board_type {
            "JADE" => Some(Model::Jade),
            "JADE_V1.1" => Some(Model::JadeV1Dot1),
            "JADE_V2" => Some(Model::JadePlus),
            "JADE_V2C" => Some(Model::JadeCore),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Model::Jade => "Jade",
            Model::JadeV1Dot1 => "Jade v1.1",
            Model::JadePlus => "Jade Plus",
            Model::JadeCore => "Jade Core",
        }
    }

    /// Its directory on the firmware server.
    fn target(&self) -> &'static str {
        match self {
            Model::Jade => "jade",
            Model::JadeV1Dot1 => "jade1.1",
            Model::JadePlus => "jade2.0",
            Model::JadeCore => "jade2.0c",
        }
    }
}

/// What the firmware has to match.
#[derive(Debug, PartialEq, Eq)]
struct Hardware {
    model: Model,
    target: String,
    /// `BLE` or `NORADIO`.
    config: String,
}

impl Hardware {
    fn new(info: &GetInfoResponse) -> Result<Self, Error> {
        // The firmwares without a board type only run on the first Jade.
        let board_type = info.board_type.as_deref().unwrap_or("JADE");
        let model = Model::from_board_type(board_type)
            .ok_or_else(|| Error::Unsupported(format!("the board {board_type}")))?;
        let target = match info.jade_features.as_deref() {
            Some("SB") => model.target().to_string(),
            Some("DEV") => format!("{}dev", model.target()),
            features => {
                return Err(Error::Unsupported(format!(
                    "a Jade with the features {features:?}"
                )))
            }
        };
        let config = info
            .jade_config
            .clone()
            .ok_or_else(|| Error::Unsupported("a Jade that does not tell its config".into()))?;
        Ok(Self {
            model,
            target,
            config,
        })
    }

    fn name(&self) -> String {
        format!("{} ({})", self.model.name(), self.config)
    }
}

impl From<JadeError> for Error {
    fn from(e: JadeError) -> Self {
        match e {
            JadeError::Transport(TransportError::Io(e)) if e.kind() == io::ErrorKind::TimedOut => {
                Error::Timeout("waiting for an answer of the Jade")
            }
            JadeError::Transport(e @ (TransportError::Io(_) | TransportError::Serial(_))) => {
                Error::Serial(e.to_string())
            }
            JadeError::Transport(e) => Error::Device(format!("an invalid message ({e})")),
            JadeError::Rpc(e) if e.code == ErrorCode::UserCancelled as i32 => {
                Error::RefusedOnDevice
            }
            JadeError::Rpc(e) => Error::Device(describe(e)),
            JadeError::PinServer(pinserver::Error::UrlNotAllowed(url)) => {
                Error::Unsupported(format!(
                    "a Jade set up with another PIN server than the one of Blockstream ({url})"
                ))
            }
            JadeError::PinServer(pinserver::Error::Client(source)) => Error::Http {
                url: "the PIN server".to_string(),
                source,
            },
            JadeError::PinServer(e) => Error::Device(format!("an invalid PIN request ({e:?})")),
            JadeError::HandShakeRefused => Error::Device(
                "wrong PIN. It erases its wallet after 3 wrong ones in a row".to_string(),
            ),
            JadeError::RequestRefused(method) => Error::Device(format!("no to {method}")),
        }
    }
}

fn describe(e: jade::api::Error) -> String {
    let message = e.message.unwrap_or_else(|| format!("error {}", e.code));
    match e.data {
        Some(data) if !data.is_empty() => {
            format!("{message} ({})", String::from_utf8_lossy(&data))
        }
        _ => message,
    }
}

/// macOS lists each port twice, and opening the `tty` one blocks until a carrier is detected.
fn is_dial_in(port: &str) -> bool {
    port.starts_with("/dev/tty.")
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        jade::{compare, is_dial_in, Hardware, Model},
        version::Version,
    };
    use bwk_hwi::jade::{
        api::{self, GetInfoResponse, JadeNetworks, JadeState},
        pinserver, JadeError, TransportError,
    };
    use std::{cmp::Ordering, io};

    #[test]
    fn test_is_dial_in() {
        assert!(is_dial_in("/dev/tty.usbmodem1101"));
        for port in ["/dev/cu.usbmodem1101", "/dev/ttyACM0", "COM3"] {
            assert!(!is_dial_in(port));
        }
    }

    #[test]
    fn test_compare() {
        let release = Version::new(1, 0, 39);
        for (installed, ordering) in [
            ("1.0.38", Some(Ordering::Less)),
            ("1.0.38-5-gabcdef-dirty", Some(Ordering::Less)),
            ("1.0.39", Some(Ordering::Equal)),
            ("1.0.39-beta2", None),
            ("1.0.39-3-gabcdef", None),
            ("1.0.40", Some(Ordering::Greater)),
            ("1.0.40-beta1", Some(Ordering::Greater)),
            ("abcdef", None),
            ("", None),
        ] {
            assert_eq!(compare(installed, release), ordering, "{installed}");
        }
    }

    fn info(board_type: Option<&str>, features: Option<&str>) -> GetInfoResponse {
        GetInfoResponse {
            jade_version: "1.0.36".to_string(),
            jade_state: JadeState::Ready,
            jade_networks: JadeNetworks::All,
            board_type: board_type.map(str::to_string),
            jade_config: Some("BLE".to_string()),
            jade_features: features.map(str::to_string),
            jade_ota_max_chunk: Some(4096),
            efusemac: None,
        }
    }

    #[test]
    fn test_hardware() {
        for (board_type, model, target) in [
            (None, Model::Jade, "jade"),
            (Some("JADE"), Model::Jade, "jade"),
            (Some("JADE_V1.1"), Model::JadeV1Dot1, "jade1.1"),
            (Some("JADE_V2"), Model::JadePlus, "jade2.0"),
            (Some("JADE_V2C"), Model::JadeCore, "jade2.0c"),
        ] {
            for (features, suffix) in [("SB", ""), ("DEV", "dev")] {
                assert_eq!(
                    Hardware::new(&info(board_type, Some(features))).unwrap(),
                    Hardware {
                        model,
                        target: format!("{target}{suffix}"),
                        config: "BLE".to_string(),
                    }
                );
            }
        }
    }

    #[test]
    fn test_unsupported_hardware() {
        let mut no_config = info(Some("JADE"), Some("SB"));
        no_config.jade_config = None;
        for info in [
            info(Some("M5FIRE"), Some("SB")),
            info(Some("jade"), Some("SB")),
            info(Some("JADE"), Some("OTHER")),
            info(Some("JADE"), None),
            no_config,
        ] {
            assert!(matches!(Hardware::new(&info), Err(Error::Unsupported(_))));
        }
    }

    #[test]
    fn test_errors() {
        let rpc = |code: api::ErrorCode, data: Option<&[u8]>| {
            Error::from(JadeError::Rpc(api::Error {
                code: code as i32,
                message: Some("Error completing OTA".to_string()),
                data: data.map(<[u8]>::to_vec),
            }))
        };
        assert!(matches!(
            rpc(api::ErrorCode::UserCancelled, Some(b"ERR_USERDECLINED")),
            Error::RefusedOnDevice
        ));
        assert!(matches!(
            rpc(api::ErrorCode::InternalError, Some(b"ERR_WRITE")),
            Error::Device(message) if message == "Error completing OTA (ERR_WRITE)"
        ));
        assert!(matches!(
            rpc(api::ErrorCode::InternalError, None),
            Error::Device(message) if message == "Error completing OTA"
        ));
        let io = |kind: io::ErrorKind| {
            Error::from(JadeError::Transport(TransportError::Io(kind.into())))
        };
        assert!(matches!(io(io::ErrorKind::TimedOut), Error::Timeout(_)));
        assert!(matches!(io(io::ErrorKind::BrokenPipe), Error::Serial(_)));
        let url = pinserver::Error::UrlNotAllowed("https://pin.example.com".to_string());
        assert!(matches!(
            Error::from(JadeError::PinServer(url)),
            Error::Unsupported(message) if message.contains("https://pin.example.com")
        ));
    }
}
