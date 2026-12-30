//! Relay the commands of Ledger's server, an HSM, to the device.
//!
//! Ported from https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/socket/index.ts

use crate::{
    error::Error,
    ledger::{
        apdu::{
            Exchange, ANSWER_TIMEOUT, SW_CONDITIONS_NOT_SATISFIED, SW_LOCKED, SW_NOT_ENOUGH_SPACE,
            SW_OK, SW_USER_REFUSED,
        },
        api::{AppInfo, OsuFirmware, LIVE_COMMON_VERSION},
        error::LedgerError,
    },
    update::{Confirmation, Event, Stage},
};
use bitcoin::hex::{DisplayHex, FromHex};
use rustls::{
    crypto::aws_lc_rs, pki_types::ServerName, ClientConfig, ClientConnection, RootCertStore,
    StreamOwned,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    sync::Arc,
    time::Duration,
};
use tungstenite::{error::ProtocolError, HandshakeError, Message, WebSocket};

const HOST: &str = "scriptrunner.api.live.ledger.com";
const PORT: u16 = 443;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the server can take to send its next command.
const SERVER_TIMEOUT: Duration = Duration::from_secs(120);

/// The command that asks the user to let Ledger's server manage the device.
const OPEN_SECURE_CHANNEL: [u8; 2] = [0xe0, 0x51];
const APDU_HEADER_SIZE: usize = 4;

/// What to ask to the server.
#[derive(Debug, Clone, Copy)]
pub enum Session<'a> {
    Genuine {
        target_id: u32,
        perso: &'a str,
    },
    InstallApp {
        target_id: u32,
        app: &'a AppInfo,
    },
    /// By installing what removes it.
    RemoveApp {
        target_id: u32,
        app: &'a AppInfo,
        delete: &'a str,
    },
    InstallUpdater {
        target_id: u32,
        osu: &'a OsuFirmware,
    },
    /// After the updater, if it does not do it.
    InstallFirmware {
        target_id: u32,
        perso: &'a str,
        firmware: &'a str,
        firmware_key: &'a str,
    },
    /// Of the MCU or of its bootloader, on a device in bootloader mode.
    Flash {
        target_id: u32,
        version: &'a str,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HsmEvent {
    PermissionRequested,
    /// How many commands the device executed, once the server has sent them all.
    Progress {
        done: usize,
        total: usize,
    },
}

impl HsmEvent {
    pub fn for_stage(self, stage: Stage) -> Event {
        match self {
            HsmEvent::PermissionRequested => Event::Confirm {
                reason: Confirmation::VendorAccess,
                compare: None,
            },
            HsmEvent::Progress { done, total } => Event::Progress {
                stage,
                done: done as u64,
                total: total as u64,
            },
        }
    }
}

pub trait Hsm {
    /// Returns what the server answers at the end of the session, if anything.
    fn run(
        &self,
        device: &dyn Exchange,
        session: Session,
        on_event: &mut dyn FnMut(HsmEvent),
    ) -> Result<Option<String>, Error>;
}

pub struct LedgerHsm;

impl Hsm for LedgerHsm {
    fn run(
        &self,
        device: &dyn Exchange,
        session: Session,
        on_event: &mut dyn FnMut(HsmEvent),
    ) -> Result<Option<String>, Error> {
        // The parameters can hold secrets, they are never logged.
        log::debug!("connect to {HOST} for {}", session.endpoint());
        connect(&session.url())
            .and_then(|socket| relay(socket, device, &session, on_event))
            .map_err(|error| session.explain(error))
    }
}

impl Session<'_> {
    fn endpoint(&self) -> &'static str {
        match self {
            Session::Genuine { .. } => "genuine",
            Session::InstallApp { .. }
            | Session::RemoveApp { .. }
            | Session::InstallUpdater { .. }
            | Session::InstallFirmware { .. } => "install",
            Session::Flash { .. } => "mcu",
        }
    }

    fn url(&self) -> String {
        let mut query = form_urlencoded::Serializer::new(String::new());
        match self {
            Session::Genuine { target_id, perso } => query
                .append_pair("targetId", &target_id.to_string())
                .append_pair("perso", perso),
            Session::InstallApp { target_id, app } => query
                .append_pair("targetId", &target_id.to_string())
                .append_pair("perso", &app.perso)
                .append_pair("deleteKey", &app.delete_key)
                .append_pair("firmware", &app.firmware)
                .append_pair("firmwareKey", &app.firmware_key)
                .append_pair("hash", &app.hash),
            Session::RemoveApp {
                target_id,
                app,
                delete,
            } => query
                .append_pair("targetId", &target_id.to_string())
                .append_pair("perso", &app.perso)
                .append_pair("deleteKey", &app.delete_key)
                .append_pair("firmware", delete)
                .append_pair("firmwareKey", &app.delete_key)
                .append_pair("hash", &app.hash),
            Session::InstallUpdater { target_id, osu } => query
                .append_pair("targetId", &target_id.to_string())
                .append_pair("firmware", &osu.firmware)
                .append_pair("perso", &osu.perso)
                .append_pair("firmwareKey", &osu.firmware_key),
            Session::InstallFirmware {
                target_id,
                perso,
                firmware,
                firmware_key,
            } => query
                .append_pair("targetId", &target_id.to_string())
                .append_pair("firmware", firmware)
                .append_pair("perso", perso)
                .append_pair("firmwareKey", firmware_key),
            Session::Flash { target_id, version } => query
                .append_pair("targetId", &target_id.to_string())
                .append_pair("version", version),
        };
        query.append_pair("livecommonversion", LIVE_COMMON_VERSION);
        format!("wss://{HOST}/update/{}?{}", self.endpoint(), query.finish())
    }
}

impl Session<'_> {
    /// Whether the user has to accept what the server sends. The device only asks once it has
    /// everything, on the last two commands.
    fn needs_approval(&self) -> bool {
        matches!(self, Session::InstallUpdater { .. })
    }

    /// What an error means depends on what was asked.
    fn explain(&self, error: Error) -> Error {
        let explain = match self {
            Session::Genuine { .. } => return error,
            Session::InstallApp { .. } => app_error,
            Session::RemoveApp { .. } => removal_error,
            Session::InstallUpdater { .. }
            | Session::InstallFirmware { .. }
            | Session::Flash { .. } => firmware_error,
        };
        let status = match &error {
            Error::Ledger(LedgerError::Status(status)) => Some(*status),
            Error::Ledger(LedgerError::Server(message)) => {
                if message.starts_with("invalid literal") {
                    return LedgerError::NotOnDashboard.into();
                }
                last_status(message)
            }
            _ => None,
        };
        status.and_then(explain).unwrap_or(error)
    }
}

/// Same as `remapSocketError` in Ledger Live, except that a refusal is not taken for a lack of
/// space: https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/manager/api.ts
fn app_error(status: u16) -> Option<Error> {
    match status {
        0x6a80 | 0x6a81 | 0x6a8e | 0x6a8f => Some(LedgerError::AppAlreadyInstalled.into()),
        0x6a83 | 0x6811 => Some(LedgerError::MissingDependency.into()),
        0x6982 | 0x5303 | SW_LOCKED => Some(LedgerError::Locked.into()),
        0x6a84 | 0x6a85 | 0x5103 | SW_NOT_ENOUGH_SPACE => Some(LedgerError::NotEnoughSpace.into()),
        SW_CONDITIONS_NOT_SATISFIED | SW_USER_REFUSED => Some(Error::RefusedOnDevice),
        _ => None,
    }
}

/// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/hw/uninstallApp.ts
fn removal_error(status: u16) -> Option<Error> {
    match status {
        0x6a83 => Some(LedgerError::StillNeeded.into()),
        status => app_error(status),
    }
}

/// Same as `remapSocketFirmwareError` in Ledger Live:
/// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/deviceSDK/commands/firmwareUpdate/installFirmware.ts
fn firmware_error(status: u16) -> Option<Error> {
    match status {
        0x6982 | 0x5303 | SW_LOCKED => Some(LedgerError::Locked.into()),
        0x6a84 | 0x5103 => Some(LedgerError::NotEnoughSpace.into()),
        0x6a85 | SW_NOT_ENOUGH_SPACE | SW_CONDITIONS_NOT_SATISFIED | SW_USER_REFUSED => {
            Some(Error::RefusedOnDevice)
        }
        _ => None,
    }
}

/// The server ends its errors with the status of the device.
fn last_status(message: &str) -> Option<u16> {
    let status = message.get(message.len().checked_sub(4)?..)?;
    u16::from_str_radix(status, 16).ok()
}

type TlsStream = StreamOwned<ClientConnection, TcpStream>;

fn connect(url: &str) -> Result<WebSocket<TlsStream>, Error> {
    let stream = connect_tls().map_err(LedgerError::Connection)?;
    match tungstenite::client(url, stream) {
        Ok((socket, _)) => Ok(socket),
        Err(HandshakeError::Failure(error)) => Err(websocket_error(error)),
        Err(HandshakeError::Interrupted(_)) => Err(SERVER_TIMED_OUT),
    }
}

fn connect_tls() -> io::Result<TlsStream> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    // Not the default provider: finding it panics if other crates enable several.
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(HOST).map_err(io::Error::other)?;
    let connection = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
    let stream = connect_tcp()?;
    stream.set_read_timeout(Some(SERVER_TIMEOUT))?;
    stream.set_write_timeout(Some(SERVER_TIMEOUT))?;
    Ok(StreamOwned::new(connection, stream))
}

fn connect_tcp() -> io::Result<TcpStream> {
    let mut error = io::Error::new(ErrorKind::NotFound, "no address");
    for address in (HOST, PORT).to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(e) => error = e,
        }
    }
    Err(error)
}

const SERVER_TIMED_OUT: Error = Error::Timeout("waiting for Ledger's server");

fn websocket_error(error: tungstenite::Error) -> Error {
    match error {
        tungstenite::Error::Io(e)
            if [ErrorKind::WouldBlock, ErrorKind::TimedOut].contains(&e.kind()) =>
        {
            SERVER_TIMED_OUT
        }
        error => LedgerError::WebSocket(Box::new(error)).into(),
    }
}

fn is_closed(error: &tungstenite::Error) -> bool {
    match error {
        tungstenite::Error::ConnectionClosed
        | tungstenite::Error::AlreadyClosed
        | tungstenite::Error::Protocol(ProtocolError::ResetWithoutClosingHandshake) => true,
        tungstenite::Error::Io(e) => {
            [ErrorKind::UnexpectedEof, ErrorKind::ConnectionReset].contains(&e.kind())
        }
        _ => false,
    }
}

#[derive(Debug, Deserialize)]
struct ServerMessage {
    query: String,
    #[serde(default)]
    nonce: Value,
    #[serde(default)]
    data: Value,
    #[serde(default)]
    result: Value,
}

/// The server usually sends a few single commands, then all the others at once or a result.
fn relay<S: Read + Write>(
    mut socket: WebSocket<S>,
    device: &dyn Exchange,
    session: &Session,
    on_event: &mut dyn FnMut(HsmEvent),
) -> Result<Option<String>, Error> {
    // The server does not tell why it closes the connection: it is the last error of the device.
    let mut device_error = None;
    loop {
        let message = match socket.read() {
            Ok(Message::Text(text)) => parse_message(text.as_str())?,
            Ok(Message::Close(_)) => return Err(closed(device_error)),
            // Tungstenite answers the pings.
            Ok(_) => continue,
            Err(error) if is_closed(&error) => return Err(closed(device_error)),
            Err(error) => return Err(websocket_error(error)),
        };
        device_error = None;
        match message.query.as_str() {
            "exchange" => {
                let answer = exchange(&message, device, on_event)?;
                device_error = answer.error;
                socket
                    .send(Message::text(answer.response.to_string()))
                    .map_err(websocket_error)?;
            }
            "bulk" => {
                // The server has nothing more to say, it is not needed anymore.
                close(&mut socket);
                bulk(&message, device, session.needs_approval(), on_event)?;
                return Ok(None);
            }
            "success" => {
                close(&mut socket);
                return Ok(text(&message.result).or_else(|| text(&message.data)));
            }
            "error" => {
                let error = text(&message.data).unwrap_or_else(|| "no details".to_string());
                return Err(LedgerError::Server(error).into());
            }
            "warning" => log::warn!("warning of Ledger's server: {}", message.data),
            query => log::warn!("unknown message of Ledger's server: {query}"),
        }
    }
}

fn closed(device_error: Option<LedgerError>) -> Error {
    device_error.unwrap_or(LedgerError::ConnectionClosed).into()
}

fn close<S: Read + Write>(socket: &mut WebSocket<S>) {
    if let Err(error) = socket.close(None) {
        log::debug!("cannot close the connection to Ledger's server: {error}");
    }
}

fn parse_message(text: &str) -> Result<ServerMessage, Error> {
    serde_json::from_str(text).map_err(|error| unexpected(error.to_string()))
}

fn unexpected(message: String) -> Error {
    LedgerError::UnexpectedMessage(message).into()
}

fn text(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        value => Some(value.to_string()),
    }
}

fn parse_apdu(value: &Value) -> Result<Vec<u8>, Error> {
    let hex = value
        .as_str()
        .ok_or_else(|| unexpected(format!("the command {value} is not a string")))?;
    let apdu = Vec::from_hex(hex)
        .map_err(|error| unexpected(format!("the command '{hex}' is not hex: {error}")))?;
    if apdu.len() < APDU_HEADER_SIZE {
        return Err(unexpected(format!("the command '{hex}' is too short")));
    }
    Ok(apdu)
}

struct ExchangeAnswer {
    response: Value,
    error: Option<LedgerError>,
}

fn exchange(
    message: &ServerMessage,
    device: &dyn Exchange,
    on_event: &mut dyn FnMut(HsmEvent),
) -> Result<ExchangeAnswer, Error> {
    let apdu = parse_apdu(&message.data)?;
    let asks_permission = apdu.starts_with(&OPEN_SECURE_CHANNEL);
    if asks_permission {
        on_event(HsmEvent::PermissionRequested);
    }
    let answer = device.exchange(&apdu, (!asks_permission).then_some(ANSWER_TIMEOUT))?;
    let error = match answer.status {
        SW_OK => None,
        SW_LOCKED => return Err(LedgerError::Locked.into()),
        SW_USER_REFUSED | SW_CONDITIONS_NOT_SATISFIED if asks_permission => {
            return Err(Error::RefusedOnDevice)
        }
        status => Some(LedgerError::Status(status)),
    };
    Ok(ExchangeAnswer {
        // The server only expects the data, without the status.
        response: json!({
            "nonce": message.nonce,
            "response": if error.is_none() { "success" } else { "error" },
            "data": answer.data.to_lower_hex_string(),
        }),
        error,
    })
}

fn bulk(
    message: &ServerMessage,
    device: &dyn Exchange,
    needs_approval: bool,
    on_event: &mut dyn FnMut(HsmEvent),
) -> Result<(), Error> {
    let commands = message
        .data
        .as_array()
        .ok_or_else(|| unexpected("a list of commands was expected".to_string()))?;
    // All are checked before any is sent. The list can end with empty ones.
    let apdus = commands
        .iter()
        .filter(|command| command.as_str() != Some(""))
        .map(parse_apdu)
        .collect::<Result<Vec<_>, _>>()?;
    let total = apdus.len();
    on_event(HsmEvent::Progress { done: 0, total });
    for (i, apdu) in apdus.iter().enumerate() {
        let waits_for_user = needs_approval && i + 2 >= total;
        let answer = device.exchange(apdu, (!waits_for_user).then_some(ANSWER_TIMEOUT))?;
        if answer.status != SW_OK {
            return Err(LedgerError::Status(answer.status).into());
        }
        on_event(HsmEvent::Progress { done: i + 1, total });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            apdu::ANSWER_TIMEOUT,
            error::LedgerError,
            hsm::{relay, HsmEvent, Session},
            test_utils::{app_info, osu_firmware, MockDevice},
        },
    };
    use serde_json::{json, Value};
    use std::{
        net::{TcpListener, TcpStream},
        thread::{self, JoinHandle},
    };
    use tungstenite::{Message, WebSocket};

    struct Server {
        socket: WebSocket<TcpStream>,
        answers: JoinHandle<Vec<Value>>,
    }

    /// Sends each message once the previous one is answered, then closes the connection.
    fn serve(messages: Vec<Value>) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let answers = thread::spawn(move || {
            let mut socket = tungstenite::accept(listener.accept().unwrap().0).unwrap();
            let mut answers = Vec::new();
            for message in messages {
                socket.send(Message::text(message.to_string())).unwrap();
                if message["query"] != "exchange" {
                    continue;
                }
                match socket.read() {
                    Ok(Message::Text(text)) => {
                        answers.push(serde_json::from_str(text.as_str()).unwrap())
                    }
                    _ => return answers,
                }
            }
            answers
        });
        let stream = TcpStream::connect(address).unwrap();
        let (socket, _) = tungstenite::client(format!("ws://{address}/"), stream).unwrap();
        Server { socket, answers }
    }

    struct Relayed {
        result: Result<Option<String>, Error>,
        events: Vec<HsmEvent>,
        answers: Vec<Value>,
    }

    const GENUINE: Session = Session::Genuine {
        target_id: 1,
        perso: "",
    };

    fn run(device: &MockDevice, messages: Vec<Value>) -> Relayed {
        run_session(device, &GENUINE, messages)
    }

    fn run_session(device: &MockDevice, session: &Session, messages: Vec<Value>) -> Relayed {
        let server = serve(messages);
        let mut events = Vec::new();
        let result = relay(server.socket, device, session, &mut |e| events.push(e));
        Relayed {
            result,
            events,
            answers: server.answers.join().unwrap(),
        }
    }

    #[test]
    fn test_genuine_url() {
        let session = Session::Genuine {
            target_id: 857735172,
            perso: "perso/11",
        };
        assert_eq!(
            session.url(),
            "wss://scriptrunner.api.live.ledger.com/update/genuine\
             ?targetId=857735172&perso=perso%2F11&livecommonversion=38.0.0"
        );
    }

    #[test]
    fn test_app_urls() {
        let app = app_info("Bitcoin", "2.1.3");
        let target_id = 1;
        assert_eq!(
            Session::InstallApp {
                target_id,
                app: &app
            }
            .url(),
            "wss://scriptrunner.api.live.ledger.com/update/install\
             ?targetId=1&perso=perso_11&deleteKey=del_key&firmware=fw&firmwareKey=fw_key\
             &hash=00ff&livecommonversion=38.0.0"
        );
        assert_eq!(
            Session::RemoveApp {
                target_id,
                app: &app,
                delete: "del",
            }
            .url(),
            "wss://scriptrunner.api.live.ledger.com/update/install\
             ?targetId=1&perso=perso_11&deleteKey=del_key&firmware=del&firmwareKey=del_key\
             &hash=00ff&livecommonversion=38.0.0"
        );
    }

    #[test]
    fn test_explain_app_errors() {
        let app = app_info("Bitcoin", "2.1.3");
        let session = Session::InstallApp {
            target_id: 1,
            app: &app,
        };
        let status = LedgerError::Status;
        let server = |message: &str| LedgerError::Server(message.to_string());
        for (error, explained) in [
            (status(0x5501), "refused on the device"),
            (status(0x5102), "not enough space on the device"),
            (status(0x6a83), "the app needs another app"),
            (status(0x5515), "the device is locked"),
            (status(0x6f42), "the device answered the status 0x6f42"),
            (server("Oops 6A80"), "the app is already installed"),
            (
                server("invalid literal for int()"),
                "the device has to show its dashboard, without any app open",
            ),
            (server("é"), "Ledger's server failed: é"),
            (server("no status"), "Ledger's server failed: no status"),
        ] {
            assert_eq!(session.explain(error.into()).to_string(), explained);
        }

        let removal = Session::RemoveApp {
            target_id: 1,
            app: &app,
            delete: "del",
        };
        for (error, explained) in [
            (
                status(0x6a83),
                "another app needs it, remove that one first",
            ),
            (status(0x5501), "refused on the device"),
        ] {
            assert_eq!(removal.explain(error.into()).to_string(), explained);
        }

        assert!(matches!(
            GENUINE.explain(status(0x5501).into()),
            Error::Ledger(LedgerError::Status(0x5501))
        ));
    }

    #[test]
    fn test_firmware_urls() {
        let osu = osu_firmware();
        let updater = Session::InstallUpdater {
            target_id: 1,
            osu: &osu,
        };
        assert_eq!(
            updater.url(),
            "wss://scriptrunner.api.live.ledger.com/update/install\
             ?targetId=1&firmware=osu&perso=perso_11&firmwareKey=osu_key&livecommonversion=38.0.0"
        );
        let flash = Session::Flash {
            target_id: 1,
            version: "2.30",
        };
        assert_eq!(
            flash.url(),
            "wss://scriptrunner.api.live.ledger.com/update/mcu\
             ?targetId=1&version=2.30&livecommonversion=38.0.0"
        );
    }

    #[test]
    fn test_explain_firmware_errors() {
        let session = Session::Flash {
            target_id: 1,
            version: "2.30",
        };
        for (status, explained) in [
            (0x5501, "refused on the device"),
            (0x5102, "refused on the device"),
            (0x6a84, "not enough space on the device"),
            (0x5303, "the device is locked"),
            (0x6a80, "the device answered the status 0x6a80"),
        ] {
            let error = LedgerError::Status(status).into();
            assert_eq!(session.explain(error).to_string(), explained);
        }
    }

    #[test]
    fn test_only_the_approval_has_no_timeout() {
        let osu = osu_firmware();
        let updater = Session::InstallUpdater {
            target_id: 1,
            osu: &osu,
        };
        let bulk = json!({"query": "bulk", "data": ["e0000000", "e0010000", "e0020000"]});
        for (session, expected) in [
            (updater, vec![Some(ANSWER_TIMEOUT), None, None]),
            (GENUINE, vec![Some(ANSWER_TIMEOUT); 3]),
        ] {
            let device = MockDevice::new(|_| (vec![], 0x9000));
            run_session(&device, &session, vec![bulk.clone()])
                .result
                .unwrap();
            assert_eq!(device.timeouts(), expected);
        }

        let device = MockDevice::new(|_| (vec![], 0x9000));
        run(
            &device,
            vec![
                json!({"query": "exchange", "nonce": 1, "data": "e0500000"}),
                json!({"query": "exchange", "nonce": 2, "data": "e0510000"}),
                json!({"query": "success"}),
            ],
        )
        .result
        .unwrap();
        assert_eq!(device.timeouts(), vec![Some(ANSWER_TIMEOUT), None]);
    }

    #[test]
    fn test_exchange_then_success() {
        let device = MockDevice::new(|apdu| match apdu[1] {
            0x50 => (vec![0xab, 0xcd], 0x9000),
            _ => (vec![], 0x9000),
        });
        let relayed = run(
            &device,
            vec![
                // Without a data length, which has to be sent unchanged.
                json!({"query": "exchange", "nonce": 1, "data": "e0500000"}),
                json!({"query": "warning", "data": "slow"}),
                json!({"query": "exchange", "nonce": 2, "data": "e051000000"}),
                json!({"query": "success", "nonce": 3, "result": "0000"}),
            ],
        );
        assert_eq!(relayed.result.unwrap().as_deref(), Some("0000"));
        assert_eq!(relayed.events, vec![HsmEvent::PermissionRequested]);
        assert_eq!(
            relayed.answers,
            vec![
                json!({"nonce": 1, "response": "success", "data": "abcd"}),
                json!({"nonce": 2, "response": "success", "data": ""}),
            ]
        );
        assert_eq!(
            device.sent(),
            vec![vec![0xe0, 0x50, 0, 0], vec![0xe0, 0x51, 0, 0, 0]]
        );
    }

    #[test]
    fn test_bulk() {
        let device = MockDevice::new(|_| (vec![], 0x9000));
        let bulk = json!({"query": "bulk", "nonce": 1, "data": ["e0000000", "e0010000", ""]});
        let relayed = run(&device, vec![bulk.clone()]);
        assert_eq!(relayed.result.unwrap(), None);
        assert_eq!(
            relayed.events,
            (0..=2)
                .map(|done| HsmEvent::Progress { done, total: 2 })
                .collect::<Vec<_>>()
        );
        assert_eq!(
            device.sent(),
            vec![vec![0xe0, 0x00, 0, 0], vec![0xe0, 0x01, 0, 0]]
        );

        // Stops at the first error.
        let device = MockDevice::new(|_| (vec![], 0x6d00));
        assert!(matches!(
            run(&device, vec![bulk]).result,
            Err(Error::Ledger(LedgerError::Status(0x6d00)))
        ));
        assert_eq!(device.sent().len(), 1);
    }

    #[test]
    fn test_invalid_bulk_is_not_sent() {
        for data in [
            json!(["e0000000", "zz"]),
            json!(["e0000000", "e000"]),
            json!(["e0000000", 1]),
            json!("e0000000"),
        ] {
            let device = MockDevice::new(|_| (vec![], 0x9000));
            assert!(matches!(
                run(&device, vec![json!({"query": "bulk", "data": data})]).result,
                Err(Error::Ledger(LedgerError::UnexpectedMessage(_)))
            ));
            assert!(device.sent().is_empty());
        }
    }

    #[test]
    fn test_device_errors() {
        let ask = json!({"query": "exchange", "nonce": 1, "data": "e051000000"});
        for (status, message) in [
            (0x5501, "refused on the device"),
            (0x6985, "refused on the device"),
            (0x5515, "the device is locked"),
        ] {
            let device = MockDevice::new(move |_| (vec![], status));
            assert_eq!(
                run(&device, vec![ask.clone()])
                    .result
                    .unwrap_err()
                    .to_string(),
                message
            );
        }

        // The server is told about the others, it closes the connection.
        let device = MockDevice::new(|_| (vec![], 0x6a80));
        let relayed = run(
            &device,
            vec![json!({"query": "exchange", "nonce": 1, "data": "e0000000"})],
        );
        assert!(matches!(
            relayed.result,
            Err(Error::Ledger(LedgerError::Status(0x6a80)))
        ));
        assert_eq!(relayed.answers[0]["response"], "error");
    }

    #[test]
    fn test_server_errors() {
        let device = MockDevice::new(|_| (vec![], 0x9000));
        assert!(matches!(
            run(&device, vec![json!({"query": "error", "data": "Oops 6a84"})]).result,
            Err(Error::Ledger(LedgerError::Server(message))) if message == "Oops 6a84"
        ));
        assert!(matches!(
            run(&device, vec![]).result,
            Err(Error::Ledger(LedgerError::ConnectionClosed))
        ));
        assert!(matches!(
            run(&device, vec![json!({"data": "e0000000"})]).result,
            Err(Error::Ledger(LedgerError::UnexpectedMessage(_)))
        ));
    }
}
