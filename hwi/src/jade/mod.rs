pub mod api;
pub mod pinserver;

use std::{
    collections::BTreeMap,
    fmt::Debug,
    str::FromStr,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{de::DeserializeOwned, Serialize};

use bitcoin::{
    bip32::{DerivationPath, Fingerprint, Xpub},
    psbt::Psbt,
    Network,
};

use serialport::{available_ports, ClearBuffer, SerialPort, SerialPortType};

use crate::{parse_version, utils};

use super::{AddressScript, DeviceKind, Error as HWIError, HWI};

pub const JADE_NETWORK_MAINNET: &str = "mainnet";
pub const JADE_NETWORK_TESTNET: &str = "testnet";

#[derive(Debug)]
pub struct Jade<T> {
    transport: T,
    network: &'static str,
    kind: DeviceKind,
    descriptor_name: Option<String>,
    pin_server_urls: Option<Vec<String>>,
}

impl<T: Transport + Send> Jade<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            network: JADE_NETWORK_MAINNET,
            kind: DeviceKind::Jade,
            descriptor_name: None,
            pin_server_urls: None,
        }
    }

    pub fn with_network(mut self, network: Network) -> Self {
        if network == Network::Bitcoin {
            self.network = JADE_NETWORK_MAINNET;
        } else {
            self.network = JADE_NETWORK_TESTNET;
        }
        self
    }

    pub fn with_wallet(mut self, descriptor_name: String) -> Self {
        self.descriptor_name = Some(descriptor_name);
        self
    }

    /// Only relay the PIN server requests of `auth()` to these exact URLs. By default they go to
    /// any URL the device asks for.
    pub fn with_pin_server_urls(mut self, urls: Vec<String>) -> Self {
        self.pin_server_urls = Some(urls);
        self
    }

    pub fn ping(&self) -> Result<(), JadeError> {
        let _res: u64 = self
            .transport
            .request("ping", Option::<api::EmptyRequest>::None)?
            .into_result()?;
        Ok(())
    }

    pub fn get_info(&self) -> Result<api::GetInfoResponse, HWIError> {
        Ok(self.get_info_with_timeout(JADE_RESPONSE_TIMEOUT)?)
    }

    /// The device answers at once, a short `timeout` tells whether it is a Jade.
    pub fn get_info_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<api::GetInfoResponse, JadeError> {
        self.transport
            .request_with_timeout(
                "get_version_info",
                Option::<api::EmptyRequest>::None,
                timeout,
            )?
            .into_result()
    }

    pub fn get_registered_descriptors(
        &self,
    ) -> Result<BTreeMap<String, api::DescriptorInfoResponse>, HWIError> {
        let descriptors: BTreeMap<String, api::DescriptorInfoResponse> = self
            .transport
            .request(
                "get_registered_descriptors",
                Option::<api::EmptyRequest>::None,
            )?
            .into_result()?;
        Ok(descriptors)
    }

    pub fn get_registered_descriptor(
        &self,
        name: &str,
    ) -> Result<api::GetRegisteredDescriptorResponse, HWIError> {
        let registered: api::GetRegisteredDescriptorResponse = self
            .transport
            .request(
                "get_registered_descriptor",
                Some(api::GetRegisteredDescriptorParams {
                    descriptor_name: name,
                }),
            )?
            .into_result()?;
        Ok(registered)
    }

    pub fn auth(&self) -> Result<(), JadeError> {
        self.authenticate(JADE_RESPONSE_TIMEOUT, OnPinServerFailure::GiveUp)
    }

    /// Like `auth()`, and lets the user retry on the device if the PIN server cannot be reached.
    ///
    /// `timeout` has to leave them the time to enter their PIN.
    pub fn auth_with_timeout(&self, timeout: Duration) -> Result<(), JadeError> {
        self.authenticate(timeout, OnPinServerFailure::AskUser)
    }

    fn authenticate(
        &self,
        timeout: Duration,
        on_failure: OnPinServerFailure,
    ) -> Result<(), JadeError> {
        let mut res: api::AuthUserResponse = self
            .transport
            .request_with_timeout(
                "auth_user",
                Some(api::AuthUserParams {
                    network: self.network,
                    epoch: SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .ok()
                        .map(|t| t.as_secs())
                        .unwrap_or(0),
                }),
                timeout,
            )?
            .into_result()?;
        let client = match &self.pin_server_urls {
            Some(urls) => pinserver::PinServerClient::with_allowed_urls(urls.clone()),
            None => pinserver::PinServerClient::new(),
        };

        loop {
            let http_request = match res {
                api::AuthUserResponse::Authenticated(true) => return Ok(()),
                api::AuthUserResponse::Authenticated(false) => {
                    return Err(JadeError::HandShakeRefused)
                }
                api::AuthUserResponse::PinServerRequired { http_request } => http_request,
            };
            let answer = client.request::<api::PinParams>(http_request.params);
            if let Err(pinserver::Error::UrlNotAllowed(_)) = answer {
                // The device would wait for the answer of the PIN server.
                self.transport.notify("cancel")?;
            }
            let (pin_params, failure) = match (answer, on_failure) {
                (Ok(pin_params), _) => (Some(pin_params), None),
                (Err(e @ pinserver::Error::UrlNotAllowed(_)), _)
                | (Err(e), OnPinServerFailure::GiveUp) => return Err(e.into()),
                // Without parameters, the device asks the user whether to retry.
                (Err(e), OnPinServerFailure::AskUser) => (None, Some(e)),
            };
            res = self
                .transport
                .request_with_timeout("pin", pin_params, timeout)?
                .into_result()
                .map_err(|e| failure.map_or(e, JadeError::from))?;
        }
    }
}

#[derive(Clone, Copy)]
enum OnPinServerFailure {
    GiveUp,
    AskUser,
}

impl<T: Transport + Send> Jade<T> {
    /// Start a firmware update, followed by `ota_data()` for each chunk then `ota_complete()`.
    pub fn ota(
        &self,
        fwsize: u32,
        cmpsize: u32,
        cmphash: &[u8; 32],
        fwhash: &[u8; 32],
        timeout: Duration,
    ) -> Result<(), JadeError> {
        self.request_ok(
            "ota",
            Some(api::OtaParams {
                fwsize,
                cmpsize,
                cmphash,
                extended_replies: false,
                fwhash,
            }),
            timeout,
        )
    }

    /// Upload a chunk of the compressed firmware, of at most `jade_ota_max_chunk` bytes.
    ///
    /// The device asks the user to confirm the update during the first ones: `timeout` has to
    /// leave them the time to do it.
    pub fn ota_data(&self, chunk: &[u8], timeout: Duration) -> Result<(), JadeError> {
        self.request_ok("ota_data", Some(serde_bytes::Bytes::new(chunk)), timeout)
    }

    /// Make the device check the uploaded firmware and restart on it.
    pub fn ota_complete(&self, timeout: Duration) -> Result<(), JadeError> {
        self.request_ok("ota_complete", Option::<api::EmptyRequest>::None, timeout)
    }

    fn request_ok<S: Serialize + Unpin>(
        &self,
        method: &'static str,
        params: Option<S>,
        timeout: Duration,
    ) -> Result<(), JadeError> {
        let accepted: bool = self
            .transport
            .request_with_timeout(method, params, timeout)?
            .into_result()?;
        if !accepted {
            return Err(JadeError::RequestRefused(method));
        }
        Ok(())
    }
}

impl<T: Transport + Send> HWI for Jade<T> {
    fn device_kind(&self) -> DeviceKind {
        self.kind
    }

    fn get_version(&self) -> Result<super::Version, HWIError> {
        let info = self.get_info()?;
        parse_version(&info.jade_version)
    }

    fn get_master_fingerprint(&self) -> Result<Fingerprint, HWIError> {
        let xpub = self.get_extended_pubkey(&DerivationPath::master())?;
        Ok(xpub.fingerprint())
    }

    fn get_extended_pubkey(&self, path: &DerivationPath) -> Result<Xpub, HWIError> {
        let s: String = self
            .transport
            .request(
                "get_xpub",
                Some(api::GetXpubParams {
                    network: self.network,
                    path: path.to_u32_vec(),
                }),
            )?
            .into_result()?;
        let xpub = Xpub::from_str(&s).map_err(|e| HWIError::Device(e.to_string()))?;
        Ok(xpub)
    }

    fn display_address(&self, script: &AddressScript) -> Result<(), HWIError> {
        match (self.descriptor_name.as_ref(), script) {
            (Some(descriptor_name), AddressScript::Miniscript { index, change }) => {
                let _address: String = self
                    .transport
                    .request(
                        "get_receive_address",
                        Some(api::DescriptorAddressParams {
                            network: self.network,
                            branch: u32::from(*change),
                            pointer: *index,
                            descriptor_name,
                        }),
                    )?
                    .into_result()?;
                Ok(())
            }
            _ => Err(HWIError::UnimplementedMethod),
        }
    }

    fn register_wallet(&self, name: &str, policy: &str) -> Result<Option<[u8; 32]>, HWIError> {
        let (descriptor_template, keys) = utils::extract_keys_and_template::<String>(policy)?;
        let registered: bool = self
            .transport
            .request(
                "register_descriptor",
                Some(api::RegisterDescriptorParams {
                    network: self.network,
                    descriptor_name: name,
                    descriptor: descriptor_template,
                    datavalues: keys
                        .into_iter()
                        .enumerate()
                        .map(|(i, key)| (format!("@{i}"), key))
                        .collect(),
                }),
            )?
            .into_result()?;
        if !registered {
            Err(HWIError::UserRefused)
        } else {
            Ok(None)
        }
    }

    fn is_wallet_registered(&self, name: &str, policy: &str) -> Result<bool, HWIError> {
        let (descriptor_template, keys) = utils::extract_keys_and_template::<String>(policy)?;
        let datavalues: BTreeMap<String, String> = keys
            .into_iter()
            .enumerate()
            .map(|(i, key)| (format!("@{i}"), key))
            .collect();
        let registered_descriptors = self.get_registered_descriptors()?;
        if !registered_descriptors.contains_key(name) {
            return Ok(false);
        }

        let registered = self.get_registered_descriptor(name)?;

        Ok(registered.descriptor_name == name
            && registered.descriptor == descriptor_template
            && registered.datavalues == datavalues)
    }

    fn sign_tx(&self, psbt: &mut Psbt) -> Result<(), HWIError> {
        let first: api::Response<serde_bytes::ByteBuf> = self.transport.request(
            "sign_psbt",
            Some(api::SignPsbtParams {
                network: self.network,
                psbt: Psbt::serialize(psbt),
            }),
        )?;

        if let Some(e) = first.error {
            return Err(JadeError::Rpc(e).into());
        }

        let mut psbt_bytes = first
            .result
            .ok_or(JadeError::Transport(TransportError::NoErrorOrResult))?;

        if let (Some(mut seqlen), Some(mut seqnum)) = (first.seqlen, first.seqnum) {
            if seqlen > 1 {
                while seqnum < seqlen {
                    let mut res: api::Response<serde_bytes::ByteBuf> = self.transport.request(
                        "get_extended_data",
                        Some(api::GetExtendedDataParams {
                            origid: &first.id,
                            orig: "sign_psbt",
                            seqnum: seqnum + 1,
                            seqlen,
                        }),
                    )?;

                    if let Some(e) = res.error {
                        return Err(JadeError::Rpc(e).into());
                    }

                    if let Some(bytes) = res.result.as_mut() {
                        psbt_bytes.append(bytes);
                    } else {
                        return Err(JadeError::Transport(TransportError::NoErrorOrResult).into());
                    }

                    if let (Some(len), Some(num)) = (res.seqlen, res.seqnum) {
                        seqlen = len;
                        seqnum = num;
                    } else {
                        return Err(JadeError::Transport(TransportError::NoErrorOrResult).into());
                    }
                }
            }
        }

        let signed_psbt =
            Psbt::deserialize(&psbt_bytes).map_err(|e| HWIError::Device(e.to_string()))?;
        utils::merge_signatures(psbt, &signed_psbt);

        Ok(())
    }
}

impl<T: 'static + Transport + Send> From<Jade<T>> for Box<dyn HWI + Send> {
    fn from(s: Jade<T>) -> Box<dyn HWI + Send> {
        Box::new(s)
    }
}

fn exchange<S, D>(
    transport: &mut dyn SerialPort,
    buf: &mut Vec<u8>,
    id: &str,
    method: &str,
    params: Option<S>,
    timeout: Duration,
) -> Result<api::Response<D>, JadeError>
where
    S: Serialize + Unpin,
    D: DeserializeOwned + Unpin,
{
    send(transport, id, method, params)?;

    let response = read_response(buf, id, timeout, |chunk, timeout| {
        transport.set_timeout(timeout)?;
        transport.read(chunk)
    })
    .inspect_err(|_| buf.clear())?;

    Ok(response)
}

/// Different for each request, whatever the port, and unlikely to be the one of a request another
/// process left unanswered.
fn new_request_id() -> String {
    static REQUESTS: AtomicU32 = AtomicU32::new(0);
    std::process::id()
        .wrapping_add(REQUESTS.fetch_add(1, Ordering::Relaxed))
        .to_string()
}

fn send<S: Serialize>(
    transport: &mut dyn SerialPort,
    id: &str,
    method: &str,
    params: Option<S>,
) -> Result<(), TransportError> {
    let req = serde_cbor::to_vec(&api::Request { id, method, params })?;
    transport.write_all(&req)?;
    Ok(())
}

/// Read the reply to the request `id`, skipping the logs of the device and the late replies to
/// requests that timed out. `buf` keeps what was received after it.
fn read_response<D: DeserializeOwned>(
    buf: &mut Vec<u8>,
    id: &str,
    timeout: Duration,
    mut read: impl FnMut(&mut [u8], Duration) -> std::io::Result<usize>,
) -> Result<api::Response<D>, TransportError> {
    let deadline = Instant::now() + timeout;
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(reply) = take_reply(buf, id).map_err(|_| TransportError::NoErrorOrResult)? {
            return serde_cbor::from_slice(&reply).map_err(|_| TransportError::NoErrorOrResult);
        }

        let is_partial = !buf.is_empty();
        let read_timeout = if is_partial {
            JADE_INTER_CHUNK_TIMEOUT
        } else {
            deadline.saturating_duration_since(Instant::now())
        };
        if read_timeout.is_zero() {
            return Err(TransportError::Io(std::io::ErrorKind::TimedOut.into()));
        }
        match read(&mut chunk, read_timeout) {
            Ok(0) => return Err(TransportError::NoErrorOrResult),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if is_partial && e.kind() == std::io::ErrorKind::TimedOut => {
                return Err(TransportError::NoErrorOrResult)
            }
            Err(e) => return Err(TransportError::Io(e)),
        }
    }
}

/// Remove the messages of `buf` up to the reply to the request `id` and return it, `None` if it is
/// not there or incomplete.
fn take_reply(buf: &mut Vec<u8>, id: &str) -> Result<Option<Vec<u8>>, serde_cbor::Error> {
    loop {
        let mut messages =
            serde_cbor::Deserializer::from_slice(buf).into_iter::<api::MessageHead>();
        let message = match messages.next() {
            None => return Ok(None),
            Some(Err(e)) if e.is_eof() => return Ok(None),
            Some(message) => message?,
        };
        let len = messages.byte_offset();
        let bytes: Vec<u8> = buf.drain(..len).collect();
        if message.answers(id) {
            return Ok(Some(bytes));
        }
    }
}

pub trait Transport: Debug {
    fn request<S: Serialize + Unpin, D: DeserializeOwned + Unpin>(
        &self,
        method: &str,
        params: Option<S>,
    ) -> Result<api::Response<D>, JadeError> {
        self.request_with_timeout(method, params, JADE_RESPONSE_TIMEOUT)
    }

    /// `timeout` is how long to wait for the device to start its reply.
    fn request_with_timeout<S: Serialize + Unpin, D: DeserializeOwned + Unpin>(
        &self,
        method: &str,
        params: Option<S>,
        timeout: Duration,
    ) -> Result<api::Response<D>, JadeError>;

    /// Send a message the device does not reply to.
    fn notify(&self, method: &str) -> Result<(), JadeError>;
}

impl Jade<SerialTransport> {
    pub fn enumerate() -> Result<Vec<Self>, JadeError> {
        let mut res = Vec::new();
        for port_name in SerialTransport::enumerate_potential_ports()? {
            let jade = Jade::<SerialTransport>::new(SerialTransport::new(port_name)?);
            jade.ping()?;
            res.push(jade);
        }
        Ok(res)
    }
}

pub struct SerialTransport {
    pub stream: Arc<Mutex<Box<dyn SerialPort + Send>>>,
    /// Received after the last reply.
    received: Mutex<Vec<u8>>,
}

impl std::fmt::Debug for SerialTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SerialTransport").finish()
    }
}

pub const JADE_DEVICE_IDS: [(u16, u16); 6] = [
    (0x10c4, 0xea60),
    (0x1a86, 0x55d4),
    (0x0403, 0x6001),
    (0x1a86, 0x7523),
    (0x303a, 0x4001),
    (0x303a, 0x1001),
];

const DEFAULT_JADE_BAUD_RATE: u32 = 115200;
const JADE_RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
const JADE_INTER_CHUNK_TIMEOUT: Duration = Duration::from_millis(1000);

impl SerialTransport {
    pub fn new(port_name: String) -> Result<Self, TransportError> {
        let mut port = serialport::new(port_name, DEFAULT_JADE_BAUD_RATE)
            .timeout(JADE_RESPONSE_TIMEOUT)
            .dtr_on_open(false)
            .open()
            .map_err(TransportError::from)?;
        // Ensure RTS and DTR are not set (as this can cause the hw to reboot)
        // according to https://github.com/Blockstream/Jade/blob/master/jadepy/jade_serial.py#L56
        // Best effort: a port without these lines fails here, and cannot reboot the hw with them.
        let _ = port.write_request_to_send(false);
        let _ = port.write_data_terminal_ready(false);
        // The end of a message for a previous user of the port would be read as a malformed reply.
        port.clear(ClearBuffer::Input)
            .map_err(TransportError::from)?;
        Ok(Self {
            stream: Arc::new(Mutex::new(port)),
            received: Mutex::new(Vec::new()),
        })
    }

    pub fn enumerate_potential_ports() -> Result<Vec<String>, JadeError> {
        match available_ports() {
            Ok(ports) => Ok(ports
                .into_iter()
                .filter_map(|p| match p.port_type {
                    SerialPortType::UsbPort(info) => {
                        if JADE_DEVICE_IDS.contains(&(info.vid, info.pid)) {
                            Some(p.port_name)
                        } else {
                            None
                        }
                    }
                    _ => None,
                })
                .collect()),
            Err(e) => Err(JadeError::Transport(e.into())),
        }
    }
}

impl SerialTransport {
    fn port(&self) -> Result<MutexGuard<'_, Box<dyn SerialPort + Send>>, JadeError> {
        self.stream.lock().map_err(|e| {
            JadeError::Transport(TransportError::Io(std::io::Error::other(e.to_string())))
        })
    }
}

impl Transport for SerialTransport {
    fn request_with_timeout<S: Serialize + Unpin, D: DeserializeOwned + Unpin>(
        &self,
        method: &str,
        params: Option<S>,
        timeout: Duration,
    ) -> Result<api::Response<D>, JadeError> {
        let mut port = self.port()?;
        let mut received = self.received.lock().expect("poisoned");
        exchange(
            port.as_mut(),
            &mut received,
            &new_request_id(),
            method,
            params,
            timeout,
        )
    }

    fn notify(&self, method: &str) -> Result<(), JadeError> {
        let mut port = self.port()?;
        send(
            port.as_mut(),
            &new_request_id(),
            method,
            Option::<api::EmptyRequest>::None,
        )?;
        Ok(())
    }
}

#[derive(Debug)]
pub enum TransportError {
    Serialize(serde_cbor::Error),
    NoErrorOrResult,
    Io(std::io::Error),
    Serial(serialport::Error),
}

impl From<serde_cbor::Error> for TransportError {
    fn from(e: serde_cbor::Error) -> Self {
        Self::Serialize(e)
    }
}

impl From<std::io::Error> for TransportError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serialport::Error> for TransportError {
    fn from(e: serialport::Error) -> Self {
        Self::Serial(e)
    }
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::Serialize(e) => write!(f, "{e}"),
            Self::NoErrorOrResult => write!(f, "No Error or Result"),
            Self::Io(e) => write!(f, "{e}"),
            Self::Serial(e) => write!(f, "{e}"),
        }
    }
}

#[derive(Debug)]
pub enum JadeError {
    Transport(TransportError),
    Rpc(api::Error),
    PinServer(pinserver::Error),
    HandShakeRefused,
    RequestRefused(&'static str),
}

impl From<TransportError> for JadeError {
    fn from(e: TransportError) -> Self {
        Self::Transport(e)
    }
}

impl From<pinserver::Error> for JadeError {
    fn from(e: pinserver::Error) -> Self {
        Self::PinServer(e)
    }
}

impl std::fmt::Display for JadeError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "{e}"),
            Self::Rpc(e) => write!(f, "{e:?}"),
            Self::PinServer(e) => write!(f, "{e:?}"),
            Self::HandShakeRefused => write!(f, "Handshake with pinserver refused"),
            Self::RequestRefused(method) => write!(f, "Request {method} refused"),
        }
    }
}

impl From<JadeError> for HWIError {
    fn from(e: JadeError) -> HWIError {
        match e {
            JadeError::Transport(e) => HWIError::Device(e.to_string()),
            JadeError::Rpc(e) => {
                if e.code == api::ErrorCode::UserCancelled as i32 {
                    HWIError::UserRefused
                } else if e.code == api::ErrorCode::NetworkMismatch as i32 {
                    HWIError::NetworkMismatch
                } else {
                    HWIError::Device(format!("{e:?}"))
                }
            }
            JadeError::PinServer(e) => HWIError::Device(format!("{e:?}")),
            JadeError::HandShakeRefused => {
                HWIError::Device("Handshake with pinserver refused".to_string())
            }
            e @ JadeError::RequestRefused(_) => HWIError::Device(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::jade::{api, pinserver, read_response, Jade, JadeError, Transport, TransportError};
    use serde::{de::DeserializeOwned, Serialize};
    use std::{collections::VecDeque, io, sync::Mutex, time::Duration};

    const VERSION_INFO: &[u8] = include_bytes!("../../tests/data/jade/version_info_reply.cbor");
    const LOG: &[u8] = include_bytes!("../../tests/data/jade/log_message.cbor");
    const ERROR: &[u8] = include_bytes!("../../tests/data/jade/error_reply.cbor");

    /// Read a reply from a device sending `chunks`, then nothing.
    fn read<D: DeserializeOwned>(
        buf: &mut Vec<u8>,
        chunks: &[&[u8]],
    ) -> Result<api::Response<D>, TransportError> {
        let mut chunks: VecDeque<&[u8]> = chunks.iter().copied().collect();
        read_response(buf, "1", Duration::from_secs(30), |out, _| {
            let chunk = chunks
                .pop_front()
                .ok_or(io::Error::from(io::ErrorKind::TimedOut))?;
            out[..chunk.len()].copy_from_slice(chunk);
            Ok(chunk.len())
        })
    }

    #[test]
    fn test_read_split_reply() {
        let mut buf = Vec::new();
        let (start, end) = VERSION_INFO.split_at(100);
        let reply = read::<api::GetInfoResponse>(&mut buf, &[start, end]).unwrap();
        assert_eq!(reply.id, "1");
        assert_eq!(reply.result.unwrap().jade_version, "1.0.36");
        assert!(buf.is_empty());
    }

    #[test]
    fn test_skip_logs() {
        let mut buf = Vec::new();
        let (log_start, log_end) = LOG.split_at(10);
        let chunk = [LOG, VERSION_INFO, log_start].concat();
        let reply = read::<api::GetInfoResponse>(&mut buf, &[LOG, &chunk]).unwrap();
        assert_eq!(reply.id, "1");
        assert_eq!(buf, log_start);

        let chunk = [log_end, ERROR].concat();
        let reply = read::<bool>(&mut buf, &[&chunk]).unwrap();
        assert_eq!(reply.error.unwrap().code, -32000);
        assert!(buf.is_empty());
    }

    #[test]
    fn test_skip_late_replies() {
        let late = |id: &str| {
            serde_cbor::to_vec(&api::Response {
                id: id.to_string(),
                seqlen: None,
                seqnum: None,
                result: Some(true),
                error: None,
            })
            .unwrap()
        };
        let chunk = [&late("0"), VERSION_INFO].concat();
        let reply = read::<api::GetInfoResponse>(&mut Vec::new(), &[&chunk]).unwrap();
        assert_eq!(reply.result.unwrap().jade_version, "1.0.36");

        // Only the errors come with the id 00.
        for id in ["0", "00", "11"] {
            assert!(matches!(
                read::<bool>(&mut Vec::new(), &[&late(id)]),
                Err(TransportError::Io(e)) if e.kind() == io::ErrorKind::TimedOut
            ));
        }
    }

    #[test]
    fn test_read_failures() {
        assert!(matches!(
            read::<bool>(&mut Vec::new(), &[LOG]),
            Err(TransportError::Io(e)) if e.kind() == io::ErrorKind::TimedOut
        ));
        // Truncated, not a message, disconnected.
        for chunks in [&[&VERSION_INFO[..100]], &[&[0xff][..]], &[&[][..]]] {
            assert!(matches!(
                read::<api::GetInfoResponse>(&mut Vec::new(), chunks),
                Err(TransportError::NoErrorOrResult)
            ));
        }
    }

    const OTA_REQUEST: &[u8] = include_bytes!("../../tests/data/jade/ota_request.cbor");
    const OTA_DATA_REQUEST: &[u8] = include_bytes!("../../tests/data/jade/ota_data_request.cbor");

    /// Records the requests and answers `replies` to them, in order.
    #[derive(Debug)]
    struct Recorder {
        replies: Mutex<VecDeque<api::Response<serde_cbor::Value>>>,
        requests: Mutex<Vec<serde_cbor::Value>>,
    }

    impl Recorder {
        fn new(replies: Vec<api::Response<serde_cbor::Value>>) -> Self {
            Self {
                replies: Mutex::new(replies.into()),
                requests: Mutex::new(Vec::new()),
            }
        }

        fn record<S: Serialize>(&self, method: &str, params: Option<S>) {
            let request = api::Request {
                id: "1",
                method,
                params,
            };
            self.requests
                .lock()
                .unwrap()
                .push(serde_cbor::value::to_value(request).unwrap());
        }

        fn methods(&self) -> Vec<serde_cbor::Value> {
            let requests = self.requests.lock().unwrap();
            requests.iter().map(|r| field(r, "method")).collect()
        }
    }

    fn reply(result: impl Into<serde_cbor::Value>) -> api::Response<serde_cbor::Value> {
        api::Response {
            id: "1".to_string(),
            seqlen: None,
            seqnum: None,
            result: Some(result.into()),
            error: None,
        }
    }

    impl Transport for Recorder {
        fn request_with_timeout<S: Serialize + Unpin, D: DeserializeOwned + Unpin>(
            &self,
            method: &str,
            params: Option<S>,
            _timeout: Duration,
        ) -> Result<api::Response<D>, JadeError> {
            self.record(method, params);
            let reply = self.replies.lock().unwrap().pop_front().unwrap();
            let encoded = serde_cbor::to_vec(&reply).unwrap();
            Ok(serde_cbor::from_slice(&encoded).unwrap())
        }

        fn notify(&self, method: &str) -> Result<(), JadeError> {
            self.record(method, Option::<api::EmptyRequest>::None);
            Ok(())
        }
    }

    fn field(request: &serde_cbor::Value, key: &str) -> serde_cbor::Value {
        let serde_cbor::Value::Map(fields) = request else {
            panic!("{request:?} is not a map");
        };
        fields[&serde_cbor::Value::Text(key.to_string())].clone()
    }

    #[test]
    fn test_ota_requests() {
        let timeout = Duration::from_secs(1);
        let bytes: Vec<u8> = (0..=255).collect();
        let jade = Jade::new(Recorder::new(vec![reply(true), reply(true), reply(true)]));
        jade.ota(
            1_445_888,
            712_345,
            bytes[..32].try_into().unwrap(),
            bytes[32..64].try_into().unwrap(),
            timeout,
        )
        .unwrap();
        jade.ota_data(&bytes.repeat(16), timeout).unwrap();
        jade.ota_complete(timeout).unwrap();

        let requests = jade.transport.requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        for (request, expected) in requests.iter().zip([OTA_REQUEST, OTA_DATA_REQUEST]) {
            let expected = serde_cbor::from_slice(expected).unwrap();
            assert_eq!(field(request, "method"), field(&expected, "method"));
            assert_eq!(field(request, "params"), field(&expected, "params"));
        }
        assert_eq!(
            field(&requests[2], "method"),
            serde_cbor::Value::Text("ota_complete".to_string())
        );
    }

    fn pin_server_request(url: &str) -> api::Response<serde_cbor::Value> {
        let request = api::AuthUserResponse::PinServerRequired {
            http_request: api::PinServerRequest {
                params: api::PinServerRequestParams {
                    urls: api::PinServerUrls::Array(vec![url.to_string()]),
                    method: "POST".to_string(),
                    accept: "json".to_string(),
                    data: api::PinParams {
                        data: String::new(),
                    },
                },
                onreply: "pin".to_string(),
            },
        };
        reply(serde_cbor::value::to_value(request).unwrap())
    }

    #[test]
    fn test_auth_cancelled_if_url_not_allowed() {
        let url = "https://pin.example.com/get_pin";
        let jade = Jade::new(Recorder::new(vec![pin_server_request(url)]))
            .with_pin_server_urls(vec!["https://j8d.io/get_pin".to_string()]);
        assert!(matches!(
            jade.auth(),
            Err(JadeError::PinServer(pinserver::Error::UrlNotAllowed(refused))) if refused == url
        ));
        assert_eq!(
            jade.transport.methods(),
            ["auth_user", "cancel"].map(|m| serde_cbor::Value::Text(m.to_string()))
        );
    }

    fn declined() -> api::Response<serde_cbor::Value> {
        api::Response {
            result: None,
            error: Some(api::Error {
                code: api::ErrorCode::BadParameters as i32,
                message: Some("Failed to read parameters from Oracle".to_string()),
                data: None,
            }),
            ..reply(false)
        }
    }

    #[test]
    fn test_auth_pin_server_unreachable() {
        // Nothing listens there.
        let url = "http://127.0.0.1:1/get_pin";
        let jade =
            |replies| Jade::new(Recorder::new(replies)).with_pin_server_urls(vec![url.to_string()]);
        let methods = |methods: &[&str]| -> Vec<serde_cbor::Value> {
            let text = |m: &&str| serde_cbor::Value::Text(m.to_string());
            methods.iter().map(text).collect()
        };
        let timeout = Duration::from_secs(1);

        let gives_up = jade(vec![pin_server_request(url)]);
        assert!(matches!(
            gives_up.auth(),
            Err(JadeError::PinServer(pinserver::Error::Client(_)))
        ));
        assert_eq!(gives_up.transport.methods(), methods(&["auth_user"]));

        let user_retries = jade(vec![
            pin_server_request(url),
            pin_server_request(url),
            reply(true),
        ]);
        user_retries.auth_with_timeout(timeout).unwrap();
        assert_eq!(
            user_retries.transport.methods(),
            methods(&["auth_user", "pin", "pin"])
        );
        let pin = user_retries.transport.requests.lock().unwrap()[1].clone();
        assert_eq!(field(&pin, "params"), serde_cbor::Value::Null);

        let user_declines = jade(vec![pin_server_request(url), declined()]);
        assert!(matches!(
            user_declines.auth_with_timeout(timeout),
            Err(JadeError::PinServer(pinserver::Error::Client(_)))
        ));
    }

    #[test]
    fn test_auth_wrong_pin() {
        let jade = Jade::new(Recorder::new(vec![reply(false)]));
        assert!(matches!(jade.auth(), Err(JadeError::HandShakeRefused)));
    }

    #[test]
    fn test_ota_refused() {
        let jade = Jade::new(Recorder::new(vec![reply(false)]));
        assert!(matches!(
            jade.ota_data(&[0], Duration::from_secs(1)),
            Err(JadeError::RequestRefused("ota_data"))
        ));
    }
}
