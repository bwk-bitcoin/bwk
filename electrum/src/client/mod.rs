pub mod header_listener;
mod listener;
pub mod tx_listener;
use crate::{
    batch_limit::{BatchLimit, InFlightBudget, InFlightSlots},
    coin_store::ClaimAt,
    electrum::{
        request::Request,
        response::{
            ErrorResponse, ErrorResult, Response, ResultVersion, SHGetHistoryResponse,
            TxBroadcastResponse, TxGetResponse, TxGetResult, VersionResponse,
        },
        types::ScriptHash,
    },
    raw_client::{self, CertificateCheck, Client as RawClient},
};
use bwk_utils::short_string;
use header_listener::listen_headers;
use hex_conservative::{FromHex, HexToBytesError};
use miniscript::bitcoin::{
    block::Header,
    consensus::{self, encode::serialize_hex, Decodable},
    OutPoint, Script, ScriptBuf, Transaction, TxOut, Txid,
};
use std::{
    collections::{BTreeMap, HashMap},
    fmt::Debug,
    sync::mpsc,
    thread::{self},
    time::{Duration, Instant},
};
use tx_listener::listen_txs;

const SEND_MAX_RETRIES: usize = 3;
const SEND_RETRY_DELAY: Duration = Duration::from_millis(300);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_NAME: &str = concat!("bwk ", env!("CARGO_PKG_VERSION"));
/// The Electrum protocol version bwk speaks, sent in the `server.version`
/// handshake.
const PROTOCOL_VERSION: &str = "1.4";
/// A server may drop a client that stays silent (ElectrumX does after about
/// ten minutes), so every listener pings its connection this often.
#[cfg(not(test))]
const PING_INTERVAL: Duration = Duration::from_secs(20);
#[cfg(test)]
const PING_INTERVAL: Duration = Duration::from_millis(200);
/// A ping unanswered this long ends the connection as a drop does: a write to a
/// silently dead socket still succeeds for many minutes, only the missing
/// answer tells.
#[cfg(not(test))]
const PING_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(test)]
const PING_TIMEOUT: Duration = Duration::from_millis(500);
/// Length of one merkle branch sibling.
pub const MERKLE_HASH_BYTES: usize = 32;
const SHORT_HEX_BYTES: usize = 8;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("transport error: {0}")]
    Transport(#[from] raw_client::Error),
    #[error(transparent)]
    Decode(#[from] DecodeError),
    #[error("failed to parse the transaction")]
    TxParsing,
    #[error("wrong response from electrum server")]
    WrongResponse,
    #[error("requested outpoint did not exist")]
    WrongOutPoint,
    #[error("requested transaction did not exist")]
    TxDoesNotExists,
    #[error("server rejected transaction: {0}")]
    Rejected(String),
    #[error("server refused the server.version handshake: {0}")]
    VersionRefused(String),
}

#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("invalid header hex: {0}")]
    HeaderHex(#[source] HexToBytesError),
    #[error("invalid header length: expected {expected}, got {0}", expected = Header::SIZE)]
    HeaderLength(usize),
    #[error("invalid headers hex: {0}")]
    HeadersHex(#[source] HexToBytesError),
    #[error("headers length {0} is not a multiple of {size}", size = Header::SIZE)]
    HeadersAlignment(usize),
    #[error("invalid merkle hex at index {index}: {source}")]
    MerkleHex {
        index: usize,
        #[source]
        source: HexToBytesError,
    },
    #[error("invalid merkle hash length at index {index}: expected {expected}, got {got}", expected = MERKLE_HASH_BYTES)]
    MerkleHashLength { index: usize, got: usize },
}

pub fn short_hash(s: &ScriptBuf) -> String {
    let s = ScriptHash::new(s).to_string();
    short_string(s, 10)
}

#[derive(Clone)]
pub enum CoinRequest {
    Subscribe(Vec<ScriptBuf>),
    History(Vec<ScriptBuf>),
    Txs(Vec<Txid>),
    GetTxMerkle(Vec<ClaimAt>),
    Headers(Vec<u32>),
    Stop,
}

impl Debug for CoinRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Subscribe(vec) => {
                let hashes: Vec<_> = vec.iter().map(short_hash).collect();
                f.debug_tuple("Subscribe").field(&hashes).finish()
            }
            Self::History(vec) => {
                let hashes: Vec<_> = vec.iter().map(short_hash).collect();
                f.debug_tuple("History").field(&hashes).finish()
            }
            Self::Txs(arg0) => f.debug_tuple("Txs").field(arg0).finish(),
            Self::GetTxMerkle(claims) => {
                let claims: Vec<_> = claims
                    .iter()
                    .map(|ClaimAt { txid, height }| {
                        format!("{}@{height}", short_string(txid.to_string(), 10))
                    })
                    .collect();
                f.debug_tuple("GetTxMerkle").field(&claims).finish()
            }
            Self::Headers(heights) => f.debug_tuple("Headers").field(heights).finish(),
            Self::Stop => write!(f, "Stop"),
        }
    }
}

impl CoinRequest {
    /// Compact one-line description (counts only) for hot-path logging.
    pub fn summary(&self) -> String {
        match self {
            Self::Subscribe(v) => format!("Subscribe({})", v.len()),
            Self::History(v) => format!("History({})", v.len()),
            Self::Txs(v) => format!("Txs({})", v.len()),
            Self::GetTxMerkle(v) => format!("GetTxMerkle({})", v.len()),
            Self::Headers(v) => format!("Headers({})", v.len()),
            Self::Stop => "Stop".to_string(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CoinError {
    #[error("failed to send batch request: {0}")]
    Send(#[source] raw_client::Error),
    #[error("failed to decode transaction {txid}: {source}")]
    TxDecode {
        txid: Txid,
        source: consensus::encode::FromHexError,
    },
    #[error("tx fetch failed for {txid}: {error}")]
    TxFetch { txid: Txid, error: ErrorResponse },
    #[error("merkle decode failed for {txid}@{height}: {source}")]
    MerkleDecode {
        txid: Txid,
        height: u32,
        source: DecodeError,
    },
    #[error("merkle fetch failed for {txid}@{height}: {error}")]
    MerkleFetch {
        txid: Txid,
        height: u32,
        error: ErrorResponse,
    },
    #[error("header decode failed at {height}: {source}")]
    HeaderDecode {
        height: u32,
        source: consensus::encode::FromHexError,
    },
    #[error("header fetch failed at {height}: {error}")]
    HeaderFetch { height: u32, error: ErrorResponse },
    #[error("history fetch failed for {spk}: {error}")]
    HistoryFetch {
        spk: ScriptBuf,
        error: ErrorResponse,
    },
    #[error("server error: {0}")]
    Server(ErrorResponse),
    #[error("transport error: {0}")]
    Transport(#[source] raw_client::Error),
}

pub enum CoinResponse {
    Status(BTreeMap<ScriptBuf, Option<String>>),
    History(BTreeMap<ScriptBuf, Vec<(Txid, Option<u64> /* height */)>>),
    Txs(Vec<Transaction>),
    TxMerkle {
        txid: Txid,
        height: u32,
        branch: Vec<[u8; MERKLE_HASH_BYTES]>,
        pos: u32,
    },
    Headers(BTreeMap<u32 /* height */, Header>),
    Stopped,
    Error(CoinError),
}

impl Debug for CoinResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Txs(vec) => {
                let txids: Vec<_> = vec.iter().map(|tx| tx.compute_txid()).collect();
                f.debug_tuple("Txs").field(&txids).finish()
            }
            Self::Status(map) => {
                let statuses: Vec<_> = map
                    .iter()
                    .map(|(spk, status)| {
                        format!(
                            "{} => {:?}",
                            short_hash(spk),
                            status.as_ref().map(|st| short_string(st.to_string(), 10))
                        )
                    })
                    .collect();
                f.debug_tuple("Status").field(&statuses).finish()
            }
            Self::History(map) => {
                let map: Vec<_> = map
                    .iter()
                    .map(|(spk, v)| {
                        let conf: Vec<_> =
                            v.iter().filter(|(_, height)| height.is_some()).collect();
                        format!(
                            "{} => conf: {}, total: {}",
                            short_hash(spk),
                            conf.len(),
                            v.len()
                        )
                    })
                    .collect();
                f.debug_tuple("History").field(&map).finish()
            }
            Self::TxMerkle { txid, height, .. } => f
                .debug_struct("TxMerkle")
                .field("txid", &short_string(txid.to_string(), 10))
                .field("height", height)
                .finish(),
            Self::Headers(map) => {
                let heights: Vec<_> = map.keys().collect();
                f.debug_tuple("Headers").field(&heights).finish()
            }
            Self::Stopped => write!(f, "Stopped"),
            Self::Error(e) => write!(f, "Error({e})"),
        }
    }
}

impl CoinResponse {
    /// Compact one-line description (counts only) for hot-path logging.
    pub fn summary(&self) -> String {
        match self {
            Self::Status(m) => format!("Status({})", m.len()),
            Self::History(m) => format!("History({} scripts)", m.len()),
            Self::Txs(v) => format!("Txs({})", v.len()),
            Self::TxMerkle { .. } => "TxMerkle".to_string(),
            Self::Headers(m) => format!("Headers({})", m.len()),
            Self::Stopped => "Stopped".to_string(),
            Self::Error(e) => format!("Error({e})"),
        }
    }
}

#[derive(Clone, Debug)]
pub enum HeaderRequest {
    Subscribe,
    GetHeaders {
        start: u32,
        count: u32,
    },
    /// Answered at once with [`HeaderResponse::Woken`], without reaching the
    /// server: lets another thread wake the worker blocked on the responses.
    Wake,
    Stop,
}

#[derive(Debug, thiserror::Error)]
pub enum HeaderError {
    #[error("failed to send subscribe: {0}")]
    SendSubscribe(#[source] raw_client::Error),
    #[error("failed to send get_headers: {0}")]
    SendGetHeaders(#[source] raw_client::Error),
    #[error(transparent)]
    Decode(#[from] DecodeError),
    #[error("server error: {0}")]
    Server(ErrorResponse),
    #[error("get_headers starting at {start} failed: {error}")]
    GetHeaders { start: u32, error: ErrorResponse },
    #[error("failed to decode get_headers response starting at {start}: {source}")]
    GetHeadersDecode { start: u32, source: DecodeError },
    #[error("transport error: {0}")]
    Transport(#[source] raw_client::Error),
}

pub enum HeaderResponse {
    Tip {
        height: u32,
        raw: [u8; Header::SIZE],
    },
    Header {
        height: u32,
        raw: [u8; Header::SIZE],
    },
    Batch {
        start: u32,
        raws: Vec<[u8; Header::SIZE]>,
    },
    Stopped,
    Woken,
    Error(HeaderError),
}

fn short_hex(raw: &[u8; Header::SIZE]) -> String {
    hex_conservative::DisplayHex::to_lower_hex_string(&raw[..SHORT_HEX_BYTES])
}

// We manually impl Debug in order to show only short hashes
impl Debug for HeaderResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tip { height, raw } => f
                .debug_struct("Tip")
                .field("height", height)
                .field("raw", &short_hex(raw))
                .finish(),
            Self::Header { height, raw } => f
                .debug_struct("Header")
                .field("height", height)
                .field("raw", &short_hex(raw))
                .finish(),
            Self::Batch { start, raws } => f
                .debug_struct("Batch")
                .field("start", start)
                .field("count", &raws.len())
                .finish(),
            Self::Stopped => write!(f, "Stopped"),
            Self::Woken => write!(f, "Woken"),
            Self::Error(e) => write!(f, "Error({e})"),
        }
    }
}

#[derive(Debug)]
pub struct Client {
    inner: RawClient,
    index: HashMap<usize, Request>,
    last_id: usize,
    url: String,
    port: u16,
    batch_limit: BatchLimit,
    /// This connection's share of the budget of a server with an in-flight
    /// cap.
    slots: Option<InFlightSlots>,
}

impl Client {
    /// Create a new electrum client.
    ///
    /// # Arguments
    /// * `address` - url/ip of the electrum server as String
    /// * `port` - port of the electrum server
    /// * `certificate_check` - [`CertificateCheck::DangerAcceptInvalid`] drops
    ///   certificate verification entirely: the chain of trust, the expiry and
    ///   the hostname are all skipped, so any party on the network path can
    ///   impersonate the server. It is what a self-signed LAN host or an onion
    ///   address needs, and it must not be used against a clearnet server.
    ///   Ignored unless `address` is `ssl://`, a plain endpoint presenting no
    ///   certificate to check.
    pub fn new(
        address: &str,
        port: u16,
        certificate_check: CertificateCheck,
    ) -> Result<Self, Error> {
        let ssl = address.starts_with("ssl://");
        let address = address.to_string().replace("ssl://", "");
        let mut inner =
            RawClient::new_ssl_maybe(&address, port, ssl).certificate_check(certificate_check)?;
        inner.try_connect(Some(CONNECT_TIMEOUT))?;
        let mut client = Client {
            inner,
            index: HashMap::new(),
            last_id: 0,
            url: address,
            port,
            batch_limit: BatchLimit::Unbounded,
            slots: None,
        };
        let software = client.server_version()?;
        client.batch_limit = BatchLimit::of(&software);
        if let BatchLimit::InFlight(max) = client.batch_limit {
            let endpoint = format!("{}:{}", client.url, client.port);
            client.slots = Some(InFlightSlots::new(InFlightBudget::of(&endpoint, max)));
        }
        log::debug!(
            "Client::new() {}:{} runs {software}, batch limit {:?}",
            client.url,
            client.port,
            client.batch_limit
        );
        Ok(client)
    }

    /// Send `server.version`, which the protocol requires as the first
    /// message of a connection, and return the server software string.
    fn server_version(&mut self) -> Result<String, Error> {
        let mut request = Request::version(CLIENT_NAME.into(), PROTOCOL_VERSION.into());
        let req_id = self.register(&mut request);
        self.inner.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        self.inner.try_send(&request)?;
        let responses = self.inner.recv(&self.index)?;
        self.inner.set_read_timeout(None)?;
        self.index.remove(&req_id);
        for response in responses {
            match response {
                Response::Version(VersionResponse {
                    id,
                    version: ResultVersion((software, _)),
                }) if id == req_id => return Ok(software),
                Response::Error(ErrorResponse {
                    id,
                    error: ErrorResult { message, .. },
                }) if id == req_id => return Err(Error::VersionRefused(message)),
                _ => {}
            }
        }
        Err(Error::WrongResponse)
    }

    /// Generate a new request id
    fn id(&mut self) -> usize {
        self.last_id = self.last_id.wrapping_add(1);
        self.last_id
    }

    fn register(&mut self, req: &mut Request) -> usize {
        let id = self.id();
        req.id = id;
        self.index.insert(req.id, req.clone());
        id
    }

    /// Split the head of `queued` the server takes while nothing is in flight
    /// on this connection off it, as its batch limit allows. Empty while the
    /// other connections hold the whole budget of a server with an in-flight
    /// cap.
    fn take_window(&mut self, queued: &mut Vec<Request>) -> Vec<Request> {
        let mut size = self.batch_limit.window(queued.len());
        if let Some(slots) = &mut self.slots {
            size = slots.take(size);
        }
        let rest = queued.split_off(size);
        std::mem::replace(queued, rest)
    }

    /// The window taken last is answered: give its slots back to the budget.
    fn release_window(&mut self) {
        if let Some(slots) = &mut self.slots {
            slots.give_back();
        }
    }

    /// The server rejected the window taken last: give its slots back and
    /// shrink the budget.
    fn reject_window(&mut self) {
        if let Some(slots) = &mut self.slots {
            slots.rejected();
        }
    }

    /// Write `window`, in as many arrays as the server's batch limit asks, or
    /// one request per line to a server without batch support.
    fn write_window(&mut self, window: &[Request]) -> Result<(), raw_client::Error> {
        if window.is_empty() {
            return Ok(());
        }
        match self.batch_limit.arrays(window) {
            Some(arrays) => self.inner.try_send_batches(&arrays),
            None => self.inner.try_send_requests(window),
        }
    }

    /// Write `window`, retrying a bounded number of times on transport error.
    /// On give-up the error is reported to `send` via `make_err`. Returns
    /// `false` when the consumer channel is closed, so the caller can stop.
    fn send_with_retry<RS>(
        &mut self,
        window: &[Request],
        send: &mpsc::Sender<RS>,
        make_err: impl Fn(raw_client::Error) -> RS,
    ) -> bool {
        let mut retry = 0usize;
        while let Err(e) = self.write_window(window) {
            retry += 1;
            if retry > SEND_MAX_RETRIES {
                return send.send(make_err(e)).is_ok();
            }
            thread::sleep(SEND_RETRY_DELAY);
        }
        true
    }

    /// Spawn the tx listener on a background thread. `RQ`/`RS` are generic
    /// so this listener can be used standalone, outside a bwk/bwk-sp
    /// `Account`, with the consumer's own wrapper request/response types
    /// instead of `CoinRequest`/`CoinResponse` directly. The connection is
    /// pinged every 20 seconds, and ends when a ping goes unanswered.
    pub fn listen_txs<RQ, RS>(self) -> (mpsc::Sender<RQ>, mpsc::Receiver<RS>)
    where
        RQ: Into<CoinRequest> + Debug + Send + 'static,
        RS: From<CoinResponse> + Debug + Send + 'static,
    {
        let (sender, request) = mpsc::channel();
        let (response, receiver) = mpsc::channel();
        thread::spawn(move || listen_txs(self, response, request));

        (sender, receiver)
    }

    /// Spawn the header listener on a background thread. `RQ`/`RS` are
    /// generic so this listener can be used standalone, outside a bwk/bwk-sp
    /// `Account`, with the consumer's own wrapper request/response types
    /// instead of `HeaderRequest`/`HeaderResponse` directly. The connection
    /// is pinged every 20 seconds, and ends when a ping goes unanswered.
    pub fn listen_headers<RQ, RS>(self) -> (mpsc::Sender<RQ>, mpsc::Receiver<RS>)
    where
        RQ: Into<HeaderRequest> + Debug + Send + 'static,
        RS: From<HeaderResponse> + Debug + Send + 'static,
    {
        let (sender, request) = mpsc::channel();
        let (response, receiver) = mpsc::channel();
        thread::spawn(move || listen_headers(self, response, request));

        (sender, receiver)
    }

    /// Try to get a transaction by its txid
    ///
    /// # Errors
    ///
    /// This function will return an error if:
    ///   - fail to send the request
    ///   - parsing response fails
    ///   - the response is not of expected type
    ///   - the transaction does not exist
    pub fn get_tx(&mut self, txid: Txid) -> Result<Transaction, Error> {
        let request = Request::tx_get(txid).id(self.id());
        self.inner.try_send(&request)?;
        let req_id = request.id;
        self.index.insert(request.id, request);
        let resp = match self.inner.recv(&self.index) {
            Ok(r) => r,
            Err(e) => {
                self.index.remove(&req_id);
                return Err(e.into());
            }
        };
        for r in resp {
            if let Response::TxGet(TxGetResponse {
                id,
                result: TxGetResult::Raw(res),
            }) = r
            {
                if req_id == id {
                    self.index.remove(&req_id);
                    let raw_tx = match Vec::<u8>::from_hex(&res) {
                        Ok(raw) => raw,
                        Err(_) => {
                            return Err(Error::TxParsing);
                        }
                    };
                    let tx: Result<Transaction, _> =
                        Decodable::consensus_decode(&mut raw_tx.as_slice());
                    return tx.map_err(|_| Error::TxParsing);
                }
            } else if let Response::Error(ErrorResponse { id, .. }) = r {
                if req_id == id {
                    self.index.remove(&req_id);
                    // NOTE: it's very likely if we receive an error response from the server
                    // it's because the txid does not match any Transaction, but maybe we can
                    // do a better handling of the error case (for this we need check if responses
                    // from all electrum server implementations are consistant).
                    return Err(Error::TxDoesNotExists);
                }
            }
        }
        self.index.remove(&req_id);
        Err(Error::WrongResponse)
    }

    /// Get coins that pay to the given spk and their related transaction.
    /// This method will make several calls to the electrum server:
    ///   - it will first request a list of all transactions txid that have
    ///     an output paying to the spk.
    ///   - it will then fetch all txs, store them and extract all the coins
    ///     that pay to the given spk.
    ///   - it will return a list of (TxOut, OutPoint) and a map of transactions.
    ///
    /// # Errors
    ///
    /// This function will return an error if:
    ///   - a call to the electrum server fail
    #[allow(clippy::type_complexity)]
    pub fn get_coins_at(
        &mut self,
        script: &Script,
    ) -> Result<(Vec<(TxOut, OutPoint)>, HashMap<Txid, Transaction>), Error> {
        let mut txouts = Vec::new();
        let mut transactions = HashMap::new();
        let txs = self.get_coins_tx_at(script)?;
        for txid in txs {
            let tx = self.get_tx(txid)?;
            for (i, txout) in tx.output.iter().enumerate() {
                if *txout.script_pubkey == *script {
                    let outpoint = OutPoint {
                        txid,
                        vout: i as u32,
                    };
                    txouts.push((txout.clone(), outpoint));
                }
            }
            transactions.insert(txid, tx);
        }
        Ok((txouts, transactions))
    }

    /// Get a list of txid of all transaction that have an output paying to the
    ///   given spk
    ///
    /// # Errors
    ///
    /// This function will return an error if:
    ///   - fail sending the request
    ///   - receive a wrong response
    pub fn get_coins_tx_at(&mut self, script: &Script) -> Result<Vec<Txid>, Error> {
        let request = Request::sh_get_history(script).id(self.id());
        self.inner.try_send(&request)?;
        let req_id = request.id;
        self.index.insert(request.id, request);
        let resp = match self.inner.recv(&self.index) {
            Ok(r) => r,
            Err(e) => {
                self.index.remove(&req_id);
                return Err(e.into());
            }
        };
        for r in resp {
            if let Response::SHGetHistory(SHGetHistoryResponse { id, history }) = r {
                if req_id == id {
                    self.index.remove(&req_id);
                    let history: Vec<_> = history.into_iter().map(|r| r.txid).collect();
                    return Ok(history);
                }
            }
        }
        self.index.remove(&req_id);
        Err(Error::WrongResponse)
    }

    /// Broadcast the given transaction.
    ///
    /// # Errors
    ///
    /// This function will return an error if:
    ///   - fail to send the request
    ///   - get a wrong response
    pub fn broadcast(&mut self, tx: &Transaction) -> Result<(), Error> {
        let raw_tx = serialize_hex(tx);
        log::debug!("electrum::Client().broadcast(): {raw_tx:?}");
        let request = Request::tx_broadcast(raw_tx);
        self.inner.try_send(&request)?;
        let req_id = request.id;
        self.index.insert(request.id, request);
        let resp = match self.inner.recv(&self.index) {
            Ok(r) => r,
            Err(e) => {
                self.index.remove(&req_id);
                return Err(e.into());
            }
        };
        log::debug!("electrum::Client().broadcast(): receive response: {resp:?}");
        for r in resp {
            if let Response::TxBroadcast(TxBroadcastResponse { id, .. }) = r {
                if req_id == id {
                    self.index.remove(&req_id);
                    return Ok(());
                }
            }
        }
        self.index.remove(&req_id);
        Err(Error::WrongResponse)
    }

    /// Broadcast a fully signed transaction and return its txid on success.
    ///
    /// Unlike [`Client::broadcast`], a server rejection (`Response::Error`) is
    /// surfaced as [`Error::Rejected`] with the server's message instead of
    /// the opaque [`Error::WrongResponse`].
    pub fn broadcast_tx(&mut self, tx: &Transaction) -> Result<Txid, Error> {
        let raw_tx = serialize_hex(tx);
        let request = Request::tx_broadcast(raw_tx);
        let req_id = request.id;
        self.inner.try_send(&request)?;
        self.index.insert(req_id, request);
        // electrs may answer with an empty response while it is still busy with a
        // prior request, which surfaces as a parse error rather than our answer.
        // Re-read until the response carrying our id arrives (or we give up),
        // instead of failing on the transient empty line.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let resp = match self.inner.recv(&self.index) {
                Ok(r) => r,
                Err(_) if Instant::now() < deadline => continue,
                Err(e) => {
                    self.index.remove(&req_id);
                    return Err(e.into());
                }
            };
            for r in resp {
                match r {
                    Response::TxBroadcast(TxBroadcastResponse { id, .. }) if id == req_id => {
                        self.index.remove(&req_id);
                        return Ok(tx.compute_txid());
                    }
                    Response::Error(ErrorResponse {
                        id,
                        error: ErrorResult { message, .. },
                    }) if id == req_id => {
                        self.index.remove(&req_id);
                        return Err(Error::Rejected(message));
                    }
                    _ => {}
                }
            }
            if Instant::now() >= deadline {
                self.index.remove(&req_id);
                return Err(Error::WrongResponse);
            }
        }
    }

    /// Returns the URL of the electrum client.
    ///
    /// # Returns
    /// A `String` containing the URL of the electrum server.
    pub fn url(&self) -> String {
        self.url.clone()
    }

    /// Returns the port of the electrum client.
    ///
    /// # Returns
    /// A `u16` containing the port of the electrum server.
    pub fn port(&self) -> u16 {
        self.port
    }
}

fn decode_tx_merkle_branch(merkle: &[String]) -> Result<Vec<[u8; MERKLE_HASH_BYTES]>, DecodeError> {
    let mut out = Vec::with_capacity(merkle.len());
    for (idx, hex) in merkle.iter().enumerate() {
        let bytes = Vec::<u8>::from_hex(hex)
            .map_err(|source| DecodeError::MerkleHex { index: idx, source })?;
        if bytes.len() != MERKLE_HASH_BYTES {
            return Err(DecodeError::MerkleHashLength {
                index: idx,
                got: bytes.len(),
            });
        }
        let mut raw = [0u8; MERKLE_HASH_BYTES];
        raw.copy_from_slice(&bytes);
        // Electrum reports siblings as display-order (big-endian) hex.
        // Reverse to internal (little-endian) order here, so consumers feed
        // the branch straight into merkle verification.
        raw.reverse();
        out.push(raw);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::electrum::response::TxGetMerkleResponse;
    use serde_json::{json, Value};
    use std::{
        collections::BTreeSet,
        io::{BufRead, BufReader, Write},
        net::{TcpListener, TcpStream},
    };

    /// `Client::new` against a local fake server, on its own thread since it
    /// blocks on the `server.version` reply, and the server side of that
    /// connection.
    fn connect_to_fake_server() -> (
        thread::JoinHandle<Result<Client, Error>>,
        BufReader<TcpStream>,
    ) {
        connect_to(&TcpListener::bind("127.0.0.1:0").unwrap())
    }

    /// `Client::new` against the local fake server `server`, as
    /// [`connect_to_fake_server`] does.
    fn connect_to(
        server: &TcpListener,
    ) -> (
        thread::JoinHandle<Result<Client, Error>>,
        BufReader<TcpStream>,
    ) {
        let port = server.local_addr().unwrap().port();
        let client =
            thread::spawn(move || Client::new("127.0.0.1", port, CertificateCheck::Validate));
        let (stream, _) = server.accept().unwrap();
        stream.set_read_timeout(Some(PING_INTERVAL * 5)).unwrap();
        (client, BufReader::new(stream))
    }

    /// Read the `server.version` request and answer it with `reply`, the
    /// `result` or `error` member. Returns the request params.
    fn answer_server_version(server: &mut BufReader<TcpStream>, reply: Value) -> Value {
        let mut line = String::new();
        server.read_line(&mut line).unwrap();
        let request: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(request["method"], "server.version");
        let mut answer = json!({"jsonrpc": "2.0", "id": request["id"]});
        answer
            .as_object_mut()
            .unwrap()
            .extend(reply.as_object().unwrap().clone());
        server
            .get_mut()
            .write_all(format!("{answer}\n").as_bytes())
            .unwrap();
        request["params"].clone()
    }

    /// A client connected to a local fake server that reports `software`, and
    /// the server side of that connection.
    fn client_on_fake_server(software: &str) -> (Client, BufReader<TcpStream>) {
        let (client, mut server) = connect_to_fake_server();
        answer_server_version(&mut server, json!({"result": [software, "1.4"]}));
        (client.join().unwrap().unwrap(), server)
    }

    /// A tx listener on a new connection to the local fake server `server`,
    /// which reports `software`, and the server side of that connection.
    fn listener_on(
        server: &TcpListener,
        software: &str,
    ) -> (
        mpsc::Sender<CoinRequest>,
        mpsc::Receiver<CoinResponse>,
        BufReader<TcpStream>,
    ) {
        let (client, mut stream) = connect_to(server);
        answer_server_version(&mut stream, json!({"result": [software, "1.4"]}));
        let (request, response) = client
            .join()
            .unwrap()
            .unwrap()
            .listen_txs::<CoinRequest, CoinResponse>();
        (request, response, stream)
    }

    /// A tx listener on a fresh connection to a local fake server that
    /// reports `software`, and the server side of that connection.
    fn listener_on_fake_server(
        software: &str,
    ) -> (
        mpsc::Sender<CoinRequest>,
        mpsc::Receiver<CoinResponse>,
        BufReader<TcpStream>,
    ) {
        let (client, server) = client_on_fake_server(software);
        let (request, response) = client.listen_txs::<CoinRequest, CoinResponse>();
        (request, response, server)
    }

    /// The next request the server reads, a batch of one, as its method and
    /// id.
    fn read_request(server: &mut BufReader<TcpStream>) -> (String, u64) {
        let [request]: [Value; 1] = read_batch(server).try_into().unwrap();
        (
            request["method"].as_str().unwrap().to_string(),
            request["id"].as_u64().unwrap(),
        )
    }

    /// The next array the server reads.
    fn read_batch(server: &mut BufReader<TcpStream>) -> Vec<Value> {
        let mut line = String::new();
        server.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    /// Assert the client writes nothing for twice the ping interval.
    fn assert_silent(server: &mut BufReader<TcpStream>) {
        server
            .get_ref()
            .set_read_timeout(Some(PING_INTERVAL * 2))
            .unwrap();
        let mut line = String::new();
        let early = server.read_line(&mut line).unwrap_err();
        assert_eq!(early.kind(), std::io::ErrorKind::WouldBlock);
        server
            .get_ref()
            .set_read_timeout(Some(PING_INTERVAL * 5))
            .unwrap();
    }

    /// The next `count` lines the server reads, each a single request rather
    /// than an array.
    fn read_objects(server: &mut BufReader<TcpStream>, count: usize) -> Vec<Value> {
        (0..count)
            .map(|_| {
                let mut line = String::new();
                server.read_line(&mut line).unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                assert!(request.is_object(), "not a single request: {line}");
                request
            })
            .collect()
    }

    /// Answer every `scripthash.subscribe` of `requests` with an empty status,
    /// one response per line.
    fn answer_subscribes_one_per_line(server: &mut BufReader<TcpStream>, requests: &[Value]) {
        for request in requests {
            let answer = subscribe_answer(request);
            server
                .get_mut()
                .write_all(format!("{answer}\n").as_bytes())
                .unwrap();
        }
    }

    /// The next array the server reads, once answered.
    fn read_batch_answered(server: &mut BufReader<TcpStream>) -> Vec<Value> {
        let batch = read_batch(server);
        answer_subscribes(server, &batch);
        batch
    }

    /// Answer every `scripthash.subscribe` of `batch` with an empty status.
    fn answer_subscribes(server: &mut BufReader<TcpStream>, batch: &[Value]) {
        let answers: Vec<Value> = batch.iter().map(subscribe_answer).collect();
        server
            .get_mut()
            .write_all(format!("{}\n", Value::from(answers)).as_bytes())
            .unwrap();
    }

    /// An empty status answering the `scripthash.subscribe` `request`.
    fn subscribe_answer(request: &Value) -> Value {
        assert_eq!(request["method"], "blockchain.scripthash.subscribe");
        json!({"jsonrpc": "2.0", "id": request["id"], "result": null})
    }

    /// `count` distinct scripts.
    fn scripts(count: u16) -> Vec<ScriptBuf> {
        (0..count)
            .map(|i| ScriptBuf::from_bytes(i.to_le_bytes().to_vec()))
            .collect()
    }

    /// The scripts of the next status report of the listener.
    fn next_statuses(response: &mpsc::Receiver<CoinResponse>) -> BTreeSet<ScriptBuf> {
        match response.recv_timeout(PING_INTERVAL * 5).unwrap() {
            CoinResponse::Status(statuses) => statuses.into_keys().collect(),
            other => panic!("unexpected response: {other:?}"),
        }
    }

    /// The scripts the listener reports a status for, until it has `count`.
    fn statuses(response: &mpsc::Receiver<CoinResponse>, count: usize) -> BTreeSet<ScriptBuf> {
        let mut spks = BTreeSet::new();
        while spks.len() < count {
            spks.extend(next_statuses(response));
        }
        spks
    }

    #[test]
    fn an_unbounded_server_gets_the_batch_in_one_array() {
        let (request, response, mut server) = listener_on_fake_server("electrs/0.10.9");

        request.send(CoinRequest::Subscribe(scripts(45))).unwrap();

        let batch = read_batch(&mut server);
        assert_eq!(batch.len(), 45);
        answer_subscribes(&mut server, &batch);
        assert_eq!(statuses(&response, 45), scripts(45).into_iter().collect());
    }

    #[test]
    fn a_per_array_cap_gets_every_array_before_any_answer() {
        let (request, response, mut server) = listener_on_fake_server("electrs-esplora 0.4.1");

        request.send(CoinRequest::Subscribe(scripts(45))).unwrap();

        let batches = [
            read_batch(&mut server),
            read_batch(&mut server),
            read_batch(&mut server),
        ];
        let sizes: Vec<usize> = batches.iter().map(Vec::len).collect();
        assert_eq!(sizes, vec![20, 20, 5]);
        for batch in &batches {
            answer_subscribes(&mut server, batch);
        }
        assert_eq!(statuses(&response, 45), scripts(45).into_iter().collect());
    }

    #[test]
    fn an_in_flight_cap_waits_for_the_answers_before_the_next_array() {
        let (request, response, mut server) = listener_on_fake_server("Fulcrum 2.1.4");

        request.send(CoinRequest::Subscribe(scripts(400))).unwrap();

        let first = read_batch(&mut server);
        assert_eq!(first.len(), 345);
        assert_silent(&mut server);
        answer_subscribes(&mut server, &first);
        let second = read_batch(&mut server);
        assert_eq!(second.len(), 55);
        answer_subscribes(&mut server, &second);
        assert_eq!(statuses(&response, 400), scripts(400).into_iter().collect());
    }

    #[test]
    fn the_connections_to_an_in_flight_capped_server_share_the_cap() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let (request_a, response_a, mut server_a) = listener_on(&server, "Fulcrum 2.1.4");
        let (request_b, response_b, mut server_b) = listener_on(&server, "Fulcrum 2.1.4");

        request_a
            .send(CoinRequest::Subscribe(scripts(345)))
            .unwrap();
        let batch_a = read_batch(&mut server_a);
        request_b.send(CoinRequest::Subscribe(scripts(10))).unwrap();

        assert_eq!(batch_a.len(), 345);
        assert_silent(&mut server_b);
        answer_subscribes(&mut server_a, &batch_a);
        let batch_b = read_batch(&mut server_b);
        assert_eq!(batch_b.len(), 10);
        answer_subscribes(&mut server_b, &batch_b);
        assert_eq!(
            statuses(&response_a, 345),
            scripts(345).into_iter().collect()
        );
        assert_eq!(statuses(&response_b, 10), scripts(10).into_iter().collect());
    }

    #[test]
    fn a_connection_with_a_long_queue_leaves_slots_to_the_others() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let (request_a, _response_a, mut server_a) = listener_on(&server, "Fulcrum 2.1.4");
        let (request_b, response_b, mut server_b) = listener_on(&server, "Fulcrum 2.1.4");

        request_a
            .send(CoinRequest::Subscribe(scripts(1000)))
            .unwrap();
        let batch_a = read_batch(&mut server_a);
        request_b.send(CoinRequest::Subscribe(scripts(10))).unwrap();
        assert_eq!(batch_a.len(), 345);
        assert_silent(&mut server_b);

        // The next batch of A is left unanswered: B must not need its slots.
        answer_subscribes(&mut server_a, &batch_a);
        let batch_b = read_batch(&mut server_b);
        assert_eq!(batch_b.len(), 10);
        answer_subscribes(&mut server_b, &batch_b);
        assert_eq!(statuses(&response_b, 10), scripts(10).into_iter().collect());
    }

    #[test]
    fn a_rejected_array_is_written_again_in_a_smaller_one() {
        let (request, response, mut server) = listener_on_fake_server("Fulcrum 2.1.4");

        request.send(CoinRequest::Subscribe(scripts(400))).unwrap();
        let rejected = read_batch(&mut server);
        server
            .get_mut()
            .write_all(b"{\"error\":{\"code\":4,\"message\":\"Batch limit exceeded\"},\"id\":null,\"jsonrpc\":\"2.0\"}\n")
            .unwrap();
        let batches = [
            read_batch_answered(&mut server),
            read_batch_answered(&mut server),
            read_batch_answered(&mut server),
        ];

        assert_eq!(rejected.len(), 345);
        let sizes: Vec<usize> = batches.iter().map(Vec::len).collect();
        assert_eq!(sizes, vec![172, 172, 56]);
        assert_eq!(batches[0][..], rejected[..172]);
        assert_eq!(statuses(&response, 400), scripts(400).into_iter().collect());
    }

    #[test]
    fn an_unbatched_server_gets_single_requests_in_windows() {
        let (request, response, mut server) =
            listener_on_fake_server("ElectrumPersonalServer 0.2.4");

        request.send(CoinRequest::Subscribe(scripts(120))).unwrap();
        let first = read_objects(&mut server, 50);
        assert_silent(&mut server);
        answer_subscribes_one_per_line(&mut server, &first);
        let first_statuses = next_statuses(&response);
        let second = read_objects(&mut server, 50);
        answer_subscribes_one_per_line(&mut server, &second);
        let second_statuses = next_statuses(&response);
        let third = read_objects(&mut server, 20);
        answer_subscribes_one_per_line(&mut server, &third);
        let third_statuses = next_statuses(&response);

        let ids: BTreeSet<u64> = [first, second, third]
            .iter()
            .flatten()
            .map(|request| request["id"].as_u64().unwrap())
            .collect();
        assert_eq!(ids.len(), 120);
        let sizes = [&first_statuses, &second_statuses, &third_statuses].map(BTreeSet::len);
        assert_eq!(sizes, [50, 50, 20]);
        let all: BTreeSet<ScriptBuf> = [first_statuses, second_statuses, third_statuses]
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(all, scripts(120).into_iter().collect());
    }

    #[test]
    fn an_unbatched_server_gets_a_single_ping() {
        let (_request, _response, mut server) =
            listener_on_fake_server("ElectrumPersonalServer 0.2.4");

        let [ping] = read_objects(&mut server, 1).try_into().unwrap();

        assert_eq!(ping["method"], "server.ping");
    }

    #[test]
    fn the_first_message_is_server_version() {
        let (client, mut server) = connect_to_fake_server();

        let params =
            answer_server_version(&mut server, json!({"result": ["electrs/0.10.9", "1.4"]}));

        assert_eq!(
            params,
            json!([format!("bwk {}", env!("CARGO_PKG_VERSION")), "1.4"])
        );
        client.join().unwrap().unwrap();
    }

    #[test]
    fn a_refused_server_version_fails_the_connection() {
        let (client, mut server) = connect_to_fake_server();

        answer_server_version(
            &mut server,
            json!({"error": {"code": 1, "message": "unsupported protocol version: 1.4"}}),
        );

        let err = client.join().unwrap().unwrap_err();
        assert!(
            matches!(&err, Error::VersionRefused(message) if message == "unsupported protocol version: 1.4"),
            "expected a refused handshake, got {err:?}"
        );
    }

    #[test]
    fn keepalive_pings_the_connection_after_the_interval() {
        let (_request, _response, mut server) = listener_on_fake_server("electrs/0.10.9");

        let (method, _) = read_request(&mut server);

        assert_eq!(method, "server.ping");
    }

    #[test]
    fn keepalive_pong_is_swallowed() {
        let (_request, response, mut server) = listener_on_fake_server("electrs/0.10.9");
        let (_, id) = read_request(&mut server);

        let pong = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":null}}\n");
        server.get_mut().write_all(pong.as_bytes()).unwrap();

        let (method, _) = read_request(&mut server);
        assert_eq!(method, "server.ping");
        assert!(matches!(
            response.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
    }

    #[test]
    fn keepalive_answered_pings_keep_the_connection() {
        let (_request, response, mut server) = listener_on_fake_server("electrs/0.10.9");
        let started = Instant::now();

        while started.elapsed() < PING_TIMEOUT * 2 {
            let (method, id) = read_request(&mut server);
            assert_eq!(method, "server.ping");
            let pong = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":null}}\n");
            server.get_mut().write_all(pong.as_bytes()).unwrap();
        }

        assert!(matches!(
            response.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
    }

    #[test]
    fn keepalive_unanswered_ping_ends_the_connection() {
        let (_request, response, mut server) = listener_on_fake_server("electrs/0.10.9");
        let (method, _) = read_request(&mut server);
        assert_eq!(method, "server.ping");

        assert!(matches!(
            response.recv_timeout(PING_TIMEOUT * 5),
            Ok(CoinResponse::Error(CoinError::Transport(
                raw_client::Error::Disconnected
            )))
        ));
        // The pings sent before the timeout, then the closed connection.
        let mut line = String::new();
        while server.read_line(&mut line).unwrap() != 0 {
            line.clear();
        }
    }

    #[test]
    fn unanswered_requests_end_the_connection() {
        let (request, response, mut server) = listener_on_fake_server("electrs/0.10.9");

        request.send(CoinRequest::Subscribe(scripts(2))).unwrap();

        assert_eq!(read_batch(&mut server).len(), 2);
        assert!(matches!(
            response.recv_timeout(PING_TIMEOUT * 5),
            Ok(CoinResponse::Error(CoinError::Transport(
                raw_client::Error::Disconnected
            )))
        ));
    }

    #[test]
    fn keepalive_does_not_outlive_a_dropped_consumer() {
        let (request, response, _server) = listener_on_fake_server("electrs/0.10.9");

        drop(request);

        assert!(matches!(
            response.recv_timeout(PING_INTERVAL * 5),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
    }

    #[test]
    fn decode_tx_merkle_branch_sample() {
        // Sample from electrum/src/electrum/response.rs::tests::tx_get_merkle.
        let response = r#"{"jsonrpc": "2.0", "result": {"block_height": 200000, "merkle": ["ffa0267c8f2af736858894d6f3e5081a05e2ec16dc98f78a80f376ce35077491", "d0039b6be844e631698f57fa02bbfbfb5e8b680f3ebb17646631e6ec9f91f6e6", "bbe3063ce3d04c2e3f18e494a287867f81ad1182b62a1ecb3e1ea2686edcea20", "1d15a2423f52d4aa281a2ac389c0a5a601ed08bdf814494ddf7697196860b801", "b63e58ec9f5ee2e268f1540af8bb0e5b8fd0ce7cd6877a174e6178c676d6b574", "7407724b98c77cdbf070f3fe297839de2bef50fead98b452883f0f3a4643cde2", "d029f17725e71e3c025bd7d0505006dc859af5450d0b6dd092ee88c0d98f9a25", "e4df974d81ab4fdf35f635024a01f20aa88af9f520215708b339dbc5bceddf63", "20f4202f18666483306f175e1c9c521741845afcf2710f0b0d42602ac72c5fd6"], "pos": 2}, "id": 0}"#;
        let resp: TxGetMerkleResponse = serde_json::from_str(response).unwrap();
        let merkle = resp.result.merkle;
        assert_eq!(merkle.len(), 9);
        let branch = decode_tx_merkle_branch(&merkle).unwrap();
        assert_eq!(branch.len(), 9);
        for h in &branch {
            assert_eq!(h.len(), 32);
        }
        // The decoder returns internal (little-endian) order: each sibling is
        // the byte-reverse of its display-order hex above.
        let first_hex = hex_conservative::DisplayHex::to_lower_hex_string(&branch[0][..]);
        assert_eq!(
            first_hex,
            "91740735ce76f3808af798dc16ece2051a08e5f3d694888536f72a8f7c26a0ff"
        );
        let last_hex = hex_conservative::DisplayHex::to_lower_hex_string(&branch[8][..]);
        assert_eq!(
            last_hex,
            "d65f2cc72a60420d0b0f71f2fc5a844117529c1c5e176f30836466182f20f420"
        );
    }

    #[test]
    fn decode_tx_merkle_branch_bad_length() {
        // 30 bytes (60 hex chars) instead of 32.
        let merkle = vec!["ab".repeat(30)];
        let err = decode_tx_merkle_branch(&merkle).unwrap_err();
        match err {
            DecodeError::MerkleHashLength { index, got } => {
                assert_eq!(index, 0);
                assert_eq!(got, 30);
            }
            e => panic!("unexpected error: {e:?}"),
        }
    }

    #[test]
    fn decode_tx_merkle_branch_bad_hex() {
        let merkle = vec!["zz".repeat(32)];
        let err = decode_tx_merkle_branch(&merkle).unwrap_err();
        match err {
            DecodeError::MerkleHex { index, .. } => assert_eq!(index, 0),
            e => panic!("unexpected error: {e:?}"),
        }
    }
}
