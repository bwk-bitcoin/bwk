//! The scan loop: what an [`ElectrumScanner`](crate::scanner::ElectrumScanner)
//! does with one Electrum connection.
//!
//! It subscribes to the watched scripthashes, folds every status, history and
//! transaction the server reports into the coin store, and grows the watch
//! window as the address store moves its tip. It records reported confirmation
//! heights as pending claims and stops there: nothing here reads a header,
//! verifies a proof or promotes a claim. That is the reconciler's half, and it
//! runs against the validated chain over its own connection.
//!
//! A scan run without a header scanner has no reconciler: it asks this same
//! connection for the header at each height a claim waits on, and confirms
//! the claim in that block, trusting the server.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::ControlFlow,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
};

use bwk_backoff::Backoff;
use bwk_descriptor::derivator::SpkDerivator;
use bwk_persist::storage::Store;
use miniscript::bitcoin::{block::Header, ScriptBuf, Txid};

use crate::{
    address_store::AddressTip,
    client::{CoinError, CoinRequest, CoinResponse},
    coin_store::CoinStore,
    fanout::Fanout,
    notification::{Notification, NotificationSender, TxListenerNotif},
    profile::ScanProfile,
    tx_listener,
    worker::IDLE_BACKOFF_MS,
};

/// Keychain discriminants stored in the statuses value `(status, keychain,
/// index)`, shared by the writer here and the reader
/// (`ElectrumScanner::from_stores`).
pub const STATUS_KEYCHAIN_RECEIVE: u32 = 0;
pub const STATUS_KEYCHAIN_CHANGE: u32 = 1;

/// Woken after each batch of scanned state the listener folded, so every
/// reconciler on this scanner runs its pass without polling the stores.
pub type ScanListeners = Arc<Fanout<()>>;

/// Headers the scan connection returned, by height, for a scan run without a
/// header scanner. `None` while the request is in flight.
type ServerHeaders = BTreeMap<u32, Option<Header>>;

// On a dead channel the listener bails out and hands `$statuses` back to the
// caller (so a later restart can reuse it), mirroring the normal return paths.
macro_rules! send_notif {
    ($notification:expr, $request:expr, $statuses:expr, $msg:expr) => {
        let res = $notification.send($msg.into());
        if res.is_err() {
            // stop detached client
            let _ = $request.send(CoinRequest::Stop);
            return $statuses;
        }
    };
}

macro_rules! send_electrum {
    ($request:expr, $notification:expr, $statuses:expr, $msg:expr) => {
        if $request.send($msg).is_err() {
            send_notif!(
                $notification,
                $request,
                $statuses,
                TxListenerNotif::Disconnected
            );
            return $statuses;
        }
    };
}

/// Drive one Electrum connection until `stop_request` is set or the connection
/// dies, folding everything the server reports into `coin_store`. The exit is
/// notified as `TxListenerNotif::Stopped` for the first and
/// `TxListenerNotif::Disconnected` for the second. Returns the
/// statuses store so the next listener can reuse it. Without a
/// `header_scanner`, the claims are confirmed here against the headers this
/// connection returns.
#[allow(clippy::too_many_arguments)]
pub fn listen_txs<P>(
    coin_store: Arc<Mutex<CoinStore<P>>>,
    derivator: SpkDerivator,
    notification: impl Into<NotificationSender>,
    address_tip: mpsc::Receiver<AddressTip>,
    stop_request: Arc<AtomicBool>,
    request: mpsc::Sender<CoinRequest>,
    response: mpsc::Receiver<CoinResponse>,
    mut statuses: P::StatusesStore,
    scan_listeners: ScanListeners,
    header_scanner: bool,
) -> P::StatusesStore
where
    P: ScanProfile,
{
    log::info!("listen_txs(): started");
    let notification = notification.into();
    let mut server_headers = (!header_scanner).then(ServerHeaders::new);
    send_notif!(notification, request, statuses, TxListenerNotif::Started);

    let initial_keys: Vec<ScriptBuf> = match statuses.keys() {
        Ok(it) => it.collect(),
        Err(e) => {
            log::error!("listen_txs(): statuses keys: {e}");
            Vec::new()
        }
    };
    if !initial_keys.is_empty() {
        send_electrum!(
            request,
            notification,
            statuses,
            CoinRequest::Subscribe(initial_keys)
        );
    }

    // The spks whose history was asked and not answered yet.
    let mut history_in_flight = BTreeSet::new();
    refresh_unconfirmed_history(&coin_store, &request, &mut history_in_flight);

    // The txs asked and not answered yet.
    let mut txs_in_flight = BTreeSet::new();
    fetch_missing_txs(&coin_store, &request, &mut txs_in_flight);

    let mut backoff = Backoff::new_ms(IDLE_BACKOFF_MS);
    loop {
        // stop request from consumer side
        if stop_request.load(Ordering::Relaxed) {
            send_notif!(notification, request, statuses, TxListenerNotif::Stopped);
            let _ = request.send(CoinRequest::Stop);
            return statuses;
        }

        let mut received = false;

        // listen for AddressTip update
        match address_tip.try_recv() {
            Ok(tip) => {
                // Tips only grow: the last one queued covers the others, so
                // the whole growth goes out in one subscribe request.
                let tip = address_tip.try_iter().last().unwrap_or(tip);
                log::debug!("listen_txs() receive {tip:?}");
                received = true;
                if handle_address_tip::<P>(tip, &derivator, &mut statuses, &request, &notification)
                    .is_break()
                {
                    return statuses;
                }
            }
            Err(e) => match e {
                mpsc::TryRecvError::Empty => {}
                mpsc::TryRecvError::Disconnected => {
                    log::error!("listen_txs(): address store disconnected");
                    send_notif!(
                        notification,
                        request,
                        statuses,
                        TxListenerNotif::Error(tx_listener::Error::AddressStoreDisconnected)
                    );
                    // FIXME: what should we do there?
                    // it's AddressStore being dropped, but she should keep upating
                    // the actual spk set even if it cannot grow anymore
                }
            },
        }

        // listen for response
        match response.try_recv() {
            Ok(rsp) => {
                log::debug!("listen_txs() receive {}", rsp.summary());
                received = true;
                match rsp {
                    CoinResponse::Status(elct_status) => {
                        if handle_status_response(
                            elct_status,
                            &mut statuses,
                            &coin_store,
                            &mut history_in_flight,
                            &request,
                            &notification,
                        )
                        .is_break()
                        {
                            return statuses;
                        }
                        scan_listeners.notify(());
                    }
                    CoinResponse::History(map) => {
                        if handle_history_response_msg(
                            map,
                            &coin_store,
                            &mut history_in_flight,
                            &mut txs_in_flight,
                            &request,
                            &notification,
                        )
                        .is_break()
                        {
                            return statuses;
                        }
                        // Set only without a header scanner: confirm on the server's headers.
                        if let Some(headers) = server_headers.as_mut() {
                            if confirm_reported(&coin_store, headers, &request, &notification)
                                .is_break()
                            {
                                return statuses;
                            }
                        }
                        scan_listeners.notify(());
                    }
                    CoinResponse::Txs(txs) => {
                        for tx in &txs {
                            txs_in_flight.remove(&tx.compute_txid());
                        }
                        coin_store
                            .lock()
                            .expect("poisoned")
                            .handle_txs_response(txs);
                        // The tx bytes a queued claim waited on may have landed.
                        // Set only without a header scanner: confirm on the server's headers.
                        if let Some(headers) = server_headers.as_mut() {
                            if confirm_reported(&coin_store, headers, &request, &notification)
                                .is_break()
                            {
                                return statuses;
                            }
                        }
                        scan_listeners.notify(());
                    }
                    CoinResponse::Headers(landed) => {
                        let Some(headers) = server_headers.as_mut() else {
                            log::warn!("listen_txs(): unsolicited Headers");
                            continue;
                        };
                        headers.extend(landed.into_iter().map(|(h, header)| (h, Some(header))));
                        if confirm_reported(&coin_store, headers, &request, &notification)
                            .is_break()
                        {
                            return statuses;
                        }
                        scan_listeners.notify(());
                    }
                    CoinResponse::TxMerkle { txid, height, .. } => {
                        // Proof fetching rides the validator's own connection;
                        // nothing here ever asks for one.
                        log::warn!("listen_txs(): unsolicited TxMerkle for {txid}@{height}");
                    }
                    CoinResponse::Stopped => {
                        send_notif!(
                            notification,
                            request,
                            statuses,
                            TxListenerNotif::Disconnected
                        );
                        let _ = request.send(CoinRequest::Stop);
                        return statuses;
                    }
                    CoinResponse::Error(e) => {
                        if let CoinError::HistoryFetch { spk, .. } = &e {
                            history_in_flight.remove(spk);
                        }
                        // The next history answer asks it again.
                        if let CoinError::TxFetch { txid, .. } | CoinError::TxDecode { txid, .. } =
                            &e
                        {
                            txs_in_flight.remove(txid);
                        }
                        // Forget a failed header fetch so a later pass asks again.
                        if let (
                            Some(headers),
                            CoinError::HeaderFetch { height, .. }
                            | CoinError::HeaderDecode { height, .. },
                        ) = (server_headers.as_mut(), &e)
                        {
                            headers.remove(height);
                        }
                        send_notif!(
                            notification,
                            request,
                            statuses,
                            TxListenerNotif::Error(e.into())
                        );
                    }
                }
            }
            Err(e) => match e {
                mpsc::TryRecvError::Empty => {}
                mpsc::TryRecvError::Disconnected => {
                    // NOTE: here the electrum client is dropped, we cannot continue
                    log::error!("listen_txs() electrum client stopped unexpectedly");
                    send_notif!(
                        notification,
                        request,
                        statuses,
                        TxListenerNotif::Disconnected
                    );
                    let _ = request.send(CoinRequest::Stop);
                    return statuses;
                }
            },
        }

        if received {
            backoff.reset();
            continue;
        }
        backoff.snooze();
    }
}

fn flush_statuses<S: Store>(statuses: &mut S) {
    if let Err(e) = statuses.flush() {
        log::error!("listen_txs(): statuses flush: {e}");
    }
}

/// Replicate the `send_electrum!`/`send_notif!` failure path: tell the consumer
/// the connection dropped, and if even that fails, ask the client to stop.
/// Returns `Break` so the caller can end the listener thread.
fn signal_disconnected(
    request: &mpsc::Sender<CoinRequest>,
    notification: &NotificationSender,
) -> ControlFlow<()> {
    if notification
        .send(TxListenerNotif::Disconnected.into())
        .is_err()
    {
        let _ = request.send(CoinRequest::Stop);
    }
    ControlFlow::Break(())
}

/// Grow the watched spk set for an `AddressTip`: register the new receive/change
/// gaps in `statuses`, then subscribe to them. `Break` ends the listener thread.
fn handle_address_tip<P: ScanProfile>(
    tip: AddressTip,
    derivator: &SpkDerivator,
    statuses: &mut P::StatusesStore,
    request: &mpsc::Sender<CoinRequest>,
    notification: &NotificationSender,
) -> ControlFlow<()> {
    let AddressTip { recv, change } = tip;
    let watched: BTreeSet<(u32, u32)> = match statuses.values() {
        Ok(it) => it.map(|(_, keychain, index)| (keychain, index)).collect(),
        Err(e) => {
            log::error!("listen_txs(): statuses values: {e}");
            BTreeSet::new()
        }
    };
    let mut sub = watch_missing::<P>(statuses, &watched, STATUS_KEYCHAIN_RECEIVE, recv, |i| {
        derivator.receive_spk_at(i)
    });
    sub.extend(watch_missing::<P>(
        statuses,
        &watched,
        STATUS_KEYCHAIN_CHANGE,
        change,
        |i| derivator.change_spk_at(i),
    ));
    if !sub.is_empty() {
        flush_statuses(statuses);
        if request.send(CoinRequest::Subscribe(sub)).is_err() {
            return signal_disconnected(request, notification);
        }
    }
    ControlFlow::Continue(())
}

/// Register in `statuses` the `keychain` spks below `tip` missing from
/// `watched`, and return them. Only those are derived: a derivation costs tens
/// of microseconds and this runs on every tip move.
fn watch_missing<P: ScanProfile>(
    statuses: &mut P::StatusesStore,
    watched: &BTreeSet<(u32, u32)>,
    keychain: u32,
    tip: u32,
    derive: impl Fn(u32) -> ScriptBuf,
) -> Vec<ScriptBuf> {
    let mut sub = vec![];
    for index in (0..tip).filter(|i| !watched.contains(&(keychain, *i))) {
        let spk = derive(index);
        if let Err(e) = statuses.insert(spk.clone(), (None, keychain, index)) {
            log::error!("listen_txs(): statuses insert: {e}");
            continue;
        }
        sub.push(spk);
    }
    sub
}

/// Fold an Electrum `Status` response: diff against the local statuses, request
/// history for changed-non-empty scripthashes, clear the cleared ones, and flush
/// if any local status changed. `Break` ends the listener thread.
///
/// A script whose history is in flight is not asked again: the server sent this
/// status before that answer, so the answer reflects it or a later state. A
/// status read together with the answer is handed over after it, so it asks
/// again.
fn handle_status_response<P: ScanProfile>(
    elct_status: BTreeMap<ScriptBuf, Option<String>>,
    statuses: &mut P::StatusesStore,
    coin_store: &Mutex<CoinStore<P>>,
    history_in_flight: &mut BTreeSet<ScriptBuf>,
    request: &mpsc::Sender<CoinRequest>,
    notification: &NotificationSender,
) -> ControlFlow<()> {
    let mut history = vec![];
    let mut dirty = false;
    for (spk, status) in elct_status {
        match statuses.get(&spk) {
            Ok(Some((s, _, _))) => {
                // status is registered
                if s != status {
                    // status changed
                    if status.is_some() {
                        // not empty: ask for tx changes
                        if history_in_flight.insert(spk.clone()) {
                            history.push(spk.clone());
                        }
                    } else {
                        // Some(_) -> None: clear coin_store
                        let mut store = coin_store.lock().expect("poisoned");
                        let mut map = BTreeMap::new();
                        map.insert(spk.clone(), vec![]);
                        let _ = store.handle_history_response(map);
                        store.generate();
                    }
                    // record the local status change
                    let new_status = status.clone();
                    match statuses.modify(&spk, |v| v.0 = new_status.clone()) {
                        Ok(true) => dirty = true,
                        Ok(false) => {
                            // race-free under single-listener thread:
                            // we just observed the entry above
                        }
                        Err(e) => {
                            log::error!("listen_txs(): statuses modify: {e}");
                        }
                    }
                }
            }
            Ok(None) => {
                // not registered: previous behaviour was an
                // `entry(spk).and_modify(...)`, which is a no-op
                // for vacant entries. Preserve that, only the
                // history-side effect remains.
                if status.is_some() {
                    if history_in_flight.insert(spk.clone()) {
                        history.push(spk);
                    }
                } else {
                    let mut store = coin_store.lock().expect("poisoned");
                    let mut map = BTreeMap::new();
                    map.insert(spk.clone(), vec![]);
                    let _ = store.handle_history_response(map);
                }
            }
            Err(e) => {
                log::error!("listen_txs(): statuses get: {e}");
            }
        }
    }
    if !history.is_empty() {
        let hist = CoinRequest::History(history);
        log::debug!("listen_txs() send {}", hist.summary());
        if request.send(hist).is_err() {
            return signal_disconnected(request, notification);
        }
    }
    if dirty {
        flush_statuses(statuses);
    }
    ControlFlow::Continue(())
}

/// Fold a `History` response into the coin store, fetch the missing txs not
/// already in flight, and record the reported heights as pending claims.
/// `Break` ends the listener thread.
fn handle_history_response_msg<P: ScanProfile>(
    map: BTreeMap<ScriptBuf, Vec<(Txid, Option<u64>)>>,
    coin_store: &Mutex<CoinStore<P>>,
    history_in_flight: &mut BTreeSet<ScriptBuf>,
    txs_in_flight: &mut BTreeSet<Txid>,
    request: &mpsc::Sender<CoinRequest>,
    notification: &NotificationSender,
) -> ControlFlow<()> {
    for spk in map.keys() {
        history_in_flight.remove(spk);
    }
    let mut store = coin_store.lock().expect("poisoned");
    let outcome = store.handle_history_response(map);
    if fetch_txs(outcome.missing_txs, txs_in_flight, request).is_err() {
        return signal_disconnected(request, notification);
    }
    let pending_changed = store.record_reported_heights(&outcome.reported);
    if outcome.height_updated {
        store.tx_store_mut().persist();
        store.generate();
    }
    drop(store);
    if pending_changed || outcome.height_updated {
        let _ = notification.send(Notification::PaymentHistoryUpdated);
    }
    ControlFlow::Continue(())
}

/// Ask for the `txids` not already in flight.
fn fetch_txs(
    txids: Vec<Txid>,
    txs_in_flight: &mut BTreeSet<Txid>,
    request: &mpsc::Sender<CoinRequest>,
) -> Result<(), mpsc::SendError<CoinRequest>> {
    let txids: Vec<Txid> = txids
        .into_iter()
        .filter(|txid| txs_in_flight.insert(*txid))
        .collect();
    if txids.is_empty() {
        return Ok(());
    }
    request.send(CoinRequest::Txs(txids))
}

/// Confirm every pending claim whose header the connection already returned,
/// and ask it for the heights it has not. `Break` ends the listener thread.
fn confirm_reported<P: ScanProfile>(
    coin_store: &Mutex<CoinStore<P>>,
    headers: &mut ServerHeaders,
    request: &mpsc::Sender<CoinRequest>,
    notification: &NotificationSender,
) -> ControlFlow<()> {
    let mut store = coin_store.lock().expect("poisoned");
    let mut missing = Vec::new();
    let mut changed = false;
    for pending_claim_height in store.pending_claim_heights() {
        match headers.get(&pending_claim_height) {
            Some(Some(header)) => {
                changed |= store.confirm_pending_claims(pending_claim_height, header)
            }
            Some(None) => {}
            None => {
                headers.insert(pending_claim_height, None);
                missing.push(pending_claim_height);
            }
        }
    }
    if changed {
        store.tx_store_mut().persist();
        store.generate();
    }
    drop(store);
    if changed {
        let _ = notification.send(Notification::PaymentHistoryUpdated);
    }
    if !missing.is_empty() && request.send(CoinRequest::Headers(missing)).is_err() {
        return signal_disconnected(request, notification);
    }
    ControlFlow::Continue(())
}

/// On listener (re)connect, force a `History` refresh for every spk that
/// owns a still-`Inclusion::Unconfirmed` tx. `pending_claims` is an
/// in-memory cache a restart wipes, and the resubscribed status matches the
/// persisted `StatusesStore`, so no status-diff `History` fires on its own;
/// without this a tx already confirmed at some height would stay Unconfirmed
/// until an unrelated status change. The server re-reports the height, which
/// `record_reported_heights` turns back into a claim.
fn refresh_unconfirmed_history<P: ScanProfile>(
    coin_store: &Mutex<CoinStore<P>>,
    electrum_req: &mpsc::Sender<CoinRequest>,
    history_in_flight: &mut BTreeSet<ScriptBuf>,
) {
    let spks = coin_store
        .lock()
        .expect("poisoned")
        .spks_with_unconfirmed_txs();
    if !spks.is_empty() {
        history_in_flight.extend(spks.iter().cloned());
        let _ = electrum_req.send(CoinRequest::History(spks));
    }
}

/// On listener (re)connect, ask for the txs the pending updates still wait on:
/// what the previous connection asked and did not get is never answered.
fn fetch_missing_txs<P: ScanProfile>(
    coin_store: &Mutex<CoinStore<P>>,
    request: &mpsc::Sender<CoinRequest>,
    txs_in_flight: &mut BTreeSet<Txid>,
) {
    let txids = coin_store.lock().expect("poisoned").missing_txs();
    let _ = fetch_txs(txids, txs_in_flight, request);
}

#[cfg(all(test, feature = "test"))]
mod tests {
    use crate::{
        client::{CoinError, CoinRequest, CoinResponse},
        coin_store::{CoinEntry, CoinStore},
        config::ScannerConfig,
        electrum::response::{ErrorResponse, ErrorResult},
        fanout::Fanout,
        label_store::LabelStore,
        listener::{fetch_missing_txs, listen_txs, refresh_unconfirmed_history},
        notification::{Notification, TxListenerNotif},
        profile::{
            decode_status_key, decode_status_value, encode_account_key, encode_account_value,
            encode_status_key, encode_status_value, DefaultBackend, RamProfile,
        },
        scanner::ElectrumScanner,
        tx_store::{Inclusion, TxStore},
    };
    use bwk_coin::CoinStatus;
    use bwk_descriptor::{derivator::SpkDerivator, descriptor::wpkh};
    use bwk_persist::backend::{noop::NoopBackend, PersistenceBackend};
    use bwk_sign::{bip39::Mnemonic, hot_signer::HotSigner};
    use bwk_utils::test::{funding_tx, setup_logger, spending_tx};
    use miniscript::{
        bitcoin::{
            self,
            bip32::DerivationPath,
            block::{Header, Version},
            hashes::Hash,
            CompactTarget, Network, OutPoint, TxMerkleNode,
        },
        Descriptor, DescriptorPublicKey,
    };
    use std::{
        collections::{BTreeMap, BTreeSet},
        path::PathBuf,
        str::FromStr,
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc::{self, TryRecvError},
            Arc, Mutex,
        },
        thread::{self, JoinHandle},
        time::Duration,
    };

    /// A fresh wpkh descriptor and its derivator, for a store no test shares.
    fn throwaway_descriptor() -> (Descriptor<DescriptorPublicKey>, SpkDerivator) {
        let network = Network::Regtest;
        let mnemo = Mnemonic::generate(12).unwrap();
        let signer = HotSigner::new_from_mnemonics(network, &mnemo.to_string()).unwrap();
        let xpub = signer.xpub(&DerivationPath::from_str("m/84'/0'/0'/1").unwrap());
        let descriptor = wpkh(xpub);
        let derivator = SpkDerivator::new(descriptor.clone(), network).unwrap();
        (descriptor, derivator)
    }

    /// A scanner's coin store with no listener attached, for driving the
    /// listener helpers directly.
    fn bare_coin_store() -> (Arc<Mutex<CoinStore>>, SpkDerivator) {
        let (descriptor, _) = throwaway_descriptor();
        let config = ScannerConfig::new(
            descriptor.into(),
            PathBuf::default(),
            String::new(),
            "bare".into(),
            Network::Regtest,
            None,
        );
        let scanner = ElectrumScanner::try_new(config).unwrap();
        (scanner.coin_store().clone(), scanner.derivator())
    }

    struct CoinStoreMock {
        pub store: Arc<Mutex<CoinStore>>,
        pub notif: mpsc::Receiver<Notification>,
        pub request: mpsc::Receiver<CoinRequest>,
        pub response: mpsc::Sender<CoinResponse>,
        pub listener: JoinHandle<()>,
        pub stop: Arc<AtomicBool>,
        pub derivator: SpkDerivator,
    }

    impl Drop for CoinStoreMock {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    impl CoinStoreMock {
        fn new(recv_tip: u32, change_tip: u32, look_ahead: u32) -> Self {
            Self::with_header_scanner(recv_tip, change_tip, look_ahead, true)
        }

        fn with_header_scanner(
            recv_tip: u32,
            change_tip: u32,
            look_ahead: u32,
            header_scanner: bool,
        ) -> Self {
            let (notif_sender, notif_recv) = mpsc::channel();
            let (tip_sender, tip_receiver) = mpsc::channel();
            let (req_sender, req_receiver) = mpsc::channel();
            let (resp_sender, resp_receiver) = mpsc::channel();
            let stop = Arc::new(AtomicBool::new(false));
            let (descriptor, derivator) = throwaway_descriptor();
            let tx_store = TxStore::new();
            let label_store = Arc::new(Mutex::new(LabelStore::new()));
            let mock_backend: Arc<dyn PersistenceBackend> = Arc::new(NoopBackend);
            let account_store = Arc::new(Mutex::new(bwk_persist::storage::ram::RamStore::empty(
                mock_backend.clone(),
                bwk_persist::ACCOUNT_STORE_KEY,
                encode_account_key,
                encode_account_value,
            )));
            let statuses_store = bwk_persist::storage::ram::RamStore::open(
                mock_backend,
                bwk_persist::STATUSES_STORE_KEY,
                encode_status_key,
                decode_status_key,
                encode_status_value,
                decode_status_value,
            )
            .expect("open statuses RamStore");
            let coin_store = Arc::new(Mutex::new(CoinStore::new(
                bitcoin::Network::Regtest,
                descriptor.clone(),
                notif_sender.clone(),
                "test".to_string(),
                Some(recv_tip),
                Some(change_tip),
                look_ahead,
                tx_store,
                label_store,
                account_store,
                header_scanner,
            )));
            coin_store.lock().expect("poisoned").init(tip_sender);
            let store = coin_store.clone();
            let cloned_stop = stop.clone();
            let cloned_derivator = derivator.clone();

            let listener_handle = thread::spawn(move || {
                listen_txs::<RamProfile<DefaultBackend>>(
                    coin_store,
                    cloned_derivator,
                    notif_sender,
                    tip_receiver,
                    stop,
                    req_sender,
                    resp_receiver,
                    statuses_store,
                    Arc::new(Fanout::default()),
                    header_scanner,
                );
            });

            CoinStoreMock {
                store,
                notif: notif_recv,
                request: req_receiver,
                response: resp_sender,
                listener: listener_handle,
                stop: cloned_stop,
                derivator,
            }
        }

        fn coins(&mut self) -> BTreeMap<OutPoint, CoinEntry> {
            self.store.lock().expect("poisoned").coins()
        }

        fn stop(&self) {
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    #[test]
    fn simple_start_stop() {
        setup_logger();
        let mock = CoinStoreMock::new(0, 0, 20);
        thread::sleep(Duration::from_millis(10));
        assert!(!mock.listener.is_finished());
        assert!(matches!(
            mock.notif.try_recv().unwrap(),
            Notification::AddressTipChanged,
        ));
        assert!(matches!(
            mock.notif.try_recv().unwrap(),
            Notification::Electrum(TxListenerNotif::Started)
        ));
        mock.stop();
        thread::sleep(Duration::from_secs(1));
        assert!(mock.listener.is_finished());
    }

    /// A started mock with its startup notifications drained.
    fn started_mock() -> CoinStoreMock {
        let mock = CoinStoreMock::new(0, 0, 5);
        thread::sleep(Duration::from_millis(200));
        mock.notif.try_iter().for_each(drop);
        mock
    }

    /// The listener notifications sent once `mock`'s listener has exited.
    fn exit_notifs(mock: &CoinStoreMock) -> Vec<Notification> {
        for _ in 0..50 {
            if mock.listener.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(mock.listener.is_finished());
        mock.notif.try_iter().collect()
    }

    #[test]
    fn requested_stop_notifies_stopped_only() {
        let mock = started_mock();

        mock.stop();

        let notifs = exit_notifs(&mock);
        assert!(
            matches!(
                &notifs[..],
                [Notification::Electrum(TxListenerNotif::Stopped)]
            ),
            "{notifs:?}"
        );
    }

    #[test]
    fn dropped_response_channel_notifies_disconnected_only() {
        let mut mock = started_mock();

        mock.response = mpsc::channel().0;

        let notifs = exit_notifs(&mock);
        assert!(
            matches!(
                &notifs[..],
                [Notification::Electrum(TxListenerNotif::Disconnected)]
            ),
            "{notifs:?}"
        );
    }

    #[test]
    fn stopped_client_notifies_disconnected_only() {
        let mock = started_mock();

        mock.response.send(CoinResponse::Stopped).unwrap();

        let notifs = exit_notifs(&mock);
        assert!(
            matches!(
                &notifs[..],
                [Notification::Electrum(TxListenerNotif::Disconnected)]
            ),
            "{notifs:?}"
        );
    }

    fn simple_recv() -> (bitcoin::Transaction, CoinStoreMock) {
        setup_logger();
        let look_ahead = 5;
        let mut mock = CoinStoreMock::new(0, 0, look_ahead);
        thread::sleep(Duration::from_millis(500));
        assert!(!mock.listener.is_finished());
        assert!(matches!(
            mock.notif.try_recv().unwrap(),
            Notification::AddressTipChanged,
        ));
        assert!(matches!(
            mock.notif.try_recv().unwrap(),
            Notification::Electrum(TxListenerNotif::Started)
        ));

        let mut init_spks = vec![];
        for i in 0..(look_ahead + 1) {
            let spk = mock.derivator.receive_spk_at(i);
            init_spks.push(spk);
        }
        for i in 0..(look_ahead + 1) {
            let spk = mock.derivator.change_spk_at(i);
            init_spks.push(spk);
        }

        // receive initial subscriptions
        if let Ok(CoinRequest::Subscribe(v)) = mock.request.try_recv() {
            // NOTE: we expect (tip + 1 + look_ahead )
            assert_eq!(v.len(), 12);
            for spk in &init_spks {
                assert!(v.contains(spk));
            }
        } else {
            panic!()
        }

        // electrum server send spks statuses (None)
        let statuses: BTreeMap<_, _> = init_spks.clone().into_iter().map(|s| (s, None)).collect();
        mock.response.send(CoinResponse::Status(statuses)).unwrap();

        thread::sleep(Duration::from_millis(100));

        assert!(mock.coins().is_empty());

        let spk_recv_0 = mock.derivator.receive_spk_at(0);

        // server send a status update at recv(0)
        let mut statuses = BTreeMap::new();
        statuses.insert(spk_recv_0.clone(), Some("1_tx_unco".to_string()));
        mock.response.send(CoinResponse::Status(statuses)).unwrap();
        thread::sleep(Duration::from_millis(100));

        // server should receive an history request for this spk
        if let Ok(CoinRequest::History(v)) = mock.request.try_recv() {
            assert!(v == vec![spk_recv_0.clone()]);
        } else {
            panic!()
        }

        thread::sleep(Duration::from_millis(100));

        let tx_0 = funding_tx(spk_recv_0.clone(), 0.1);

        // server must send history response
        let mut history = BTreeMap::new();
        history.insert(spk_recv_0.clone(), vec![(tx_0.compute_txid(), None)]);
        mock.response.send(CoinResponse::History(history)).unwrap();

        thread::sleep(Duration::from_millis(100));

        // server should receive a tx request
        if let Ok(CoinRequest::Txs(v)) = mock.request.try_recv() {
            assert!(v == vec![tx_0.compute_txid()]);
        } else {
            panic!()
        }

        thread::sleep(Duration::from_millis(100));

        // server send the requested tx
        mock.response
            .send(CoinResponse::Txs(vec![tx_0.clone()]))
            .unwrap();

        thread::sleep(Duration::from_millis(100));

        // now the store contain one coin
        let mut coins = mock.coins();
        assert_eq!(coins.len(), 1);
        let coin = coins.pop_first().unwrap().1;

        // the coin is unconfirmed
        assert_eq!(coin.height(), None);
        assert_eq!(coin.status(), CoinStatus::Unconfirmed);

        // NOTE: the coin is now confirmed

        // server send a status update at recv(0)
        let mut statuses = BTreeMap::new();
        statuses.insert(spk_recv_0.clone(), Some("1_tx_conf".to_string()));
        mock.response.send(CoinResponse::Status(statuses)).unwrap();
        thread::sleep(Duration::from_millis(100));

        // server should receive an history request for this spk
        if let Ok(CoinRequest::History(v)) = mock.request.try_recv() {
            assert!(v == vec![spk_recv_0.clone()]);
        } else {
            panic!()
        }

        thread::sleep(Duration::from_millis(100));

        // server must send history response
        let mut history = BTreeMap::new();
        // the coin have now 1 confirmation
        history.insert(spk_recv_0.clone(), vec![(tx_0.compute_txid(), Some(1))]);
        mock.response.send(CoinResponse::History(history)).unwrap();

        thread::sleep(Duration::from_millis(100));

        // NOTE: coin_store already have the tx it should not ask it
        assert!(matches!(mock.request.try_recv(), Err(TryRecvError::Empty)));

        // The server reports inclusion at height 1. `insert_history`
        // resets the entry to `Unconfirmed`, then `record_reported_heights`
        // queues the claim in `pending_claims`. The scan never promotes it:
        // that is the reconciler's job, against the validated chain. The
        // derived coin height therefore stays None and the status stays
        // Unconfirmed.
        let mut coins = mock.coins();
        assert_eq!(coins.len(), 1);
        let coin = coins.pop_first().unwrap().1;
        assert_eq!(coin.height(), None);
        assert_eq!(coin.status(), CoinStatus::Unconfirmed);
        (tx_0, mock)
    }

    #[test]
    fn recv_and_spend() {
        // init & receive one coin
        let (tx_0, mut mock) = simple_recv();
        let spk_recv_0 = mock.derivator.receive_spk_at(0);

        // spend this coin
        let outpoint = mock.coins().pop_first().unwrap().0;
        let tx_1 = spending_tx(outpoint);

        // NOTE: the coin is now spent

        // server send a status update at recv(0)
        let mut statuses = BTreeMap::new();
        statuses.insert(spk_recv_0.clone(), Some("1_tx_spent".to_string()));
        mock.response.send(CoinResponse::Status(statuses)).unwrap();
        thread::sleep(Duration::from_millis(100));

        // server should receive an history request for this spk
        if let Ok(CoinRequest::History(v)) = mock.request.try_recv() {
            assert!(v == vec![spk_recv_0.clone()]);
        } else {
            panic!()
        }

        thread::sleep(Duration::from_millis(100));

        // server must send history response
        let mut history = BTreeMap::new();
        // the coin have now 1 confirmation
        history.insert(
            spk_recv_0.clone(),
            vec![(tx_0.compute_txid(), Some(1)), (tx_1.compute_txid(), None)],
        );
        mock.response.send(CoinResponse::History(history)).unwrap();

        thread::sleep(Duration::from_millis(100));

        // server should receive a tx request only for tx_1
        if let Ok(CoinRequest::Txs(v)) = mock.request.try_recv() {
            assert!(v == vec![tx_1.compute_txid()]);
        } else {
            panic!()
        }

        // server send the requested tx
        mock.response
            .send(CoinResponse::Txs(vec![tx_1.clone()]))
            .unwrap();

        thread::sleep(Duration::from_millis(100));

        // now the store contain one spent coin
        let mut coins = mock.coins();
        assert_eq!(coins.len(), 1);
        let coin = coins.pop_first().unwrap().1;

        // the coin is unconfirmed
        assert_eq!(coin.status(), CoinStatus::Spent);
    }

    #[test]
    fn simple_reorg() {
        // init & receive one coin
        let (tx_0, mut mock) = simple_recv();
        let spk_recv_0 = mock.derivator.receive_spk_at(0);

        // NOTE: the coin is now spent we can reorg it

        // server send a status update at recv(0)
        let mut statuses = BTreeMap::new();
        statuses.insert(spk_recv_0.clone(), Some("1_tx_reorg".to_string()));
        mock.response.send(CoinResponse::Status(statuses)).unwrap();
        thread::sleep(Duration::from_millis(100));

        // server should receive an history request for this spk
        if let Ok(CoinRequest::History(v)) = mock.request.try_recv() {
            assert!(v == vec![spk_recv_0.clone()]);
        } else {
            panic!()
        }

        thread::sleep(Duration::from_millis(100));

        // server must send history response
        let mut history = BTreeMap::new();
        // NOTE: confirmation height is changed to 2
        history.insert(spk_recv_0.clone(), vec![(tx_0.compute_txid(), Some(2))]);
        mock.response.send(CoinResponse::History(history)).unwrap();

        thread::sleep(Duration::from_millis(100));

        // server do not receive a tx request as the store already go the tx
        assert!(matches!(mock.request.try_recv(), Err(TryRecvError::Empty)));

        // the store still contain one spent coin
        let mut coins = mock.coins();
        assert_eq!(coins.len(), 1);
        let coin = coins.pop_first().unwrap().1;

        // The server reorgs the entry to height 2. The reported-height
        // change drives `insert_history` to reset the entry to
        // `Inclusion::Unconfirmed` (this is the demotion path, owned by
        // history, not by the reconciler). `record_reported_heights` then
        // queues the claim at height 2, and the scan stops there, so the
        // entry stays Unconfirmed and the derived coin height is None.
        assert_eq!(coin.height(), None);
    }

    /// Without a header scanner the listener asks its own connection for the
    /// header at a reported height, once, and confirms the coin in that block
    /// with its time.
    #[test]
    fn without_header_scanner_a_reported_height_is_confirmed_from_its_header() {
        let mut mock = CoinStoreMock::with_header_scanner(0, 0, 5, false);
        thread::sleep(Duration::from_millis(200));
        let _initial_subscribe: Vec<_> = mock.request.try_iter().collect();

        let spk = mock.derivator.receive_spk_at(0);
        let tx = funding_tx(spk.clone(), 0.1);
        let txid = tx.compute_txid();
        mock.response
            .send(CoinResponse::History(BTreeMap::from([(
                spk.clone(),
                vec![(txid, Some(1))],
            )])))
            .unwrap();
        thread::sleep(Duration::from_millis(100));
        let requests: Vec<_> = mock.request.try_iter().collect();
        assert!(
            matches!(&requests[..], [CoinRequest::Txs(t), CoinRequest::Headers(h)] if *t == vec![txid] && *h == vec![1]),
            "{requests:?}"
        );

        // The tx bytes land before the header: nothing to confirm yet, and the
        // header already asked for is not asked again.
        mock.response.send(CoinResponse::Txs(vec![tx])).unwrap();
        thread::sleep(Duration::from_millis(100));
        assert!(matches!(mock.request.try_recv(), Err(TryRecvError::Empty)));
        let coin = mock.coins().pop_first().unwrap().1;
        assert_eq!(coin.status(), CoinStatus::Unconfirmed);

        let header = Header {
            version: Version::ONE,
            prev_blockhash: bitcoin::BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 1_700_000_000,
            bits: CompactTarget::from_consensus(0x207fffff),
            nonce: 0,
        };
        mock.response
            .send(CoinResponse::Headers(BTreeMap::from([(1, header)])))
            .unwrap();
        thread::sleep(Duration::from_millis(100));

        let coin = mock.coins().pop_first().unwrap().1;
        assert_eq!(coin.status(), CoinStatus::Confirmed);
        assert_eq!(coin.height(), Some(1));
        let entry = mock.store.lock().unwrap().tx_history().pop().unwrap();
        assert_eq!(
            entry.inclusion(),
            &Inclusion::ConfirmedUnverified {
                height: 1,
                block_hash: header.block_hash(),
            }
        );
        assert_eq!(entry.timestamp(), Some(1_700_000_000));

        // Another tx at the same height is confirmed from the cached header,
        // with no new request.
        let other = funding_tx(spk.clone(), 0.2);
        let other_txid = other.compute_txid();
        mock.response
            .send(CoinResponse::History(BTreeMap::from([(
                spk,
                vec![(txid, Some(1)), (other_txid, Some(1))],
            )])))
            .unwrap();
        thread::sleep(Duration::from_millis(100));
        let requests: Vec<_> = mock.request.try_iter().collect();
        assert!(
            matches!(&requests[..], [CoinRequest::Txs(t)] if *t == vec![other_txid]),
            "{requests:?}"
        );
        mock.response.send(CoinResponse::Txs(vec![other])).unwrap();
        thread::sleep(Duration::from_millis(100));
        assert!(matches!(mock.request.try_recv(), Err(TryRecvError::Empty)));
        let coins = mock.coins();
        assert_eq!(coins.len(), 2);
        assert!(coins.values().all(|c| c.status() == CoinStatus::Confirmed));
    }

    /// A history response moving the tip several times subscribes the whole
    /// growth in one request.
    #[test]
    fn a_tip_moved_several_times_is_subscribed_once() {
        let look_ahead = 5;
        let mock = CoinStoreMock::new(0, 0, look_ahead);
        thread::sleep(Duration::from_millis(200));
        let _initial_subscribe: Vec<_> = mock.request.try_iter().collect();

        // Two used receive spks, the lower index first in the response, so the
        // tip moves once for each.
        let spk = |i| mock.derivator.receive_spk_at(i);
        let (low, high) = (1..=look_ahead)
            .flat_map(|i| (i + 1..=look_ahead).map(move |j| (i, j)))
            .find(|(i, j)| spk(*i) < spk(*j))
            .unwrap();
        let history = BTreeMap::from([
            (
                spk(low),
                vec![(funding_tx(spk(low), 0.1).compute_txid(), None)],
            ),
            (
                spk(high),
                vec![(funding_tx(spk(high), 0.1).compute_txid(), None)],
            ),
        ]);
        mock.response.send(CoinResponse::History(history)).unwrap();
        thread::sleep(Duration::from_millis(200));

        let subscribes: Vec<_> = mock
            .request
            .try_iter()
            .filter_map(|r| match r {
                CoinRequest::Subscribe(spks) => Some(spks),
                _ => None,
            })
            .collect();
        let grown: Vec<_> = (look_ahead + 1..high + look_ahead + 1).map(spk).collect();
        assert_eq!(subscribes, vec![grown]);
    }

    /// A status landing while the history of its script is in flight is
    /// covered by that answer; one landing after it asks again.
    #[test]
    fn a_status_while_its_history_is_in_flight_asks_no_history() {
        let mock = CoinStoreMock::new(0, 0, 5);
        thread::sleep(Duration::from_millis(200));
        let _initial_subscribe: Vec<_> = mock.request.try_iter().collect();
        let spk = mock.derivator.receive_spk_at(0);
        let status =
            |s: &str| CoinResponse::Status(BTreeMap::from([(spk.clone(), Some(s.to_string()))]));

        mock.response.send(status("mempool")).unwrap();
        mock.response.send(status("intermediate")).unwrap();
        mock.response.send(status("confirmed")).unwrap();
        thread::sleep(Duration::from_millis(100));
        let requests: Vec<_> = mock.request.try_iter().collect();
        assert!(
            matches!(&requests[..], [CoinRequest::History(h)] if *h == vec![spk.clone()]),
            "{requests:?}"
        );

        mock.response
            .send(CoinResponse::History(BTreeMap::from([(
                spk.clone(),
                vec![],
            )])))
            .unwrap();
        mock.response.send(status("spent")).unwrap();
        thread::sleep(Duration::from_millis(100));
        let requests: Vec<_> = mock.request.try_iter().collect();
        assert!(
            matches!(&requests[..], [CoinRequest::History(h)] if *h == vec![spk.clone()]),
            "{requests:?}"
        );
    }

    /// electrs reports an empty history for a script between dropping a mined
    /// tx from its mempool and indexing its block: the tx it then reports
    /// confirmed is not fetched again, and its coin comes back.
    #[test]
    fn a_tx_back_after_an_empty_history_is_not_fetched_again() {
        let mut mock = CoinStoreMock::new(0, 0, 5);
        thread::sleep(Duration::from_millis(200));
        let _initial_subscribe: Vec<_> = mock.request.try_iter().collect();
        let spk = mock.derivator.receive_spk_at(0);
        let tx = funding_tx(spk.clone(), 0.1);
        let txid = tx.compute_txid();
        let status = |s: Option<&str>| {
            CoinResponse::Status(BTreeMap::from([(spk.clone(), s.map(str::to_string))]))
        };
        let history =
            |height| CoinResponse::History(BTreeMap::from([(spk.clone(), vec![(txid, height)])]));

        mock.response.send(status(Some("mempool"))).unwrap();
        mock.response.send(history(None)).unwrap();
        mock.response.send(CoinResponse::Txs(vec![tx])).unwrap();
        thread::sleep(Duration::from_millis(100));
        let requests: Vec<_> = mock.request.try_iter().collect();
        assert!(
            matches!(&requests[..], [CoinRequest::History(_), CoinRequest::Txs(t)] if *t == vec![txid]),
            "{requests:?}"
        );
        assert_eq!(mock.coins().len(), 1);

        mock.response.send(status(None)).unwrap();
        thread::sleep(Duration::from_millis(100));
        assert!(mock.coins().is_empty());

        mock.response.send(status(Some("confirmed"))).unwrap();
        mock.response.send(history(Some(1))).unwrap();
        thread::sleep(Duration::from_millis(100));
        let requests: Vec<_> = mock.request.try_iter().collect();
        assert!(
            matches!(&requests[..], [CoinRequest::History(h)] if *h == vec![spk.clone()]),
            "{requests:?}"
        );
        assert_eq!(mock.coins().len(), 1);
    }

    /// The error the server answers a request with.
    fn boom() -> ErrorResponse {
        ErrorResponse {
            id: 0,
            error: ErrorResult {
                code: 1,
                message: "boom".to_string(),
            },
        }
    }

    /// A history answer listing a tx whose fetch is in flight does not ask it
    /// again: the answer in flight completes both.
    #[test]
    fn a_tx_whose_fetch_is_in_flight_is_not_asked_again() {
        let mut mock = CoinStoreMock::new(0, 0, 5);
        thread::sleep(Duration::from_millis(200));
        let _initial_subscribe: Vec<_> = mock.request.try_iter().collect();
        let spk = mock.derivator.receive_spk_at(0);
        let tx = funding_tx(spk.clone(), 0.1);
        let txid = tx.compute_txid();
        let history =
            |height| CoinResponse::History(BTreeMap::from([(spk.clone(), vec![(txid, height)])]));

        mock.response.send(history(None)).unwrap();
        thread::sleep(Duration::from_millis(100));
        let requests: Vec<_> = mock.request.try_iter().collect();
        assert!(
            matches!(&requests[..], [CoinRequest::Txs(t)] if *t == vec![txid]),
            "{requests:?}"
        );

        mock.response.send(history(Some(1))).unwrap();
        thread::sleep(Duration::from_millis(100));
        let requests: Vec<_> = mock.request.try_iter().collect();
        assert!(requests.is_empty(), "{requests:?}");

        mock.response.send(CoinResponse::Txs(vec![tx])).unwrap();
        thread::sleep(Duration::from_millis(100));
        assert_eq!(mock.coins().len(), 1);
    }

    /// A failed tx fetch is asked again with the next history answer.
    #[test]
    fn a_failed_tx_fetch_is_asked_again_on_the_next_history() {
        let mut mock = CoinStoreMock::new(0, 0, 5);
        thread::sleep(Duration::from_millis(200));
        let _initial_subscribe: Vec<_> = mock.request.try_iter().collect();
        let spk = mock.derivator.receive_spk_at(0);
        let tx = funding_tx(spk.clone(), 0.1);
        let txid = tx.compute_txid();
        let history =
            |height| CoinResponse::History(BTreeMap::from([(spk.clone(), vec![(txid, height)])]));

        mock.response.send(history(None)).unwrap();
        mock.response
            .send(CoinResponse::Error(CoinError::TxFetch {
                txid,
                error: boom(),
            }))
            .unwrap();
        thread::sleep(Duration::from_millis(100));
        let _first_fetch: Vec<_> = mock.request.try_iter().collect();

        mock.response.send(history(Some(1))).unwrap();
        thread::sleep(Duration::from_millis(100));
        let requests: Vec<_> = mock.request.try_iter().collect();
        assert!(
            matches!(&requests[..], [CoinRequest::Txs(t)] if *t == vec![txid]),
            "{requests:?}"
        );

        mock.response.send(CoinResponse::Txs(vec![tx])).unwrap();
        thread::sleep(Duration::from_millis(100));
        assert_eq!(mock.coins().len(), 1);
    }

    /// A tx dropped from its script history while its fetch is pending is not
    /// asked again.
    #[test]
    fn a_tx_dropped_while_its_fetch_is_pending_is_not_asked_again() {
        let mock = CoinStoreMock::new(0, 0, 5);
        thread::sleep(Duration::from_millis(200));
        let _initial_subscribe: Vec<_> = mock.request.try_iter().collect();
        let spk = mock.derivator.receive_spk_at(0);
        let dropped = funding_tx(spk.clone(), 0.1).compute_txid();
        let other = funding_tx(spk.clone(), 0.2).compute_txid();

        mock.response
            .send(CoinResponse::History(BTreeMap::from([(
                spk.clone(),
                vec![(dropped, None)],
            )])))
            .unwrap();
        mock.response
            .send(CoinResponse::Error(CoinError::TxFetch {
                txid: dropped,
                error: boom(),
            }))
            .unwrap();
        thread::sleep(Duration::from_millis(100));
        let _first_fetch: Vec<_> = mock.request.try_iter().collect();

        mock.response
            .send(CoinResponse::History(BTreeMap::from([(
                spk.clone(),
                vec![],
            )])))
            .unwrap();
        thread::sleep(Duration::from_millis(100));
        let requests: Vec<_> = mock.request.try_iter().collect();
        assert!(requests.is_empty(), "{requests:?}");

        mock.response
            .send(CoinResponse::History(BTreeMap::from([(
                spk,
                vec![(other, None)],
            )])))
            .unwrap();
        thread::sleep(Duration::from_millis(100));
        let requests: Vec<_> = mock.request.try_iter().collect();
        assert!(
            matches!(&requests[..], [CoinRequest::Txs(t)] if *t == vec![other]),
            "{requests:?}"
        );
    }

    /// A failed history fetch leaves the script free to be asked again.
    #[test]
    fn a_status_after_a_failed_history_fetch_asks_again() {
        let mock = CoinStoreMock::new(0, 0, 5);
        thread::sleep(Duration::from_millis(200));
        let _initial_subscribe: Vec<_> = mock.request.try_iter().collect();
        let spk = mock.derivator.receive_spk_at(0);
        let status =
            |s: &str| CoinResponse::Status(BTreeMap::from([(spk.clone(), Some(s.to_string()))]));

        mock.response.send(status("mempool")).unwrap();
        mock.response
            .send(CoinResponse::Error(CoinError::HistoryFetch {
                spk: spk.clone(),
                error: boom(),
            }))
            .unwrap();
        mock.response.send(status("confirmed")).unwrap();
        thread::sleep(Duration::from_millis(100));

        let requests: Vec<_> = mock.request.try_iter().collect();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert!(requests
            .iter()
            .all(|r| matches!(r, CoinRequest::History(h) if *h == vec![spk.clone()])));
    }

    /// A failed header fetch is asked again on the next pass.
    #[test]
    fn without_header_scanner_a_failed_header_fetch_is_asked_again() {
        let mock = CoinStoreMock::with_header_scanner(0, 0, 5, false);
        thread::sleep(Duration::from_millis(200));
        let _initial_subscribe: Vec<_> = mock.request.try_iter().collect();

        let spk = mock.derivator.receive_spk_at(0);
        let tx = funding_tx(spk.clone(), 0.1);
        let txid = tx.compute_txid();
        mock.response
            .send(CoinResponse::History(BTreeMap::from([(
                spk,
                vec![(txid, Some(1))],
            )])))
            .unwrap();
        thread::sleep(Duration::from_millis(100));
        let _txs_and_headers: Vec<_> = mock.request.try_iter().collect();

        mock.response
            .send(CoinResponse::Error(CoinError::HeaderFetch {
                height: 1,
                error: boom(),
            }))
            .unwrap();
        mock.response.send(CoinResponse::Txs(vec![tx])).unwrap();
        thread::sleep(Duration::from_millis(100));

        let requests: Vec<_> = mock.request.try_iter().collect();
        assert!(
            matches!(&requests[..], [CoinRequest::Headers(h)] if *h == vec![1]),
            "{requests:?}"
        );
    }

    /// With a header scanner the listener never asks for a header: claims are
    /// the reconciler's.
    #[test]
    fn with_header_scanner_no_header_is_asked() {
        let mock = CoinStoreMock::new(0, 0, 5);
        thread::sleep(Duration::from_millis(200));
        let _initial_subscribe: Vec<_> = mock.request.try_iter().collect();

        let spk = mock.derivator.receive_spk_at(0);
        let tx = funding_tx(spk.clone(), 0.1);
        let txid = tx.compute_txid();
        mock.response
            .send(CoinResponse::History(BTreeMap::from([(
                spk,
                vec![(txid, Some(1))],
            )])))
            .unwrap();
        mock.response.send(CoinResponse::Txs(vec![tx])).unwrap();
        thread::sleep(Duration::from_millis(200));

        let requests: Vec<_> = mock.request.try_iter().collect();
        assert!(
            matches!(&requests[..], [CoinRequest::Txs(t)] if *t == vec![txid]),
            "{requests:?}"
        );
    }

    /// A tx asked on a connection that died is asked again on the next one.
    #[test]
    fn reconnect_fetches_the_txs_a_pending_update_waits_on() {
        let (coin_store, deriv) = bare_coin_store();
        let spk = deriv.receive_spk_at(0);
        let txid = funding_tx(spk.clone(), 0.1).compute_txid();
        let _ = coin_store
            .lock()
            .unwrap()
            .handle_history_response(BTreeMap::from([(spk, vec![(txid, None)])]));

        let (req_tx, req_rx) = mpsc::channel();
        let mut txs_in_flight = BTreeSet::new();
        fetch_missing_txs(&coin_store, &req_tx, &mut txs_in_flight);

        let requests: Vec<_> = req_rx.try_iter().collect();
        assert!(
            matches!(&requests[..], [CoinRequest::Txs(t)] if *t == vec![txid]),
            "{requests:?}"
        );
        assert_eq!(txs_in_flight, BTreeSet::from([txid]));
    }

    // After a restart `pending_claims` (a non-persisted cache) is empty while a
    // confirmed tx sits `Unconfirmed`. The reconnect refresh must issue a
    // `History` for that tx's spk so the server re-reports its height and the
    // claim is rebuilt.
    #[test]
    fn reconnect_refreshes_history_for_unconfirmed_spk() {
        use crate::tx_store::TxEntry;

        let (coin_store, deriv) = bare_coin_store();
        let spk = deriv.receive_spk_at(2);
        let tx = funding_tx(spk.clone(), 0.1);
        let txid = tx.compute_txid();
        {
            let mut store = coin_store.lock().unwrap();
            store.tx_store_mut().update(TxEntry::for_test(tx));
            store
                .tx_store_mut()
                .update_inclusion(&txid, Inclusion::Unconfirmed);
            store.generate();
            // As after a restart: the in-memory pending-claims cache is empty.
            assert!(store.pending_claims_snapshot().is_empty());
        }

        let (req_tx, req_rx) = mpsc::channel();
        refresh_unconfirmed_history(&coin_store, &req_tx, &mut BTreeSet::new());

        match req_rx.try_recv() {
            Ok(CoinRequest::History(spks)) => assert!(
                spks.contains(&spk),
                "History must cover the spk owning the Unconfirmed tx"
            ),
            other => panic!("expected History for the unconfirmed spk, got {other:?}"),
        }
    }
}
