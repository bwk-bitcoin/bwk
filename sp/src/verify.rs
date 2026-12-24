//! Proving what the Blindbit server reports.
//!
//! A scan records outputs and spends as claims: Blindbit never gives a proof
//! of what it reports. [`Verifier`] settles them on its own thread, against
//! the validated header chain and with what an Electrum server returns: the
//! transaction and its merkle branch for an output, the history of the coin's
//! script for a spend.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use bitcoin::{hashes::Hash, BlockHash, OutPoint, ScriptBuf, Transaction, Txid};
use bwk::bwk_electrum::{
    client::{self, Client, CoinError, CoinRequest, CoinResponse, MERKLE_HASH_BYTES},
    coin_store::ClaimAt,
    config::Endpoint,
    fanout::Fanout,
    header_store::{verify_merkle_branch, HeaderStore},
    notification::{Notification, ValidationFailure},
    tx_store::Inclusion,
    worker::{Worker, IDLE_BACKOFF_MS},
};

use crate::{
    account::{
        coin_store::SpCoinStore,
        tx_store::{header_time, SpTxEntry, SpTxStore},
    },
    profile::SpStorageProfile,
    receiver::{OutputSpendStatus, OwnedOutput},
    scan::state::ScanState,
};

/// Wait before asking again after the Electrum connection failed.
const RETRY_DELAY: Duration = Duration::from_secs(10);
/// Longest silence of the server while it owes answers.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);
/// How often a blocked wait looks at the stop flag.
const STOP_POLL: Duration = Duration::from_millis(100);

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("failed to connect to the electrum server: {0}")]
    Connect(#[from] client::Error),
    #[error("the electrum connection ended")]
    Disconnected,
    #[error("the electrum server stopped answering")]
    Timeout,
    #[error("the verification was stopped")]
    Stopped,
}

/// What a verification reads its claims from and writes its verdicts to.
pub struct Ledger<P: SpStorageProfile> {
    pub coin_store: Arc<Mutex<SpCoinStore<P>>>,
    pub tx_store: Arc<Mutex<SpTxStore<P>>>,
    pub scan_state: Arc<Mutex<ScanState>>,
    pub header_store: Arc<HeaderStore>,
    pub sender: mpsc::Sender<Notification>,
}

/// Settles the claims of a [`Ledger`] against the Electrum server it follows.
pub struct Verifier<P: SpStorageProfile> {
    ledger: Arc<Ledger<P>>,
    /// Ticked by the scan each time it records claims.
    claims: Arc<Fanout<()>>,
    endpoint: Option<Endpoint>,
    pass: Worker,
}

impl<P: SpStorageProfile> Verifier<P> {
    pub fn new(ledger: Ledger<P>, claims: Arc<Fanout<()>>) -> Self {
        Self {
            ledger: Arc::new(ledger),
            claims,
            endpoint: None,
            pass: Worker::default(),
        }
    }

    /// Ask `endpoint` for the proofs from now on, or idle without one. A no-op
    /// while it is already followed.
    pub fn follow(&mut self, endpoint: Option<Endpoint>) {
        if self.endpoint == endpoint && self.pass.running() {
            return;
        }
        self.stop();
        let Some(endpoint) = endpoint else {
            return;
        };
        self.endpoint = Some(endpoint.clone());
        let ledger = self.ledger.clone();
        let chain_ticks = ledger.header_store.register_chain_tick();
        let claim_ticks = self.claims.register();
        self.pass
            .start(move |stop| run(&ledger, &endpoint, &chain_ticks, &claim_ticks, &stop));
    }

    /// Signal the thread to end without blocking.
    pub fn stop(&mut self) {
        self.pass.stop();
        self.endpoint = None;
    }

    /// Signal the thread to end and block until it has.
    pub fn join(&mut self) {
        self.pass.join();
    }
}

impl<P: SpStorageProfile> Drop for Verifier<P> {
    fn drop(&mut self) {
        // The thread holds the stores, and so the DirLock of the account.
        self.join();
    }
}

/// Settle the open claims each time the scan or the header chain moves, until
/// `stop`.
fn run<P: SpStorageProfile>(
    ledger: &Ledger<P>,
    endpoint: &Endpoint,
    chain_ticks: &mpsc::Receiver<()>,
    claim_ticks: &mpsc::Receiver<()>,
    stop: &AtomicBool,
) {
    // Claims left open by a previous run have no tick coming.
    let mut retry_at = Some(Instant::now());
    while !stop.load(Ordering::Relaxed) {
        let ticks = chain_ticks.try_iter().count() + claim_ticks.try_iter().count();
        if ticks == 0 && retry_at.is_none_or(|at| Instant::now() < at) {
            thread::sleep(Duration::from_millis(IDLE_BACKOFF_MS));
            continue;
        }
        retry_at = match settle_claims(ledger, endpoint, stop) {
            Ok(()) => None,
            Err(e) => {
                log::warn!("sp verifier: {e}");
                Some(Instant::now() + RETRY_DELAY)
            }
        };
    }
}

fn settle_claims<P: SpStorageProfile>(
    ledger: &Ledger<P>,
    endpoint: &Endpoint,
    stop: &AtomicBool,
) -> Result<(), Error> {
    if !ledger.header_store.is_validated() {
        return Ok(());
    }
    if ledger.reopen_reorged() {
        ledger.commit();
    }
    let outputs = ledger.output_claims();
    let spends = ledger.spend_claims();
    if outputs.is_empty() && spends.is_empty() {
        return Ok(());
    }
    let Some((url, port)) = endpoint.server() else {
        return Ok(());
    };
    let client = Client::new(url, port, endpoint.certificate_check())?;
    let (requests, responses) = client.listen_txs();
    let electrum = Electrum {
        requests,
        responses,
        stop,
    };
    ledger.settle_outputs(&electrum, outputs)?;
    ledger.settle_spends(&electrum, spends)
}

/// A merkle branch, siblings in internal order, and the position it proves.
struct MerkleBranch {
    siblings: Vec<[u8; MERKLE_HASH_BYTES]>,
    pos: u32,
}

type History = Vec<(Txid, Option<u64>)>;

/// The Electrum connection of one pass. What the server refuses or gets wrong
/// is missing from the answer; an error means the connection is of no use any
/// more.
struct Electrum<'a> {
    requests: mpsc::Sender<CoinRequest>,
    responses: mpsc::Receiver<CoinResponse>,
    stop: &'a AtomicBool,
}

impl Electrum<'_> {
    fn txs(&self, txids: BTreeSet<Txid>) -> Result<BTreeMap<Txid, Transaction>, Error> {
        let mut found = BTreeMap::new();
        let count = txids.len();
        let request = CoinRequest::Txs(txids.into_iter().collect());
        self.ask(request, count, |response| {
            if let CoinResponse::Txs(txs) = response {
                found.extend(txs.into_iter().map(|tx| (tx.compute_txid(), tx)));
            }
        })?;
        Ok(found)
    }

    fn branches(
        &self,
        claims: BTreeSet<ClaimAt>,
    ) -> Result<BTreeMap<ClaimAt, MerkleBranch>, Error> {
        let mut found = BTreeMap::new();
        let count = claims.len();
        let request = CoinRequest::GetTxMerkle(claims.into_iter().collect());
        self.ask(request, count, |response| {
            if let CoinResponse::TxMerkle {
                txid,
                height,
                branch,
                pos,
            } = response
            {
                let siblings = branch;
                found.insert(ClaimAt { txid, height }, MerkleBranch { siblings, pos });
            }
        })?;
        Ok(found)
    }

    fn histories(
        &self,
        scripts: BTreeSet<ScriptBuf>,
    ) -> Result<BTreeMap<ScriptBuf, History>, Error> {
        let mut found = BTreeMap::new();
        let count = scripts.len();
        let request = CoinRequest::History(scripts.into_iter().collect());
        self.ask(request, count, |response| {
            if let CoinResponse::History(histories) = response {
                found.extend(histories);
            }
        })?;
        Ok(found)
    }

    /// Send `request` and hand every response to `keep` until the `pending`
    /// answers it expects are in.
    fn ask(
        &self,
        request: CoinRequest,
        mut pending: usize,
        mut keep: impl FnMut(CoinResponse),
    ) -> Result<(), Error> {
        if pending == 0 {
            return Ok(());
        }
        self.requests
            .send(request)
            .map_err(|_| Error::Disconnected)?;
        while pending > 0 {
            let response = self.next_response()?;
            pending = pending.saturating_sub(answers_in(&response)?);
            keep(response);
        }
        Ok(())
    }

    fn next_response(&self) -> Result<CoinResponse, Error> {
        let deadline = Instant::now() + ANSWER_TIMEOUT;
        while Instant::now() < deadline {
            if self.stop.load(Ordering::Relaxed) {
                return Err(Error::Stopped);
            }
            match self.responses.recv_timeout(STOP_POLL) {
                Ok(response) => return Ok(response),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(Error::Disconnected),
            }
        }
        Err(Error::Timeout)
    }
}

/// How many requests of a batch `response` answers.
fn answers_in(response: &CoinResponse) -> Result<usize, Error> {
    match response {
        CoinResponse::Txs(txs) => Ok(txs.len()),
        CoinResponse::History(histories) => Ok(histories.len()),
        CoinResponse::TxMerkle { .. } => Ok(1),
        CoinResponse::Stopped => Err(Error::Disconnected),
        CoinResponse::Error(e) => {
            log::warn!("sp verifier: {e}");
            match e {
                CoinError::Send(_) | CoinError::Transport(_) => Err(Error::Disconnected),
                CoinError::Server(_) => Ok(0),
                _ => Ok(1),
            }
        }
        CoinResponse::Status(_) | CoinResponse::Headers(_) => Ok(0),
    }
}

/// Whether `branch` proves `txid` in the block of the header chain at
/// `height`, as the inclusion it proves or refuses. `None` without a header
/// there.
fn verify_inclusion(
    header_store: &HeaderStore,
    txid: Txid,
    height: u32,
    branch: &MerkleBranch,
) -> Option<Inclusion> {
    let (root, block_hash) = header_store.merkle_root_and_hash(height)?;
    let proven = verify_merkle_branch(txid, &branch.siblings, branch.pos, root);
    Some(if proven {
        Inclusion::Verified { height, block_hash }
    } else {
        Inclusion::VerifyFailed { height, block_hash }
    })
}

/// An output a scan reported in a block of the header chain.
struct OutputClaim {
    outpoint: OutPoint,
    output: OwnedOutput,
    at: ClaimAt,
    block_hash: BlockHash,
}

impl OutputClaim {
    /// Whether `tx`, the funding transaction, holds the output as reported.
    fn matches(&self, tx: &Transaction) -> bool {
        tx.output
            .get(self.outpoint.vout as usize)
            .is_some_and(|txout| {
                txout.value == self.output.amount && txout.script_pubkey == self.output.script
            })
    }
}

/// A coin a scan reported spent.
struct SpendClaim {
    outpoint: OutPoint,
    script: ScriptBuf,
    reported: OutputSpendStatus,
}

/// What the history of a coin's script says about its spend.
enum Spender<'a> {
    Confirmed {
        tx: &'a Transaction,
        at: ClaimAt,
    },
    Missing,
    /// Still in the mempool, or the history is not fully known.
    Unsettled,
}

impl SpendClaim {
    fn spender<'a>(&self, history: &History, txs: &'a BTreeMap<Txid, Transaction>) -> Spender<'a> {
        for (txid, height) in history {
            let Some(tx) = txs.get(txid) else { continue };
            if tx
                .input
                .iter()
                .all(|txin| txin.previous_output != self.outpoint)
            {
                continue;
            }
            let Some(height) = height.and_then(|h| u32::try_from(h).ok()) else {
                return Spender::Unsettled;
            };
            return Spender::Confirmed {
                tx,
                at: ClaimAt {
                    txid: *txid,
                    height,
                },
            };
        }
        // An unspent coin still has its funding tx there: a history without it
        // is not the whole history.
        let complete = history.iter().all(|(txid, _)| txs.contains_key(txid))
            && history.iter().any(|(txid, _)| *txid == self.outpoint.txid);
        if complete {
            Spender::Missing
        } else {
            Spender::Unsettled
        }
    }

    /// The status the coin goes back to when nothing spends it: our own
    /// broadcast is then still pending.
    fn refused(&self) -> OutputSpendStatus {
        match &self.reported {
            OutputSpendStatus::Spent { txid, .. } => OutputSpendStatus::Spent {
                txid: *txid,
                inclusion: Inclusion::Unconfirmed,
            },
            _ => OutputSpendStatus::Unspent,
        }
    }
}

impl<P: SpStorageProfile> Ledger<P> {
    /// Put back as claims the entries proven in a block the header chain
    /// replaced since. Returns whether anything changed.
    fn reopen_reorged(&self) -> bool {
        let mut changed = false;
        {
            let mut coins = self.coin_store.lock().expect("poisoned");
            for (outpoint, entry) in coins.coins() {
                if let Some(inclusion) = self.reorged(entry.inclusion()) {
                    coins.update_inclusion(&outpoint, inclusion);
                    changed = true;
                }
                if let OutputSpendStatus::Spent { txid, inclusion } = entry.status() {
                    if let Some(inclusion) = self.reorged(inclusion) {
                        let txid = *txid;
                        let status = OutputSpendStatus::Spent { txid, inclusion };
                        coins.update_spend_status(&outpoint, status);
                        changed = true;
                    }
                }
            }
        }
        let mut txs = self.tx_store.lock().expect("poisoned");
        for entry in txs.transactions() {
            if let Some(inclusion) = self.reorged(entry.inclusion()) {
                txs.update_inclusion(&entry.txid, inclusion);
                changed = true;
            }
        }
        changed
    }

    /// The claim a proven `inclusion` goes back to when its block left the
    /// header chain.
    fn reorged(&self, inclusion: &Inclusion) -> Option<Inclusion> {
        let Inclusion::Verified { height, block_hash } = *inclusion else {
            return None;
        };
        let current = self.header_store.block_hash(height)?;
        (current != block_hash).then_some(Inclusion::ConfirmedUnverified { height, block_hash })
    }

    /// The reported outputs whose block is in the header chain. One in another
    /// block, or in none yet, waits: nothing can be proven about it.
    fn output_claims(&self) -> Vec<OutputClaim> {
        let coins = self.coin_store.lock().expect("poisoned").coins();
        coins
            .into_iter()
            .filter_map(|(outpoint, entry)| {
                let Inclusion::ConfirmedUnverified { height, block_hash } = *entry.inclusion()
                else {
                    return None;
                };
                if self.header_hash(height)? != block_hash {
                    return None;
                }
                Some(OutputClaim {
                    outpoint,
                    output: entry.owned_output().clone(),
                    at: ClaimAt {
                        txid: outpoint.txid,
                        height,
                    },
                    block_hash,
                })
            })
            .collect()
    }

    /// The coins reported spent up to the tip of the header chain. The block
    /// itself does not matter: the history of the script tells where the spend
    /// is, if anywhere.
    fn spend_claims(&self) -> Vec<SpendClaim> {
        let coins = self.coin_store.lock().expect("poisoned").coins();
        coins
            .into_iter()
            .filter_map(|(outpoint, entry)| {
                let height = match entry.status() {
                    OutputSpendStatus::Mined { height, .. }
                    | OutputSpendStatus::Spent {
                        inclusion: Inclusion::ConfirmedUnverified { height, .. },
                        ..
                    } => *height,
                    _ => return None,
                };
                self.header_hash(height)?;
                Some(SpendClaim {
                    outpoint,
                    script: entry.script().clone(),
                    reported: entry.status().clone(),
                })
            })
            .collect()
    }

    /// The hash of the header at `height`. A height below the chain's floor
    /// asks for the chain to be extended down to it.
    fn header_hash(&self, height: u32) -> Option<BlockHash> {
        let hash = self.header_store.block_hash(height);
        if hash.is_none() {
            self.header_store.request_extend_down(height);
        }
        hash
    }

    fn settle_outputs(&self, electrum: &Electrum, claims: Vec<OutputClaim>) -> Result<(), Error> {
        let txs = electrum.txs(claims.iter().map(|claim| claim.at.txid).collect())?;
        let branches = electrum.branches(claims.iter().map(|claim| claim.at).collect())?;
        let mut settled = false;
        for claim in claims {
            let (Some(tx), Some(branch)) = (txs.get(&claim.at.txid), branches.get(&claim.at))
            else {
                continue;
            };
            settled |= self.settle_output(&claim, tx, branch);
        }
        if settled {
            self.commit();
        }
        Ok(())
    }

    /// Whether the claim got a verdict.
    fn settle_output(&self, claim: &OutputClaim, tx: &Transaction, branch: &MerkleBranch) -> bool {
        let ClaimAt { txid, height } = claim.at;
        let Some(proven) = verify_inclusion(&self.header_store, txid, height, branch) else {
            return false;
        };
        let inclusion = if claim.matches(tx) {
            proven.clone()
        } else {
            Inclusion::VerifyFailed {
                height,
                block_hash: claim.block_hash,
            }
        };
        {
            let mut coins = self.coin_store.lock().expect("poisoned");
            let unchanged = coins
                .get(&claim.outpoint)
                .is_some_and(|entry| entry.owned_output() == &claim.output);
            if !unchanged {
                return false;
            }
            coins.update_inclusion(&claim.outpoint, inclusion.clone());
        }
        self.tx_store
            .lock()
            .expect("poisoned")
            .update_unproven(&txid, proven.clone());
        if proven.block_hash().is_none() {
            self.refuse(ValidationFailure::MerkleProof { txid, height });
        } else if inclusion.block_hash().is_none() {
            self.refuse(ValidationFailure::SpOutput(claim.outpoint));
        }
        true
    }

    fn settle_spends(&self, electrum: &Electrum, claims: Vec<SpendClaim>) -> Result<(), Error> {
        let swept = self.swept_height();
        let scripts = claims.iter().map(|claim| claim.script.clone()).collect();
        let histories = electrum.histories(scripts)?;
        let txids = histories.values().flatten().map(|(txid, _)| *txid);
        let txs = electrum.txs(txids.collect())?;

        let mut spent = Vec::new();
        let mut unspent = Vec::new();
        for claim in claims {
            let Some(history) = histories.get(&claim.script) else {
                continue;
            };
            match claim.spender(history, &txs) {
                Spender::Confirmed { tx, at } => spent.push((claim, tx, at)),
                Spender::Missing => unspent.push(claim),
                Spender::Unsettled => {}
            }
        }
        let branches = electrum.branches(spent.iter().map(|(_, _, at)| *at).collect())?;

        let mut settled = false;
        let mut conflicted = BTreeSet::new();
        for (claim, tx, at) in spent {
            if let Some(branch) = branches.get(&at) {
                settled |= self.settle_spend(&claim, tx, at, branch, &mut conflicted);
            }
        }
        for txid in conflicted {
            self.drop_conflicted(&txid);
        }
        // A spend mined between the history and the end of the sweep would be
        // missed by both: refuse only what the history was asked for after it.
        if swept.is_some() && swept == self.swept_height() {
            for claim in unspent {
                settled |= self.refuse_spend(&claim);
            }
        }
        if settled {
            self.commit();
        }
        Ok(())
    }

    /// The height both scan passes reached, `None` while the spend sweep or the
    /// header chain is behind.
    fn swept_height(&self) -> Option<u32> {
        let state = self.scan_state.lock().expect("poisoned");
        let scanned = state.last_scanned_height()?;
        let swept = state.last_spend_height()? >= scanned;
        (swept && self.header_store.tip()? >= scanned).then_some(scanned)
    }

    /// Whether the claim got a verdict: `tx` is what spends the coin, unless it
    /// is not in the block the server says.
    fn settle_spend(
        &self,
        claim: &SpendClaim,
        tx: &Transaction,
        at: ClaimAt,
        branch: &MerkleBranch,
        conflicted: &mut BTreeSet<Txid>,
    ) -> bool {
        let ClaimAt { txid, height } = at;
        let Some(inclusion) = verify_inclusion(&self.header_store, txid, height, branch) else {
            self.header_store.request_extend_down(height);
            return false;
        };
        if inclusion.block_hash().is_none() {
            self.refuse(ValidationFailure::MerkleProof { txid, height });
            return false;
        }
        let status = OutputSpendStatus::Spent {
            txid: txid.to_byte_array(),
            inclusion: inclusion.clone(),
        };
        if !self.replace_spend_status(claim, status) {
            return false;
        }
        self.record_spender(tx, inclusion);
        if let OutputSpendStatus::Spent { txid: reported, .. } = &claim.reported {
            let reported = Txid::from_byte_array(*reported);
            if reported != txid {
                conflicted.insert(reported);
            }
        }
        true
    }

    fn refuse_spend(&self, claim: &SpendClaim) -> bool {
        let refused = claim.refused();
        if !self.replace_spend_status(claim, refused.clone()) {
            return false;
        }
        if let OutputSpendStatus::Spent { txid, inclusion } = refused {
            self.tx_store
                .lock()
                .expect("poisoned")
                .update_unproven(&Txid::from_byte_array(txid), inclusion);
        }
        self.refuse(ValidationFailure::SpSpend(claim.outpoint));
        true
    }

    /// False when the scan changed the status since the claim was read.
    fn replace_spend_status(&self, claim: &SpendClaim, status: OutputSpendStatus) -> bool {
        let mut coins = self.coin_store.lock().expect("poisoned");
        let unchanged = coins
            .get(&claim.outpoint)
            .is_some_and(|entry| entry.status() == &claim.reported);
        if unchanged {
            coins.update_spend_status(&claim.outpoint, status);
        }
        unchanged
    }

    /// The payment history needs the whole transaction to net the amount sent.
    fn record_spender(&self, tx: &Transaction, inclusion: Inclusion) {
        let txid = tx.compute_txid();
        let time = inclusion
            .height()
            .and_then(|height| header_time(&self.header_store, height));
        let mut txs = self.tx_store.lock().expect("poisoned");
        let mut entry = txs
            .get(&txid)
            .unwrap_or_else(|| SpTxEntry::with_tx(txid, tx.clone()));
        entry.tx.get_or_insert_with(|| tx.clone());
        entry.inclusion = inclusion;
        entry.timestamp = time;
        txs.insert(entry);
    }

    /// Forget `txid`, our own broadcast that a proven transaction replaced.
    fn drop_conflicted(&self, txid: &Txid) {
        self.coin_store
            .lock()
            .expect("poisoned")
            .drop_conflicted(txid);
        self.tx_store.lock().expect("poisoned").remove(txid);
    }

    fn refuse(&self, failure: ValidationFailure) {
        let _ = self.sender.send(Notification::ValidationFailed(failure));
    }

    fn commit(&self) {
        self.coin_store.lock().expect("poisoned").persist();
        self.tx_store.lock().expect("poisoned").persist();
        let _ = self.sender.send(Notification::PaymentHistoryUpdated);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet},
        sync::{atomic::AtomicBool, mpsc, Arc, Mutex},
        thread,
    };

    use bitcoin::{
        absolute::LockTime,
        block::{Header, Version},
        hashes::Hash,
        transaction, Amount, BlockHash, CompactTarget, Network, OutPoint, ScriptBuf, Sequence,
        Transaction, TxIn, TxMerkleNode, TxOut, Txid, Witness,
    };
    use bwk::bwk_electrum::{
        client::{CoinError, CoinRequest, CoinResponse},
        coin_store::ClaimAt,
        electrum::response::{ErrorResponse, ErrorResult},
        header_store::HeaderStore,
        notification::{Notification, ValidationFailure},
        profile::DefaultBackend,
        tx_store::Inclusion,
    };

    use crate::{
        account::{
            coin_store::SpCoinStore,
            tx_store::{SpTxEntry, SpTxStore},
        },
        profile::SpRamProfile,
        receiver::{OutputSpendStatus, OwnedOutput},
        scan::state::ScanState,
        verify::{Electrum, Error, Ledger},
    };

    const FUNDED_AT: u32 = 10;
    const SPENT_AT: u32 = 12;
    const TIP: u32 = 20;
    const AMOUNT: Amount = Amount::from_sat(10_000);

    static RUNNING: AtomicBool = AtomicBool::new(false);

    fn tx(inputs: &[OutPoint], script: ScriptBuf, value: Amount) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs
                .iter()
                .map(|previous_output| TxIn {
                    previous_output: *previous_output,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            output: vec![TxOut {
                value,
                script_pubkey: script,
            }],
        }
    }

    fn our_script() -> ScriptBuf {
        ScriptBuf::from_bytes(vec![0x51; 34])
    }

    fn funding() -> Transaction {
        tx(&[], our_script(), AMOUNT)
    }

    fn coin() -> OutPoint {
        OutPoint::new(funding().compute_txid(), 0)
    }

    fn spending() -> Transaction {
        tx(&[coin()], ScriptBuf::new(), Amount::from_sat(9_000))
    }

    /// What an Electrum server knows, each transaction alone in its block.
    #[derive(Clone, Default)]
    struct Server {
        txs: Vec<(Transaction, Option<u32>)>,
        /// Answer every merkle request with a branch proving nothing.
        bad_branches: bool,
    }

    impl Server {
        fn answer(&self, request: CoinRequest) -> Vec<CoinResponse> {
            match request {
                CoinRequest::Txs(txids) => txids.iter().map(|txid| self.tx(txid)).collect(),
                CoinRequest::History(scripts) => vec![CoinResponse::History(
                    scripts
                        .into_iter()
                        .map(|script| (script.clone(), self.history(&script)))
                        .collect(),
                )],
                CoinRequest::GetTxMerkle(claims) => {
                    claims.into_iter().map(|claim| self.branch(claim)).collect()
                }
                other => panic!("unexpected {other:?}"),
            }
        }

        fn tx(&self, wanted: &Txid) -> CoinResponse {
            match self.txs.iter().find(|(tx, _)| tx.compute_txid() == *wanted) {
                Some((tx, _)) => CoinResponse::Txs(vec![tx.clone()]),
                None => CoinResponse::Error(CoinError::TxFetch {
                    txid: *wanted,
                    error: ErrorResponse {
                        id: 0,
                        error: ErrorResult {
                            code: 2,
                            message: "no such transaction".to_string(),
                        },
                    },
                }),
            }
        }

        /// The transactions paying or spending `script`, `our_script()` alone
        /// having any.
        fn history(&self, script: &ScriptBuf) -> Vec<(Txid, Option<u64>)> {
            assert_eq!(*script, our_script());
            self.txs
                .iter()
                .map(|(tx, height)| (tx.compute_txid(), height.map(u64::from)))
                .collect()
        }

        fn branch(&self, claim: ClaimAt) -> CoinResponse {
            CoinResponse::TxMerkle {
                txid: claim.txid,
                height: claim.height,
                branch: if self.bad_branches {
                    vec![[7; 32]]
                } else {
                    Vec::new()
                },
                pos: 0,
            }
        }
    }

    fn connect(server: Server) -> Electrum<'static> {
        let (requests, asked) = mpsc::channel();
        let (answers, responses) = mpsc::channel();
        thread::spawn(move || {
            for request in asked {
                for response in server.answer(request) {
                    let _ = answers.send(response);
                }
            }
        });
        Electrum {
            requests,
            responses,
            stop: &RUNNING,
        }
    }

    /// A chain from [`FUNDED_AT`] to [`TIP`] whose blocks hold the transaction
    /// `txs` puts there.
    fn chain(txs: &[(Transaction, Option<u32>)]) -> Arc<HeaderStore> {
        let mut raws = BTreeMap::new();
        let mut prev_blockhash = BlockHash::all_zeros();
        for height in FUNDED_AT..=TIP {
            let merkle_root = txs
                .iter()
                .find(|(_, at)| *at == Some(height))
                .map_or(TxMerkleNode::all_zeros(), |(tx, _)| {
                    TxMerkleNode::from_byte_array(tx.compute_txid().to_byte_array())
                });
            let header = Header {
                version: Version::ONE,
                prev_blockhash,
                merkle_root,
                time: 1_700_000_000 + height,
                bits: CompactTarget::from_consensus(0x207fffff),
                nonce: 0,
            };
            prev_blockhash = header.block_hash();
            let raw = bitcoin::consensus::serialize(&header).try_into().unwrap();
            raws.insert(height, raw);
        }
        HeaderStore::from_map(Network::Regtest, raws)
    }

    struct Wallet {
        ledger: Ledger<SpRamProfile<DefaultBackend>>,
        notifications: mpsc::Receiver<Notification>,
    }

    impl Wallet {
        /// Scanned and swept up to [`TIP`], without any coin.
        fn new(header_store: Arc<HeaderStore>) -> Self {
            let (sender, notifications) = mpsc::channel();
            let mut scan_state = ScanState::new(0);
            scan_state.advance_frontier(TIP, [0; 32]);
            scan_state.advance_spend_frontier(TIP);
            Self {
                ledger: Ledger {
                    coin_store: Arc::new(Mutex::new(SpCoinStore::new())),
                    tx_store: Arc::new(Mutex::new(SpTxStore::new())),
                    scan_state: Arc::new(Mutex::new(scan_state)),
                    header_store,
                    sender,
                },
                notifications,
            }
        }

        fn at(&self, height: u32) -> (u32, BlockHash) {
            let hash = self.ledger.header_store.block_hash(height);
            (height, hash.unwrap())
        }

        fn proven_at(&self, height: u32) -> Inclusion {
            let (height, block_hash) = self.at(height);
            Inclusion::Verified { height, block_hash }
        }

        fn reported_at(&self, height: u32) -> Inclusion {
            let (height, block_hash) = self.at(height);
            Inclusion::ConfirmedUnverified { height, block_hash }
        }

        fn failed_at(&self, height: u32) -> Inclusion {
            let (height, block_hash) = self.at(height);
            Inclusion::VerifyFailed { height, block_hash }
        }

        fn mined_at(&self, height: u32) -> OutputSpendStatus {
            let (height, block_hash) = self.at(height);
            OutputSpendStatus::Mined { height, block_hash }
        }

        fn add_coin(
            &self,
            outpoint: OutPoint,
            inclusion: Inclusion,
            spend_status: OutputSpendStatus,
        ) {
            let output = OwnedOutput {
                inclusion: inclusion.clone(),
                tweak: [0; 32],
                amount: AMOUNT,
                script: our_script(),
                label: None,
                spend_status,
            };
            let mut entry = SpTxEntry::new(outpoint.txid);
            entry.inclusion = inclusion;
            self.ledger
                .coin_store
                .lock()
                .unwrap()
                .insert(outpoint, output);
            self.ledger.tx_store.lock().unwrap().insert(entry);
        }

        fn settle(&self, server: Server) -> Result<(), Error> {
            let electrum = connect(server);
            self.ledger.reopen_reorged();
            self.ledger
                .settle_outputs(&electrum, self.ledger.output_claims())?;
            self.ledger
                .settle_spends(&electrum, self.ledger.spend_claims())
        }

        fn inclusion(&self, outpoint: OutPoint) -> Inclusion {
            let coins = self.ledger.coin_store.lock().unwrap();
            coins.get(&outpoint).unwrap().inclusion().clone()
        }

        fn status(&self, outpoint: OutPoint) -> OutputSpendStatus {
            let coins = self.ledger.coin_store.lock().unwrap();
            coins.get(&outpoint).unwrap().status().clone()
        }

        fn tx(&self, txid: Txid) -> Option<SpTxEntry> {
            self.ledger.tx_store.lock().unwrap().get(&txid)
        }

        fn refusals(&self) -> Vec<ValidationFailure> {
            self.notifications
                .try_iter()
                .filter_map(|notification| match notification {
                    Notification::ValidationFailed(failure) => Some(failure),
                    _ => None,
                })
                .collect()
        }
    }

    fn funded() -> Server {
        Server {
            txs: vec![(funding(), Some(FUNDED_AT))],
            bad_branches: false,
        }
    }

    fn spent(spender: Transaction, height: Option<u32>) -> Server {
        let mut server = funded();
        server.txs.push((spender, height));
        server
    }

    /// A wallet on the chain `server` knows, its coin proven and in
    /// `spend_status`.
    fn wallet_with_spend(
        server: &Server,
        spend_status: impl Fn(&Wallet) -> OutputSpendStatus,
    ) -> Wallet {
        let wallet = Wallet::new(chain(&server.txs));
        let status = spend_status(&wallet);
        wallet.add_coin(coin(), wallet.proven_at(FUNDED_AT), status);
        wallet
    }

    #[test]
    fn a_reported_output_in_its_block_is_proven() {
        let server = funded();
        let wallet = Wallet::new(chain(&server.txs));
        wallet.add_coin(
            coin(),
            wallet.reported_at(FUNDED_AT),
            OutputSpendStatus::Unspent,
        );

        wallet.settle(server).unwrap();

        assert_eq!(wallet.inclusion(coin()), wallet.proven_at(FUNDED_AT));
        let entry = wallet.tx(coin().txid).unwrap();
        assert_eq!(*entry.inclusion(), wallet.proven_at(FUNDED_AT));
        assert!(wallet.refusals().is_empty());
    }

    #[test]
    fn a_wrong_merkle_branch_refuses_the_output() {
        let mut server = funded();
        server.bad_branches = true;
        let wallet = Wallet::new(chain(&server.txs));
        wallet.add_coin(
            coin(),
            wallet.reported_at(FUNDED_AT),
            OutputSpendStatus::Unspent,
        );

        wallet.settle(server).unwrap();

        assert_eq!(wallet.inclusion(coin()), wallet.failed_at(FUNDED_AT));
        assert!(matches!(
            wallet.refusals()[..],
            [ValidationFailure::MerkleProof { txid, height: FUNDED_AT }] if txid == coin().txid
        ));
    }

    /// The funding transaction is where Blindbit says, but holds something
    /// else: `real` instead of the output reported at `vout`.
    fn assert_output_refused(real: Transaction, vout: u32) {
        let outpoint = OutPoint::new(real.compute_txid(), vout);
        let server = Server {
            txs: vec![(real, Some(FUNDED_AT))],
            bad_branches: false,
        };
        let wallet = Wallet::new(chain(&server.txs));
        wallet.add_coin(
            outpoint,
            wallet.reported_at(FUNDED_AT),
            OutputSpendStatus::Unspent,
        );

        wallet.settle(server).unwrap();

        assert_eq!(wallet.inclusion(outpoint), wallet.failed_at(FUNDED_AT));
        assert!(matches!(
            wallet.refusals()[..],
            [ValidationFailure::SpOutput(refused)] if refused == outpoint
        ));
        let coins = wallet.ledger.coin_store.lock().unwrap();
        assert!(!coins.get(&outpoint).unwrap().is_spendable());
    }

    #[test]
    fn a_wrong_value_refuses_the_output() {
        assert_output_refused(tx(&[], our_script(), Amount::from_sat(9_999)), 0);
    }

    #[test]
    fn a_wrong_script_refuses_the_output() {
        assert_output_refused(tx(&[], ScriptBuf::new(), AMOUNT), 0);
    }

    #[test]
    fn a_vout_out_of_range_refuses_the_output() {
        assert_output_refused(funding(), 1);
    }

    #[test]
    fn an_unknown_transaction_stays_unverified() {
        let server = funded();
        let wallet = Wallet::new(chain(&server.txs));
        let made_up = OutPoint::new(Txid::from_byte_array([0x42; 32]), 0);
        wallet.add_coin(
            made_up,
            wallet.reported_at(FUNDED_AT),
            OutputSpendStatus::Unspent,
        );

        wallet.settle(server).unwrap();

        assert_eq!(wallet.inclusion(made_up), wallet.reported_at(FUNDED_AT));
    }

    #[test]
    fn an_output_in_a_block_out_of_the_chain_is_not_asked_for() {
        let wallet = Wallet::new(chain(&funded().txs));
        let other_block = Inclusion::ConfirmedUnverified {
            height: FUNDED_AT,
            block_hash: BlockHash::all_zeros(),
        };
        wallet.add_coin(coin(), other_block, OutputSpendStatus::Unspent);

        assert!(wallet.ledger.output_claims().is_empty());
        assert_eq!(wallet.ledger.header_store.extension_wanted(), None);
    }

    #[test]
    fn an_output_below_the_header_floor_asks_for_an_extension() {
        let wallet = Wallet::new(chain(&funded().txs));
        let below = Inclusion::ConfirmedUnverified {
            height: FUNDED_AT - 1,
            block_hash: BlockHash::all_zeros(),
        };
        wallet.add_coin(coin(), below, OutputSpendStatus::Unspent);

        assert!(wallet.ledger.output_claims().is_empty());
        assert_eq!(
            wallet.ledger.header_store.extension_wanted(),
            Some(FUNDED_AT - 1)
        );
    }

    #[test]
    fn a_spend_is_proven_where_the_history_has_it() {
        let server = spent(spending(), Some(SPENT_AT));
        let wallet = wallet_with_spend(&server, |wallet| wallet.mined_at(SPENT_AT + 3));

        wallet.settle(server).unwrap();

        let spender = spending();
        let proven = wallet.proven_at(SPENT_AT);
        assert_eq!(
            wallet.status(coin()),
            OutputSpendStatus::Spent {
                txid: spender.compute_txid().to_byte_array(),
                inclusion: proven.clone(),
            }
        );
        let entry = wallet.tx(spender.compute_txid()).unwrap();
        assert_eq!(entry.tx(), Some(&spender));
        assert_eq!(*entry.inclusion(), proven);
        assert_eq!(entry.timestamp(), Some(1_700_000_000 + u64::from(SPENT_AT)));
        assert!(wallet.refusals().is_empty());
    }

    #[test]
    fn a_spend_nothing_made_is_refused() {
        let server = funded();
        let wallet = wallet_with_spend(&server, |wallet| wallet.mined_at(SPENT_AT));

        wallet.settle(server).unwrap();

        assert_eq!(wallet.status(coin()), OutputSpendStatus::Unspent);
        assert!(matches!(
            wallet.refusals()[..],
            [ValidationFailure::SpSpend(refused)] if refused == coin()
        ));
    }

    #[test]
    fn a_refused_confirmation_leaves_our_broadcast_pending() {
        let server = funded();
        let txid = spending().compute_txid().to_byte_array();
        let wallet = wallet_with_spend(&server, |wallet| OutputSpendStatus::Spent {
            txid,
            inclusion: wallet.reported_at(SPENT_AT),
        });

        wallet.settle(server).unwrap();

        assert_eq!(
            wallet.status(coin()),
            OutputSpendStatus::Spent {
                txid,
                inclusion: Inclusion::Unconfirmed,
            }
        );
    }

    #[test]
    fn no_spend_is_refused_before_the_sweep_caught_up() {
        let server = funded();
        let wallet = wallet_with_spend(&server, |wallet| wallet.mined_at(SPENT_AT));
        wallet
            .ledger
            .scan_state
            .lock()
            .unwrap()
            .advance_frontier(TIP + 1, [0; 32]);

        wallet.settle(server).unwrap();

        assert_eq!(wallet.status(coin()), wallet.mined_at(SPENT_AT));
        assert!(wallet.refusals().is_empty());
    }

    #[test]
    fn a_history_without_the_funding_tx_refuses_nothing() {
        let server = funded();
        let wallet = wallet_with_spend(&server, |wallet| wallet.mined_at(SPENT_AT));

        wallet.settle(Server::default()).unwrap();

        assert_eq!(wallet.status(coin()), wallet.mined_at(SPENT_AT));
    }

    #[test]
    fn a_spend_still_in_the_mempool_waits() {
        let server = spent(spending(), None);
        let wallet = wallet_with_spend(&server, |wallet| wallet.mined_at(SPENT_AT));

        wallet.settle(server).unwrap();

        assert_eq!(wallet.status(coin()), wallet.mined_at(SPENT_AT));
        assert!(wallet.refusals().is_empty());
    }

    #[test]
    fn a_spend_with_a_wrong_merkle_branch_is_not_proven() {
        let mut server = spent(spending(), Some(SPENT_AT));
        server.bad_branches = true;
        let wallet = wallet_with_spend(&server, |wallet| wallet.mined_at(SPENT_AT));

        wallet.settle(server).unwrap();

        assert_eq!(wallet.status(coin()), wallet.mined_at(SPENT_AT));
        assert!(matches!(
            wallet.refusals()[..],
            [ValidationFailure::MerkleProof {
                height: SPENT_AT,
                ..
            }]
        ));
    }

    /// Our broadcast spent two coins, and a transaction spending only one of
    /// them got mined instead.
    #[test]
    fn a_replaced_broadcast_is_dropped_once_its_replacement_is_proven() {
        let server = spent(spending(), Some(SPENT_AT));
        let other = OutPoint::new(Txid::from_byte_array([3; 32]), 0);
        let broadcast = tx(&[coin(), other], our_script(), AMOUNT);
        let txid = broadcast.compute_txid();
        let wallet = wallet_with_spend(&server, |wallet| OutputSpendStatus::Spent {
            txid: txid.to_byte_array(),
            inclusion: wallet.reported_at(SPENT_AT),
        });
        let pending = OutputSpendStatus::Spent {
            txid: txid.to_byte_array(),
            inclusion: Inclusion::Unconfirmed,
        };
        wallet.add_coin(other, wallet.proven_at(FUNDED_AT), pending);
        let change = OutPoint::new(txid, 0);
        wallet.add_coin(change, Inclusion::Unconfirmed, OutputSpendStatus::Unspent);

        wallet.settle(server).unwrap();

        assert_eq!(
            wallet.status(coin()),
            OutputSpendStatus::Spent {
                txid: spending().compute_txid().to_byte_array(),
                inclusion: wallet.proven_at(SPENT_AT),
            }
        );
        assert_eq!(wallet.status(other), OutputSpendStatus::Unspent);
        assert!(wallet.tx(txid).is_none());
        let coins = wallet.ledger.coin_store.lock().unwrap();
        assert!(coins.get(&change).is_none());
    }

    #[test]
    fn a_replacement_spending_both_inputs_settles_both_coins() {
        let funding2 = tx(
            &[OutPoint::new(Txid::from_byte_array([4; 32]), 0)],
            our_script(),
            AMOUNT,
        );
        let coin2 = OutPoint::new(funding2.compute_txid(), 0);
        let replacement = tx(&[coin(), coin2], ScriptBuf::new(), Amount::from_sat(18_000));
        let server = Server {
            txs: vec![
                (funding(), Some(FUNDED_AT)),
                (funding2, Some(FUNDED_AT + 1)),
                (replacement.clone(), Some(SPENT_AT)),
            ],
            bad_branches: false,
        };
        let broadcast = tx(&[coin(), coin2], our_script(), AMOUNT);
        let broadcast_txid = broadcast.compute_txid();
        let wallet = wallet_with_spend(&server, |wallet| OutputSpendStatus::Spent {
            txid: broadcast_txid.to_byte_array(),
            inclusion: wallet.reported_at(SPENT_AT),
        });
        wallet.add_coin(
            coin2,
            wallet.proven_at(FUNDED_AT + 1),
            OutputSpendStatus::Spent {
                txid: broadcast_txid.to_byte_array(),
                inclusion: wallet.reported_at(SPENT_AT),
            },
        );

        wallet.settle(server).unwrap();

        let expected = OutputSpendStatus::Spent {
            txid: replacement.compute_txid().to_byte_array(),
            inclusion: wallet.proven_at(SPENT_AT),
        };
        assert_eq!(wallet.status(coin()), expected);
        assert_eq!(wallet.status(coin2), expected);
        assert!(wallet.tx(broadcast_txid).is_none());
    }

    #[test]
    fn a_block_leaving_the_chain_reopens_what_it_proved() {
        let server = spent(spending(), Some(SPENT_AT + 1));
        let gone = |height| Inclusion::Verified {
            height,
            block_hash: BlockHash::all_zeros(),
        };
        let txid = spending().compute_txid().to_byte_array();
        let wallet = Wallet::new(chain(&server.txs));
        wallet.add_coin(
            coin(),
            gone(FUNDED_AT),
            OutputSpendStatus::Spent {
                txid,
                inclusion: gone(SPENT_AT),
            },
        );

        assert!(wallet.ledger.reopen_reorged());
        assert!(!wallet.ledger.reopen_reorged());

        wallet.settle(server).unwrap();

        let reopened = Inclusion::ConfirmedUnverified {
            height: FUNDED_AT,
            block_hash: BlockHash::all_zeros(),
        };
        assert_eq!(wallet.inclusion(coin()), reopened);
        assert_eq!(*wallet.tx(coin().txid).unwrap().inclusion(), reopened);
        assert_eq!(
            wallet.status(coin()),
            OutputSpendStatus::Spent {
                txid,
                inclusion: wallet.proven_at(SPENT_AT + 1),
            }
        );
    }

    #[test]
    fn a_dead_connection_is_an_error() {
        let (requests, _) = mpsc::channel();
        let (_, responses) = mpsc::channel();
        let electrum = Electrum {
            requests,
            responses,
            stop: &RUNNING,
        };

        let txids = BTreeSet::from([coin().txid]);
        assert!(matches!(electrum.txs(txids), Err(Error::Disconnected)));
    }
}
