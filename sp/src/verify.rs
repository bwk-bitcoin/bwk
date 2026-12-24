//! Proving what the Blindbit server reports.
//!
//! A scan records outputs as claims: Blindbit never gives a proof of what it
//! reports. [`Verifier`] settles them on its own thread, against the validated
//! header chain and with what an Electrum server returns: the transaction and
//! its merkle branch.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use bitcoin::{BlockHash, OutPoint, Transaction, Txid};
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
    account::{coin_store::SpCoinStore, tx_store::SpTxStore},
    profile::SpStorageProfile,
    receiver::OwnedOutput,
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
    if outputs.is_empty() {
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
    ledger.settle_outputs(&electrum, outputs)
}

/// A merkle branch, siblings in internal order, and the position it proves.
struct MerkleBranch {
    siblings: Vec<[u8; MERKLE_HASH_BYTES]>,
    pos: u32,
}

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
        CoinResponse::Status(_) | CoinResponse::History(_) | CoinResponse::Headers(_) => Ok(0),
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

    fn refuse(&self, failure: ValidationFailure) {
        let _ = self.sender.send(Notification::ValidationFailed(failure));
    }

    fn commit(&self) {
        self.coin_store.lock().expect("poisoned").persist();
        self.tx_store.lock().expect("poisoned").persist();
        let _ = self.sender.send(Notification::PaymentHistoryUpdated);
    }
}
