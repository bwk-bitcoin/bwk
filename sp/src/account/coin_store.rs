//! Coin store for Silent Payment outputs.
//!
//! The `SpCoinStore` manages a collection of `SpCoinEntry` items, which wrap
//! an SPDK-derived `OwnedOutput` data shape with BWK-specific metadata and
//! persistence. This provides a similar interface to bwk's CoinStore but for
//! silent payment outputs.

use std::{
    collections::{BTreeMap, HashSet},
    str::FromStr,
    sync::Arc,
};

use crate::{
    core::receiving::Label,
    profile::{SpRamProfile, SpStorageProfile},
    receiver::{OutputSpendStatus, OwnedOutput},
};
use bitcoin::{hashes::Hash, Amount, BlockHash, OutPoint, ScriptBuf, Txid};
use bwk::{
    bwk_electrum::{coin_store::coin_status, profile::DefaultBackend, tx_store::Inclusion},
    persist::{
        backend::{noop::NoopBackend, PersistenceBackend},
        storage::{ram::RamStore, Store},
        PersistError,
    },
};
use serde::{Deserialize, Serialize};

/// Logical store name used by [`PersistenceBackend`] implementations for
/// the silent-payment coin store. Re-export of the canonical constant
/// in [`bwk::persist`] so callers keep a single source of truth.
pub const STORE_KEY: &str = bwk::persist::COINS_STORE_KEY;

// SpCoinEntry

/// A silent payment coin entry wrapping an OutPoint and OwnedOutput.
///
/// This is the equivalent of bwk's `CoinEntry` but for silent payment outputs.
/// It provides accessor methods that mirror the bwk API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpCoinEntry {
    /// The outpoint (txid:vout) identifying this UTXO
    outpoint: OutPoint,
    /// SPDK-derived owned output data with BWK-specific metadata.
    output: OwnedOutput,
}

impl SpCoinEntry {
    // Constructors

    /// Create a new coin entry from an outpoint and owned output.
    pub fn new(outpoint: OutPoint, output: OwnedOutput) -> Self {
        Self { outpoint, output }
    } // Getters (accessors)

    /// Returns the block height where this output was confirmed, `None` while
    /// unconfirmed.
    pub fn height(&self) -> Option<u32> {
        self.output.inclusion.height()
    }

    /// Like [`height`](Self::height), a refuted report included.
    fn reported_height(&self) -> Option<u32> {
        match self.output.inclusion {
            Inclusion::VerifyFailed { height, .. } => Some(height),
            _ => self.height(),
        }
    }

    pub fn is_confirmed(&self) -> bool {
        self.height().is_some()
    }

    pub fn inclusion(&self) -> &Inclusion {
        &self.output.inclusion
    }

    /// Returns the amount as a bitcoin::Amount.
    pub fn amount(&self) -> Amount {
        self.output.amount
    }

    /// Returns the amount in satoshis.
    pub fn amount_sat(&self) -> u64 {
        self.output.amount.to_sat()
    }

    /// Returns a reference to the output script.
    pub fn script(&self) -> &ScriptBuf {
        &self.output.script
    }

    /// Returns a reference to the outpoint.
    pub fn outpoint(&self) -> &OutPoint {
        &self.outpoint
    }

    /// Returns the outpoint as a string in "txid:vout" format.
    pub fn outpoint_str(&self) -> String {
        format!("{}:{}", self.outpoint.txid, self.outpoint.vout)
    }

    /// Returns a reference to the spend status.
    pub fn status(&self) -> &OutputSpendStatus {
        &self.output.spend_status
    }

    /// Returns true if the output is spendable: unspent, and not refuted by the
    /// chain.
    pub fn is_spendable(&self) -> bool {
        matches!(self.output.spend_status, OutputSpendStatus::Unspent)
            && !matches!(self.output.inclusion, Inclusion::VerifyFailed { .. })
    }

    /// Returns a reference to the tweak bytes.
    pub fn tweak(&self) -> &[u8; 32] {
        &self.output.tweak
    }

    /// Returns the SP label if present.
    pub fn label(&self) -> Option<&Label> {
        self.output.label.as_ref()
    }

    /// Returns a reference to the underlying OwnedOutput.
    pub fn owned_output(&self) -> &OwnedOutput {
        &self.output
    }

    /// Returns a mutable reference to the underlying OwnedOutput.
    pub fn owned_output_mut(&mut self) -> &mut OwnedOutput {
        &mut self.output
    }
}

// CoinState

/// Balance summary for the coin store.
///
/// Provides counts and totals for confirmed, unverified and unconfirmed coins.
/// An unverified coin is reported by the Blindbit server but not proven yet. An
/// unconfirmed SP coin is one of our own broadcast outputs the scan has not
/// confirmed yet.
#[derive(Debug, Clone, Default)]
pub struct CoinState {
    /// Map of all spendable coins, confirmed or not, the unverified ones left
    /// out
    pub coins: BTreeMap<OutPoint, SpCoinEntry>,
    /// Number of confirmed (spendable) coins
    pub confirmed_coins: usize,
    /// Total balance of confirmed coins in satoshis
    pub confirmed_balance: u64,
    /// Number of unverified coins
    pub unverified_coins: usize,
    /// Total value of unverified coins in satoshis
    pub unverified_balance: u64,
    /// Number of unconfirmed (spendable) coins
    pub unconfirmed_coins: usize,
    /// Total balance of unconfirmed coins in satoshis
    pub unconfirmed_balance: u64,
}

// SpCoinStore

pub fn encode_outpoint(k: &OutPoint) -> String {
    k.to_string()
}
pub fn decode_outpoint(s: &str) -> Result<OutPoint, PersistError> {
    OutPoint::from_str(s).map_err(|e| PersistError::Serde(format!("bad OutPoint pk {s:?}: {e}")))
}
pub fn encode_coin(v: &SpCoinEntry) -> Result<Vec<u8>, PersistError> {
    serde_json::to_vec(v).map_err(|e| PersistError::Serde(format!("encode SpCoinEntry: {e}")))
}
pub fn decode_coin(bytes: &[u8]) -> Result<SpCoinEntry, PersistError> {
    serde_json::from_slice(bytes)
        .map_err(|e| PersistError::Serde(format!("decode SpCoinEntry: {e}")))
}

/// Storage for silent payment coins. Generic over any
/// `S: Store<Key = OutPoint, Value = SpCoinEntry>`.
pub struct SpCoinStore<P: SpStorageProfile = SpRamProfile<DefaultBackend>> {
    store: P::CoinStore,
    /// Whether a header scanner verifies what a scan reports. Without one a
    /// report is all there will ever be, so it reads as confirmed.
    header_scanner: bool,
}

impl Default for SpCoinStore<SpRamProfile<DefaultBackend>> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: SpStorageProfile> std::fmt::Debug for SpCoinStore<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpCoinStore")
            .field("len", &self.store.len().ok())
            .finish()
    }
}

impl SpCoinStore<SpRamProfile<DefaultBackend>> {
    pub fn new() -> Self {
        let backend: Arc<dyn PersistenceBackend> = Arc::new(NoopBackend);
        Self {
            store: RamStore::empty(backend, STORE_KEY, encode_outpoint, encode_coin),
            header_scanner: true,
        }
    }

    pub fn with_backend(backend: Arc<dyn PersistenceBackend>, store_key: &'static str) -> Self {
        Self {
            store: RamStore::empty(backend, store_key, encode_outpoint, encode_coin),
            header_scanner: true,
        }
    }

    pub fn load_from_backend(
        backend: Arc<dyn PersistenceBackend>,
        store_key: &'static str,
    ) -> Result<Self, PersistError> {
        let store = RamStore::open(
            backend,
            store_key,
            encode_outpoint,
            decode_outpoint,
            encode_coin,
            decode_coin,
        )?;
        Ok(Self::from_store(store))
    }
}

impl<P: SpStorageProfile> SpCoinStore<P> {
    /// Wrap any `Store<Key = OutPoint, Value = SpCoinEntry>` impl.
    pub fn from_store(store: P::CoinStore) -> Self {
        Self {
            store,
            header_scanner: true,
        }
    }

    pub fn with_header_scanner(mut self, header_scanner: bool) -> Self {
        self.header_scanner = header_scanner;
        self
    }

    pub fn coin_status(&self, entry: &SpCoinEntry) -> CoinStatus {
        coin_status(entry.inclusion(), self.header_scanner)
    }

    /// Get an owned copy of a coin entry by outpoint.
    pub fn get(&self, outpoint: &OutPoint) -> Option<SpCoinEntry> {
        self.store.get(outpoint).ok().flatten()
    }

    /// Insert a new coin entry from an outpoint and owned output.
    pub fn insert(&mut self, outpoint: OutPoint, output: OwnedOutput) {
        let entry = SpCoinEntry::new(outpoint, output);
        if let Err(e) = self.store.insert(outpoint, entry) {
            log::error!("SpCoinStore::insert: {e}");
        }
    }

    pub fn insert_batch(&mut self, outputs: BTreeMap<OutPoint, OwnedOutput>) {
        for (outpoint, output) in outputs {
            self.insert(outpoint, output);
        }
    }

    pub fn remove(&mut self, outpoint: &OutPoint) -> Option<SpCoinEntry> {
        self.store.remove(outpoint).unwrap_or_default()
    }

    pub fn update_inclusion(&mut self, outpoint: &OutPoint, inclusion: Inclusion) {
        if let Err(e) = self
            .store
            .modify(outpoint, |entry| entry.output.inclusion = inclusion)
        {
            log::error!("SpCoinStore::update_inclusion: {e}");
        }
    }

    pub fn update_spend_status(&mut self, outpoint: &OutPoint, status: OutputSpendStatus) {
        if let Err(e) = self
            .store
            .modify(outpoint, |entry| entry.output.spend_status = status)
        {
            log::error!("SpCoinStore::update_spend_status: {e}");
        }
    }

    /// Undo our own broadcast `txid`, replaced by another transaction: drop the
    /// coins it created and free the ones it spent. A coin reported spent in a
    /// block meanwhile is spent by something else.
    pub fn drop_conflicted(&mut self, txid: &Txid) {
        for (outpoint, entry) in self.coins() {
            if outpoint.txid == *txid && *entry.inclusion() == Inclusion::Unconfirmed {
                self.remove(&outpoint);
                continue;
            }
            let OutputSpendStatus::Spent {
                txid: spender,
                inclusion,
            } = entry.status()
            else {
                continue;
            };
            if spender != txid.as_byte_array() {
                continue;
            }
            let status = match *inclusion {
                Inclusion::Unconfirmed => OutputSpendStatus::Unspent,
                Inclusion::ConfirmedUnverified { height, block_hash } => {
                    OutputSpendStatus::Mined { height, block_hash }
                }
                _ => continue,
            };
            self.update_spend_status(&outpoint, status);
        }
    }

    pub fn mark_spent(&mut self, outpoint: &OutPoint, spending_txid: [u8; 32]) {
        if let Err(e) = self.store.modify(outpoint, |entry| {
            entry.output.spend_status = OutputSpendStatus::Spent {
                txid: spending_txid,
                inclusion: Inclusion::Unconfirmed,
            };
        }) {
            log::error!("SpCoinStore::mark_spent: {e}");
        }
    }

    /// Record that a scan reports the output spent in the block `block_hash` at
    /// `height`. A spend we already know the txid of (our own broadcast) keeps
    /// that txid; a spend first seen by a scan, with an unknown txid, becomes
    /// `Mined`.
    pub fn report_spend(&mut self, outpoint: &OutPoint, height: u32, block_hash: BlockHash) {
        if let Err(e) = self.store.modify(outpoint, |entry| {
            entry.output.spend_status = match entry.output.spend_status {
                OutputSpendStatus::Spent {
                    inclusion: Inclusion::Verified { .. },
                    ..
                } => return,
                OutputSpendStatus::Spent { txid, .. } => OutputSpendStatus::Spent {
                    txid,
                    inclusion: Inclusion::ConfirmedUnverified { height, block_hash },
                },
                _ => OutputSpendStatus::Mined { height, block_hash },
            };
        }) {
            log::error!("SpCoinStore::report_spend: {e}");
        }
    }

    /// Undo what the blocks above `fork_height` recorded: drop the coins they
    /// created and put back as unconfirmed the spends they confirmed. An
    /// unconfirmed coin was created by no block, so it stays.
    pub fn roll_back(&mut self, fork_height: u32) {
        for (outpoint, entry) in self.coins() {
            if entry.reported_height().is_some_and(|h| h > fork_height) {
                self.remove(&outpoint);
                continue;
            }
            if entry.status().height().is_none_or(|h| h <= fork_height) {
                continue;
            }
            let status = match entry.status() {
                OutputSpendStatus::Spent { txid, .. } => OutputSpendStatus::Spent {
                    txid: *txid,
                    inclusion: Inclusion::Unconfirmed,
                },
                _ => OutputSpendStatus::Unspent,
            };
            self.update_spend_status(&outpoint, status);
        }
    }

    /// Txids of the known transactions spending a coin of the store.
    pub fn spending_txids(&self) -> HashSet<Txid> {
        self.coins()
            .values()
            .filter_map(|entry| match entry.status() {
                OutputSpendStatus::Spent { txid, .. } => Some(Txid::from_byte_array(*txid)),
                _ => None,
            })
            .collect()
    }

    /// Returns a snapshot of every coin as a fresh `BTreeMap`.
    pub fn coins(&self) -> BTreeMap<OutPoint, SpCoinEntry> {
        self.store
            .iter()
            .ok()
            .map(|it| it.collect())
            .unwrap_or_default()
    }

    /// Returns a CoinState with only spendable (unspent) coins, plus the count
    /// of the unverified ones.
    pub fn spendable_coins(&self) -> CoinState {
        let mut state = CoinState::default();
        if let Ok(iter) = self.store.iter() {
            for (outpoint, entry) in iter {
                if !entry.is_spendable() {
                    continue;
                }
                match self.coin_status(&entry) {
                    CoinStatus::ConfirmedUnverified => {
                        state.unverified_coins += 1;
                        state.unverified_balance += entry.amount_sat();
                        continue;
                    }
                    CoinStatus::Confirmed => {
                        state.confirmed_coins += 1;
                        state.confirmed_balance += entry.amount_sat();
                    }
                    _ => {
                        state.unconfirmed_coins += 1;
                        state.unconfirmed_balance += entry.amount_sat();
                    }
                }
                state.coins.insert(outpoint, entry);
            }
        }
        state
    }

    pub fn all_outpoints(&self) -> HashSet<OutPoint> {
        self.store
            .keys()
            .ok()
            .map(|it| it.collect())
            .unwrap_or_default()
    }

    /// Outpoints whose spend can still be detected on chain, each paired with its
    /// creation height. A coin is watchable while `Unspent` or spent by an
    /// unconfirmed transaction (our own broadcast); a spend in a block needs no
    /// detection any more, so the spend sweep skips it. This is the sole seed for
    /// the sweep's watch set.
    ///
    /// An unconfirmed coin starts at `sweep_start`, the first unswept block,
    /// since every sweep after it was recorded watched it.
    pub fn watchable(&self, sweep_start: u32) -> Vec<(OutPoint, u32)> {
        self.store
            .iter()
            .ok()
            .map(|it| {
                it.filter(|(_, entry)| {
                    entry.status().height().is_none()
                        && !matches!(entry.inclusion(), Inclusion::VerifyFailed { .. })
                })
                .map(|(outpoint, entry)| (outpoint, entry.height().unwrap_or(sweep_start)))
                .collect()
            })
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.store.len().unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The value of the coins that can be spent now: the confirmed and the
    /// unconfirmed ones, not the unverified ones.
    pub fn spendable_balance(&self) -> Amount {
        let state = self.spendable_coins();
        Amount::from_sat(state.confirmed_balance + state.unconfirmed_balance)
    }

    pub fn persist(&mut self) {
        if let Err(e) = self.try_persist() {
            log::error!("SpCoinStore::persist() flush: {e}");
        }
    }

    pub fn try_persist(&mut self) -> Result<(), PersistError> {
        self.store.flush()
    }

    /// Group SP coins by their tweaked taproot spk and report
    /// status + funding/spending txids per address.
    ///
    /// In normal SP-flow operation each spk appears at most once
    /// (each per-output tweak is unique), so most entries are
    /// `Used` with a single funding txid. A `Reused` entry
    /// indicates external (non-SP-flow) activity that landed at
    /// the same spk, typically address poisoning, or a payer
    /// copying the on-chain address from an earlier tx and sending
    /// a regular Bitcoin payment to it. The wallet surfaces the
    /// signal; consumer policy decides how to react.
    pub fn addresses_with_status(&self) -> Vec<SpAddressEntry> {
        use std::collections::BTreeMap;
        let mut by_spk: BTreeMap<
            ScriptBuf,
            (
                std::collections::BTreeSet<bitcoin::Txid>,
                std::collections::BTreeSet<bitcoin::Txid>,
            ),
        > = BTreeMap::new();
        let Ok(iter) = self.store.iter() else {
            return Vec::new();
        };
        for (outpoint, entry) in iter {
            let bucket = by_spk.entry(entry.script().clone()).or_default();
            bucket.0.insert(outpoint.txid);
            if let OutputSpendStatus::Spent { txid, .. } = entry.status() {
                bucket.1.insert(bitcoin::Txid::from_byte_array(*txid));
            }
        }
        by_spk
            .into_iter()
            .map(|(script, (funding_txids, spending_txids))| {
                let status = match funding_txids.len() {
                    0 => bwk::bwk_electrum::address_store::AddressStatus::NotUsed,
                    1 => bwk::bwk_electrum::address_store::AddressStatus::Used,
                    _ => bwk::bwk_electrum::address_store::AddressStatus::Reused,
                };
                SpAddressEntry {
                    script,
                    status,
                    funding_txids,
                    spending_txids,
                }
            })
            .collect()
    }
}

/// Per-spk view over an [`SpCoinStore`]. One entry per unique
/// SP-derived taproot script we own, with the txids that funded
/// and (if any) spent it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpAddressEntry {
    pub script: ScriptBuf,
    pub status: bwk::bwk_electrum::address_store::AddressStatus,
    pub funding_txids: std::collections::BTreeSet<bitcoin::Txid>,
    pub spending_txids: std::collections::BTreeSet<bitcoin::Txid>,
}

// SpCoinSource (CoinSource for TxBuilder)

use std::sync::Mutex;

use bwk_coin::{Coin, CoinSource, CoinSpendInfo, CoinStatus};

/// Taproot keyspend satisfaction weight in WU (1 Schnorr signature = 66 WU)
const TR_KEYSPEND_SATISFACTION_WEIGHT: u64 = 66;

/// Implements [`CoinSource`] for the SP coin store, providing spendable coins
/// to [`TxBuilder`](bwk_tx::tx_builder::TxBuilder). Generic over any
/// `SpCoinStore<S>`.
pub struct SpCoinSource<P: SpStorageProfile = SpRamProfile<DefaultBackend>>(
    Arc<Mutex<SpCoinStore<P>>>,
);

impl<P: SpStorageProfile> SpCoinSource<P> {
    pub fn new(store: Arc<Mutex<SpCoinStore<P>>>) -> Self {
        Self(store)
    }
}

impl<P: SpStorageProfile + Send + Sync + 'static> CoinSource for SpCoinSource<P> {
    fn spendable_coins(&self) -> Vec<Coin> {
        let store = self.0.lock().expect("poisoned");
        store
            .spendable_coins()
            .coins
            .into_iter()
            .map(|(outpoint, entry)| Coin {
                txout: bitcoin::TxOut {
                    value: entry.amount(),
                    script_pubkey: entry.script().clone(),
                },
                outpoint,
                height: entry.height().map(u64::from),
                sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                status: store.coin_status(&entry),
                label: None,
                satisfaction_size: TR_KEYSPEND_SATISFACTION_WEIGHT,
                spend_info: CoinSpendInfo::Sp {
                    tweak: *entry.tweak(),
                },
            })
            .collect()
    }
}

// MergedCoinSource (SP + BIP32 sub-accounts)

/// A [`CoinSource`] that merges coins from the SP coin store and zero or more
/// BIP32 sub-account coin sources (segwit, taproot, etc.).
pub struct MergedCoinSource<P: SpStorageProfile = SpRamProfile<DefaultBackend>> {
    sp_source: SpCoinSource<P>,
    bip32_sources: Vec<Box<dyn CoinSource>>,
}

impl<P: SpStorageProfile> MergedCoinSource<P> {
    pub fn new(sp_source: SpCoinSource<P>, bip32_sources: Vec<Box<dyn CoinSource>>) -> Self {
        Self {
            sp_source,
            bip32_sources,
        }
    }
}

impl<P: SpStorageProfile + Send + Sync + 'static> CoinSource for MergedCoinSource<P> {
    fn spendable_coins(&self) -> Vec<Coin> {
        let mut coins = self.sp_source.spendable_coins();
        for source in &self.bip32_sources {
            coins.extend(source.spendable_coins());
        }
        coins
    }
}

// Tests

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{hashes::Hash, Txid};
    use bwk::persist::backend::json::JsonBackend;
    use std::fs;

    fn test_outpoint() -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([1u8; 32]),
            vout: 0,
        }
    }

    fn test_outpoint_2() -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([2u8; 32]),
            vout: 1,
        }
    }

    fn test_outpoint_3() -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([3u8; 32]),
            vout: 2,
        }
    }

    fn reported_at(height: u32) -> Inclusion {
        Inclusion::ConfirmedUnverified {
            height,
            block_hash: BlockHash::all_zeros(),
        }
    }

    fn proven_at(height: u32) -> Inclusion {
        Inclusion::Verified {
            height,
            block_hash: BlockHash::all_zeros(),
        }
    }

    fn mined_at(height: u32) -> OutputSpendStatus {
        OutputSpendStatus::Mined {
            height,
            block_hash: BlockHash::all_zeros(),
        }
    }

    fn test_owned_output(amount_sats: u64) -> OwnedOutput {
        OwnedOutput {
            inclusion: proven_at(100),
            tweak: [0u8; 32],
            amount: Amount::from_sat(amount_sats),
            script: ScriptBuf::new(),
            label: None,
            spend_status: OutputSpendStatus::Unspent,
        }
    }

    fn test_spent_output(amount_sats: u64) -> OwnedOutput {
        OwnedOutput {
            inclusion: reported_at(100),
            tweak: [0u8; 32],
            amount: Amount::from_sat(amount_sats),
            script: ScriptBuf::new(),
            label: None,
            spend_status: OutputSpendStatus::Spent {
                txid: [0u8; 32],
                inclusion: Inclusion::Unconfirmed,
            },
        }
    }

    #[test]
    fn test_coin_entry_accessors() {
        let outpoint = test_outpoint();
        let output = test_owned_output(10000);
        let entry = SpCoinEntry::new(outpoint, output);

        assert_eq!(entry.height(), Some(100));
        assert_eq!(entry.amount(), Amount::from_sat(10000));
        assert_eq!(entry.amount_sat(), 10000);
        assert_eq!(entry.outpoint(), &outpoint);
        assert!(entry.outpoint_str().contains(":0"));
        assert!(entry.is_spendable());
        assert_eq!(entry.tweak(), &[0u8; 32]);
        assert!(entry.label().is_none());
    }

    #[test]
    fn test_coin_entry_is_spendable() {
        let outpoint = test_outpoint();

        // Unspent should be spendable
        let unspent = SpCoinEntry::new(outpoint, test_owned_output(10000));
        assert!(unspent.is_spendable());

        // Spent should not be spendable
        let spent = SpCoinEntry::new(outpoint, test_spent_output(10000));
        assert!(!spent.is_spendable());
    }

    #[test]
    fn test_coin_store_new_empty() {
        let store = SpCoinStore::new();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert_eq!(store.spendable_balance(), Amount::from_sat(0));
    }

    #[test]
    fn test_coin_store_insert_get() {
        let mut store = SpCoinStore::new();
        let outpoint = test_outpoint();
        let output = test_owned_output(50000);

        store.insert(outpoint, output.clone());

        assert_eq!(store.len(), 1);
        let entry = store.get(&outpoint).expect("entry should exist");
        assert_eq!(entry.amount_sat(), 50000);
    }

    #[test]
    fn test_coin_store_insert_batch() {
        let mut store = SpCoinStore::new();
        let mut outputs = BTreeMap::new();
        outputs.insert(test_outpoint(), test_owned_output(10000));
        outputs.insert(test_outpoint_2(), test_owned_output(20000));
        outputs.insert(test_outpoint_3(), test_owned_output(30000));

        store.insert_batch(outputs);

        assert_eq!(store.len(), 3);
        assert!(store.get(&test_outpoint()).is_some());
        assert!(store.get(&test_outpoint_2()).is_some());
        assert!(store.get(&test_outpoint_3()).is_some());
    }

    #[test]
    fn test_coin_store_remove() {
        let mut store = SpCoinStore::new();
        let outpoint = test_outpoint();
        store.insert(outpoint, test_owned_output(10000));

        assert!(!store.is_empty());

        let removed = store.remove(&outpoint);
        assert!(removed.is_some());
        assert_eq!(removed.unwrap().amount_sat(), 10000);
        assert!(store.is_empty());
        assert!(store.get(&outpoint).is_none());
    }

    #[test]
    fn test_coin_store_mark_spent() {
        let mut store = SpCoinStore::new();
        let outpoint = test_outpoint();
        store.insert(outpoint, test_owned_output(10000));

        assert!(store.get(&outpoint).unwrap().is_spendable());

        let spending_txid = [42u8; 32];
        store.mark_spent(&outpoint, spending_txid);

        let entry = store.get(&outpoint).unwrap();
        assert!(!entry.is_spendable());
        assert!(
            matches!(entry.status(), OutputSpendStatus::Spent { txid, inclusion: Inclusion::Unconfirmed } if *txid == spending_txid)
        );
    }

    #[test]
    fn test_coin_store_report_spend_unknown_txid_is_mined() {
        let mut store = SpCoinStore::new();
        let outpoint = test_outpoint();
        store.insert(outpoint, test_owned_output(10000));

        store.report_spend(&outpoint, 200, BlockHash::all_zeros());

        let entry = store.get(&outpoint).unwrap();
        assert_eq!(entry.status(), &mined_at(200));
    }

    #[test]
    fn test_coin_store_report_spend_keeps_known_txid() {
        let mut store = SpCoinStore::new();
        let outpoint = test_outpoint();
        store.insert(outpoint, test_owned_output(10000));

        let spending_txid = [7u8; 32];
        store.mark_spent(&outpoint, spending_txid);
        store.report_spend(&outpoint, 200, BlockHash::all_zeros());

        let entry = store.get(&outpoint).unwrap();
        assert_eq!(
            entry.status(),
            &OutputSpendStatus::Spent {
                txid: spending_txid,
                inclusion: reported_at(200),
            }
        );
    }

    #[test]
    fn test_coin_store_spendable_coins() {
        let mut store = SpCoinStore::new();

        // Insert 2 unspent and 1 spent
        store.insert(test_outpoint(), test_owned_output(10000));
        store.insert(test_outpoint_2(), test_owned_output(20000));
        store.insert(test_outpoint_3(), test_spent_output(30000));

        let state = store.spendable_coins();

        assert_eq!(state.confirmed_coins, 2);
        assert_eq!(state.confirmed_balance, 30000); // 10000 + 20000
        assert_eq!(state.unconfirmed_coins, 0);
        assert_eq!(state.unconfirmed_balance, 0);
        assert_eq!(state.coins.len(), 2);
    }

    #[test]
    fn test_coin_store_balance() {
        let mut store = SpCoinStore::new();

        store.insert(test_outpoint(), test_owned_output(10000));
        store.insert(test_outpoint_2(), test_owned_output(20000));
        store.insert(test_outpoint_3(), test_spent_output(50000)); // Spent, not counted

        assert_eq!(store.spendable_balance(), Amount::from_sat(30000));
    }

    #[test]
    fn test_coin_store_all_outpoints() {
        let mut store = SpCoinStore::new();
        store.insert(test_outpoint(), test_owned_output(10000));
        store.insert(test_outpoint_2(), test_owned_output(20000));

        let outpoints = store.all_outpoints();
        assert_eq!(outpoints.len(), 2);
        assert!(outpoints.contains(&test_outpoint()));
        assert!(outpoints.contains(&test_outpoint_2()));
    }

    #[test]
    fn test_coin_store_watchable() {
        let mut store = SpCoinStore::new();

        // Unspent at height 100 is watchable.
        store.insert(test_outpoint(), test_owned_output(10000));
        // Spent by an unconfirmed tx at height 100 is watchable.
        store.insert(test_outpoint_2(), test_spent_output(20000));
        // Spent in a block at height 200 is not watchable.
        let mut spent_confirmed = test_owned_output(30000);
        spent_confirmed.inclusion = reported_at(200);
        spent_confirmed.spend_status = OutputSpendStatus::Spent {
            txid: [7u8; 32],
            inclusion: reported_at(200),
        };
        store.insert(test_outpoint_3(), spent_confirmed);
        // Mined at height 100 is not watchable.
        let outpoint_4 = OutPoint {
            txid: Txid::from_byte_array([4u8; 32]),
            vout: 3,
        };
        let mut mined = test_owned_output(40000);
        mined.spend_status = mined_at(200);
        store.insert(outpoint_4, mined);

        let mut watchable = store.watchable(0);
        watchable.sort();
        assert_eq!(
            watchable,
            vec![(test_outpoint(), 100), (test_outpoint_2(), 100)]
        );
    }

    #[test]
    fn test_coin_store_persistence() {
        use std::env;

        let temp_dir = env::temp_dir().join("bwk-sp-coin-store-test");
        let _ = fs::remove_dir_all(&temp_dir);
        let _ = fs::create_dir_all(&temp_dir);

        // Scoped so `store` drops at the closing brace, releasing
        // the DirLock before the reopener tries to acquire it.
        {
            let backend = JsonBackend::open(temp_dir.clone()).unwrap();
            let coins_path = backend.path_for(STORE_KEY);
            let mut store = SpCoinStore::with_backend(Arc::new(backend), STORE_KEY);
            store.insert(test_outpoint(), test_owned_output(10000));
            store.insert(test_outpoint_2(), test_owned_output(20000));
            store.persist();

            assert!(coins_path.exists());
        }

        // Load from dir
        let backend = Arc::new(JsonBackend::open(temp_dir.clone()).unwrap());
        let loaded = SpCoinStore::load_from_backend(backend, STORE_KEY).expect("load coin store");

        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded.get(&test_outpoint()).unwrap().amount_sat(), 10000);
        assert_eq!(loaded.get(&test_outpoint_2()).unwrap().amount_sat(), 20000);

        // Clean up
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_coin_store_persist_disabled() {
        use std::env;

        let temp_dir = env::temp_dir().join("bwk-sp-coin-store-no-persist-test");
        let _ = fs::remove_dir_all(&temp_dir);
        let _ = fs::create_dir_all(&temp_dir);

        // Compute the would-be on-disk path via the backend, then drop
        // the backend before exercising the no-persist path.
        let backend = JsonBackend::open(temp_dir.clone()).unwrap();
        let coins_path = backend.path_for(STORE_KEY);
        drop(backend);

        // Create store with persist disabled (NoopBackend via SpCoinStore::new)
        let mut store = SpCoinStore::new();
        store.insert(test_outpoint(), test_owned_output(10000));
        store.persist();

        // File should not exist
        assert!(!coins_path.exists());

        // Clean up
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_coin_store_mark_spent_api() {
        let mut store = SpCoinStore::new();
        let outpoint = test_outpoint();
        store.insert(outpoint, test_owned_output(10000));

        // Modify through mark_spent (the closure-based `modify` that
        // replaces the old `get_mut`).
        store.mark_spent(&outpoint, [1u8; 32]);

        let entry = store.get(&outpoint).unwrap();
        assert!(!entry.is_spendable());
    }

    #[test]
    fn test_coin_state_default() {
        let state = CoinState::default();

        assert!(state.coins.is_empty());
        assert_eq!(state.confirmed_coins, 0);
        assert_eq!(state.confirmed_balance, 0);
        assert_eq!(state.unconfirmed_coins, 0);
        assert_eq!(state.unconfirmed_balance, 0);
    }

    #[test]
    fn test_coin_store_coins_reference() {
        let mut store = SpCoinStore::new();
        store.insert(test_outpoint(), test_owned_output(10000));

        let coins = store.coins();
        assert_eq!(coins.len(), 1);
        assert!(coins.contains_key(&test_outpoint()));
    }

    fn output_at(height: u32, spend_status: OutputSpendStatus) -> OwnedOutput {
        OwnedOutput {
            inclusion: reported_at(height),
            spend_status,
            ..test_owned_output(10000)
        }
    }

    fn outpoint_n(n: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([n; 32]),
            vout: 0,
        }
    }

    #[test]
    fn test_coin_store_roll_back() {
        let mut store = SpCoinStore::new();
        store.insert(outpoint_n(1), output_at(100, OutputSpendStatus::Unspent));
        store.insert(outpoint_n(2), output_at(111, OutputSpendStatus::Unspent));
        store.insert(
            outpoint_n(3),
            output_at(
                100,
                OutputSpendStatus::Spent {
                    txid: [7; 32],
                    inclusion: reported_at(111),
                },
            ),
        );
        store.insert(outpoint_n(4), output_at(100, mined_at(111)));
        store.insert(outpoint_n(5), output_at(100, mined_at(110)));
        store.insert(
            outpoint_n(6),
            output_at(
                100,
                OutputSpendStatus::Spent {
                    txid: [8; 32],
                    inclusion: reported_at(110),
                },
            ),
        );

        store.roll_back(110);

        assert_eq!(store.len(), 5);
        assert!(store.get(&outpoint_n(2)).is_none());
        assert_eq!(
            store.get(&outpoint_n(1)).unwrap().status(),
            &OutputSpendStatus::Unspent
        );
        assert_eq!(
            store.get(&outpoint_n(3)).unwrap().status(),
            &OutputSpendStatus::Spent {
                txid: [7; 32],
                inclusion: Inclusion::Unconfirmed,
            }
        );
        assert_eq!(
            store.get(&outpoint_n(4)).unwrap().status(),
            &OutputSpendStatus::Unspent
        );
        assert_eq!(store.get(&outpoint_n(5)).unwrap().status(), &mined_at(110));
        assert_eq!(
            store.get(&outpoint_n(6)).unwrap().status(),
            &OutputSpendStatus::Spent {
                txid: [8; 32],
                inclusion: reported_at(110),
            }
        );
    }

    #[test]
    fn test_coin_store_spending_txids() {
        let mut store = SpCoinStore::new();
        store.insert(outpoint_n(1), output_at(100, OutputSpendStatus::Unspent));
        store.insert(
            outpoint_n(2),
            output_at(
                100,
                OutputSpendStatus::Spent {
                    txid: [7; 32],
                    inclusion: Inclusion::Unconfirmed,
                },
            ),
        );
        store.insert(outpoint_n(3), output_at(100, mined_at(200)));

        assert_eq!(
            store.spending_txids(),
            HashSet::from([Txid::from_byte_array([7; 32])])
        );
    }

    // ---------------------------------------------------------------
    // addresses_with_status: per-spk status + funding/spending view
    // ---------------------------------------------------------------

    /// Build an `OwnedOutput` pointing at a specific script_pubkey,
    /// optionally marked as spent. Pair with [`SpCoinStore::insert`].
    fn owned_at(spk: ScriptBuf, spending: Option<[u8; 32]>) -> OwnedOutput {
        let spend_status = match spending {
            None => OutputSpendStatus::Unspent,
            Some(txid_bytes) => OutputSpendStatus::Spent {
                txid: txid_bytes,
                inclusion: Inclusion::Unconfirmed,
            },
        };
        OwnedOutput {
            inclusion: reported_at(100),
            tweak: [0u8; 32],
            amount: Amount::from_sat(10_000),
            script: spk,
            label: None,
            spend_status,
        }
    }

    fn distinct_spk(seed: u8) -> ScriptBuf {
        // 22-byte witness program is enough to be a valid distinct
        // ScriptBuf for grouping purposes.
        ScriptBuf::from_bytes(vec![seed; 22])
    }

    #[test]
    fn addresses_with_status_empty_for_empty_store() {
        let store = SpCoinStore::new();
        assert!(store.addresses_with_status().is_empty());
    }

    #[test]
    fn addresses_with_status_normal_one_shot() {
        let mut store = SpCoinStore::new();
        let spk = distinct_spk(7);
        let op = test_outpoint();
        store.insert(op, owned_at(spk.clone(), None));

        let entries = store.addresses_with_status();
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(e.script, spk);
        assert_eq!(
            e.status,
            bwk::bwk_electrum::address_store::AddressStatus::Used
        );
        assert_eq!(e.funding_txids.len(), 1);
        assert!(e.funding_txids.contains(&op.txid));
        assert!(e.spending_txids.is_empty());
    }

    #[test]
    fn addresses_with_status_reuse_marks_reused() {
        // Two coins landing at the SAME spk, anomalous in normal
        // SP flow (would need address poisoning or a non-SP payment
        // copying the on-chain address from history).
        let mut store = SpCoinStore::new();
        let spk = distinct_spk(11);
        let op_a = test_outpoint();
        let op_b = test_outpoint_2();
        store.insert(op_a, owned_at(spk.clone(), None));
        store.insert(op_b, owned_at(spk.clone(), None));

        let entries = store.addresses_with_status();
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(
            e.status,
            bwk::bwk_electrum::address_store::AddressStatus::Reused
        );
        assert_eq!(e.funding_txids.len(), 2);
        assert!(e.funding_txids.contains(&op_a.txid));
        assert!(e.funding_txids.contains(&op_b.txid));
    }

    #[test]
    fn addresses_with_status_records_spending_txid() {
        let mut store = SpCoinStore::new();
        let spk = distinct_spk(13);
        let op = test_outpoint_3();
        let spending_txid_bytes = [0xAA; 32];
        store.insert(op, owned_at(spk, Some(spending_txid_bytes)));

        let entries = store.addresses_with_status();
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(
            e.status,
            bwk::bwk_electrum::address_store::AddressStatus::Used
        );
        assert_eq!(e.spending_txids.len(), 1);
        assert!(e
            .spending_txids
            .contains(&Txid::from_byte_array(spending_txid_bytes)));
    }

    fn unconfirmed_output(amount_sats: u64) -> OwnedOutput {
        OwnedOutput {
            inclusion: Inclusion::Unconfirmed,
            ..test_owned_output(amount_sats)
        }
    }

    #[test]
    fn a_reported_coin_round_trips() {
        let output = OwnedOutput {
            inclusion: reported_at(100),
            ..test_owned_output(10_000)
        };
        let entry = SpCoinEntry::new(test_outpoint(), output);

        let loaded = decode_coin(&encode_coin(&entry).unwrap()).unwrap();

        assert!(loaded.is_confirmed());
        assert_eq!(loaded.inclusion(), &reported_at(100));
    }

    #[test]
    fn an_unconfirmed_coin_round_trips_unconfirmed() {
        let entry = SpCoinEntry::new(test_outpoint(), unconfirmed_output(10_000));

        let loaded = decode_coin(&encode_coin(&entry).unwrap()).unwrap();

        assert!(!loaded.is_confirmed());
        assert_eq!(loaded.height(), None);
    }

    #[test]
    fn an_unconfirmed_coin_counts_unconfirmed_and_is_offered_for_selection() {
        let mut store = SpCoinStore::new();
        store.insert(test_outpoint(), test_owned_output(10_000));
        store.insert(test_outpoint_2(), unconfirmed_output(20_000));

        let state = store.spendable_coins();
        assert_eq!(state.confirmed_coins, 1);
        assert_eq!(state.confirmed_balance, 10_000);
        assert_eq!(state.unconfirmed_coins, 1);
        assert_eq!(state.unconfirmed_balance, 20_000);
        assert_eq!(state.coins.len(), 2);

        let source = SpCoinSource::new(Arc::new(Mutex::new(store)));
        let offered = source.spendable_coins();
        let unconfirmed = offered
            .iter()
            .find(|coin| coin.outpoint == test_outpoint_2())
            .unwrap();
        assert_eq!(unconfirmed.status, CoinStatus::Unconfirmed);
        assert_eq!(unconfirmed.height, None);
        assert_eq!(offered.len(), 2);
    }

    /// The balance bucket a coin worth 10 000 sats lands in, as (confirmed,
    /// unverified, unconfirmed), and whether it is offered for selection.
    fn bucket_of(inclusion: Inclusion, header_scanner: bool) -> ((u64, u64, u64), bool) {
        let mut store = SpCoinStore::new().with_header_scanner(header_scanner);
        let output = OwnedOutput {
            inclusion,
            ..test_owned_output(10_000)
        };
        store.insert(test_outpoint(), output);
        let state = store.spendable_coins();
        let buckets = (
            state.confirmed_balance,
            state.unverified_balance,
            state.unconfirmed_balance,
        );
        let source = SpCoinSource::new(Arc::new(Mutex::new(store)));
        (buckets, !source.spendable_coins().is_empty())
    }

    #[test]
    fn a_coin_counts_as_confirmed_once_proven_or_without_header_scanner() {
        let failed = Inclusion::VerifyFailed {
            height: 100,
            block_hash: BlockHash::all_zeros(),
        };
        for (inclusion, header_scanner, expected) in [
            (Inclusion::Unconfirmed, true, ((0, 0, 10_000), true)),
            (Inclusion::Unconfirmed, false, ((0, 0, 10_000), true)),
            (reported_at(100), true, ((0, 10_000, 0), false)),
            (reported_at(100), false, ((10_000, 0, 0), true)),
            (proven_at(100), true, ((10_000, 0, 0), true)),
            (failed.clone(), true, ((0, 0, 0), false)),
        ] {
            assert_eq!(
                bucket_of(inclusion.clone(), header_scanner),
                expected,
                "{inclusion:?} with header scanner {header_scanner}"
            );
        }
    }

    #[test]
    fn a_refuted_coin_goes_with_its_block() {
        let mut store = SpCoinStore::new();
        let output = OwnedOutput {
            inclusion: Inclusion::VerifyFailed {
                height: 111,
                block_hash: BlockHash::all_zeros(),
            },
            ..test_owned_output(10_000)
        };
        store.insert(test_outpoint(), output);

        assert!(store.watchable(150).is_empty());

        store.roll_back(110);

        assert!(store.is_empty());
    }

    #[test]
    fn report_spend_keeps_a_proven_spend() {
        let mut store = SpCoinStore::new();
        let outpoint = test_outpoint();
        let proven = OutputSpendStatus::Spent {
            txid: [7; 32],
            inclusion: proven_at(120),
        };
        let output = OwnedOutput {
            spend_status: proven.clone(),
            ..test_owned_output(10_000)
        };
        store.insert(outpoint, output);

        store.report_spend(&outpoint, 200, BlockHash::all_zeros());

        assert_eq!(store.get(&outpoint).unwrap().status(), &proven);
    }

    #[test]
    fn an_unconfirmed_coin_is_watched_from_the_sweep_start_and_survives_a_roll_back() {
        let mut store = SpCoinStore::new();
        store.insert(test_outpoint(), test_owned_output(10_000));
        store.insert(test_outpoint_2(), unconfirmed_output(20_000));

        let mut watchable = store.watchable(150);
        watchable.sort();
        assert_eq!(
            watchable,
            vec![(test_outpoint(), 100), (test_outpoint_2(), 150)]
        );

        store.roll_back(50);

        assert!(store.get(&test_outpoint()).is_none());
        assert!(store.get(&test_outpoint_2()).is_some());
    }
}
