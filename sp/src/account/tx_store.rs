//! Transaction store for Silent Payment transactions.
//!
//! Generic wrapper around any `Store<Key = Txid, Value = SpTxEntry>`.

use std::{collections::HashSet, str::FromStr, sync::Arc};

use bitcoin::{Transaction, Txid};
use bwk::{
    bwk_electrum::{header_store::HeaderStore, profile::DefaultBackend, tx_store::Inclusion},
    persist::{
        backend::{noop::NoopBackend, PersistenceBackend},
        storage::{ram::RamStore, Store},
        PersistError,
    },
};

use crate::profile::{SpRamProfile, SpStorageProfile};
use serde::{Deserialize, Serialize};

pub const STORE_KEY: &str = bwk::persist::TXS_STORE_KEY;

/// The time of the block at `height`, `None` while `header_store` does not hold
/// it.
pub fn header_time(header_store: &HeaderStore, height: u32) -> Option<u64> {
    header_store.header(height).map(|h| h.time as u64)
}

/// [`header_time`], and a height below the store's floor asks it to extend the
/// chain down, the time is then stamped once the range lands.
pub fn block_time(header_store: &HeaderStore, height: u32) -> Option<u64> {
    let time = header_time(header_store, height);
    if time.is_none() {
        header_store.request_extend_down(height);
    }
    time
}

/// A transaction entry in the store.
///
/// Carries the full tx, its inclusion and block time, fee, and label for txs the
/// wallet knows about. Direction and amount are NOT stored: they are derived by
/// the generic history aggregator from coin ownership across accounts, so the
/// change of a send nets out automatically.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpTxEntry {
    pub txid: Txid,
    pub tx: Option<Transaction>,
    pub fee: Option<u64>,
    pub inclusion: Inclusion,
    pub timestamp: Option<u64>,
    pub label: Option<String>,
    /// SP-owned outputs derived when recording an outgoing send. Lets the
    /// history aggregator net the send amount while no change coin is
    /// recorded.
    pub change: u64,
}

impl SpTxEntry {
    pub fn new(txid: Txid) -> Self {
        Self {
            txid,
            tx: None,
            fee: None,
            inclusion: Inclusion::Unconfirmed,
            timestamp: None,
            label: None,
            change: 0,
        }
    }
    pub fn with_tx(txid: Txid, tx: Transaction) -> Self {
        Self {
            txid,
            tx: Some(tx),
            fee: None,
            inclusion: Inclusion::Unconfirmed,
            timestamp: None,
            label: None,
            change: 0,
        }
    }
    pub fn txid(&self) -> &Txid {
        &self.txid
    }
    pub fn tx(&self) -> Option<&Transaction> {
        self.tx.as_ref()
    }
    pub fn fee(&self) -> Option<u64> {
        self.fee
    }
    pub fn inclusion(&self) -> &Inclusion {
        &self.inclusion
    }
    pub fn height(&self) -> Option<u32> {
        self.inclusion.height()
    }
    /// Like [`height`](Self::height), a refuted report included.
    fn reported_height(&self) -> Option<u32> {
        match self.inclusion {
            Inclusion::VerifyFailed { height, .. } => Some(height),
            _ => self.height(),
        }
    }
    pub fn timestamp(&self) -> Option<u64> {
        self.timestamp
    }
    pub fn label(&self) -> Option<&String> {
        self.label.as_ref()
    }
    pub fn is_confirmed(&self) -> bool {
        self.height().is_some()
    }
}

pub fn encode_txid(k: &Txid) -> String {
    k.to_string()
}
pub fn decode_txid(s: &str) -> Result<Txid, PersistError> {
    Txid::from_str(s).map_err(|e| PersistError::Serde(format!("bad Txid pk {s:?}: {e}")))
}
pub fn encode_entry(v: &SpTxEntry) -> Result<Vec<u8>, PersistError> {
    serde_json::to_vec(v).map_err(|e| PersistError::Serde(format!("encode SpTxEntry: {e}")))
}
pub fn decode_entry(bytes: &[u8]) -> Result<SpTxEntry, PersistError> {
    serde_json::from_slice(bytes).map_err(|e| PersistError::Serde(format!("decode SpTxEntry: {e}")))
}

/// Storage for silent-payment transactions. Generic over any
/// `S: Store<Key = Txid, Value = SpTxEntry>`.
pub struct SpTxStore<P: SpStorageProfile = SpRamProfile<DefaultBackend>> {
    store: P::SpTxStore,
}

impl<P: SpStorageProfile> std::fmt::Debug for SpTxStore<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpTxStore")
            .field("len", &self.store.len().ok())
            .finish()
    }
}

impl SpTxStore<SpRamProfile<DefaultBackend>> {
    pub fn new() -> Self {
        let backend: Arc<dyn PersistenceBackend> = Arc::new(NoopBackend);
        Self {
            store: RamStore::empty(backend, STORE_KEY, encode_txid, encode_entry),
        }
    }

    pub fn with_backend(backend: Arc<dyn PersistenceBackend>, store_key: &'static str) -> Self {
        Self {
            store: RamStore::empty(backend, store_key, encode_txid, encode_entry),
        }
    }

    pub fn load_from_backend(
        backend: Arc<dyn PersistenceBackend>,
        store_key: &'static str,
    ) -> Result<Self, PersistError> {
        let store = RamStore::open(
            backend,
            store_key,
            encode_txid,
            decode_txid,
            encode_entry,
            decode_entry,
        )?;
        Ok(Self { store })
    }
}

impl Default for SpTxStore<SpRamProfile<DefaultBackend>> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: SpStorageProfile> SpTxStore<P> {
    pub fn from_store(store: P::SpTxStore) -> Self {
        Self { store }
    }

    pub fn get(&self, txid: &Txid) -> Option<SpTxEntry> {
        self.store.get(txid).ok().flatten()
    }

    pub fn insert(&mut self, entry: SpTxEntry) {
        let txid = entry.txid;
        if let Err(e) = self.store.insert(txid, entry) {
            log::error!("SpTxStore::insert: {e}");
        }
    }

    pub fn remove(&mut self, txid: &Txid) -> Option<SpTxEntry> {
        self.store.remove(txid).unwrap_or_default()
    }

    pub fn update_inclusion(&mut self, txid: &Txid, inclusion: Inclusion) {
        let clear_timestamp = matches!(
            inclusion,
            Inclusion::Unconfirmed | Inclusion::VerifyFailed { .. }
        );
        if let Err(e) = self.store.modify(txid, |entry| {
            entry.inclusion = inclusion;
            if clear_timestamp {
                entry.timestamp = None;
            }
        }) {
            log::error!("SpTxStore::update_inclusion: {e}");
        }
    }

    /// Like [`update_inclusion`](Self::update_inclusion), but an inclusion
    /// already proven stays.
    pub fn update_unproven(&mut self, txid: &Txid, inclusion: Inclusion) {
        let proven = self
            .get(txid)
            .is_some_and(|entry| matches!(entry.inclusion(), Inclusion::Verified { .. }));
        if !proven {
            self.update_inclusion(txid, inclusion);
        }
    }

    pub fn update_timestamp(&mut self, txid: &Txid, timestamp: u64) {
        if let Err(e) = self
            .store
            .modify(txid, |entry| entry.timestamp = Some(timestamp))
        {
            log::error!("SpTxStore::update_timestamp: {e}");
        }
    }

    pub fn update_label(&mut self, txid: &Txid, label: String) {
        if let Err(e) = self.store.modify(txid, |entry| entry.label = Some(label)) {
            log::error!("SpTxStore::update_label: {e}");
        }
    }

    /// Undo the confirmations above `fork_height`: a tx in `pending` (still
    /// spending a coin of the wallet) goes back to unconfirmed, any other is
    /// dropped.
    pub fn roll_back(&mut self, fork_height: u32, pending: &HashSet<Txid>) {
        for entry in self.transactions() {
            if entry.reported_height().is_none_or(|h| h <= fork_height) {
                continue;
            }
            if !pending.contains(&entry.txid) {
                self.remove(&entry.txid);
                continue;
            }
            if let Err(e) = self.store.modify(&entry.txid, |entry| {
                entry.inclusion = Inclusion::Unconfirmed;
                entry.timestamp = None;
            }) {
                log::error!("SpTxStore::roll_back: {e}");
            }
        }
    }

    /// Stamp the confirmed entries still missing a block time from
    /// `header_store`, and persist. Returns whether any got stamped.
    pub fn restamp_missing_timestamps(&mut self, header_store: &HeaderStore) -> bool {
        let mut stamped = false;
        for entry in self.transactions() {
            if entry.timestamp.is_some() {
                continue;
            }
            let Some(time) = entry.height().and_then(|h| block_time(header_store, h)) else {
                continue;
            };
            self.update_timestamp(&entry.txid, time);
            stamped = true;
        }
        if stamped {
            self.persist();
        }
        stamped
    }

    pub fn transactions(&self) -> Vec<SpTxEntry> {
        self.store
            .values()
            .ok()
            .map(|it| it.collect())
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.store.len().unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn persist(&mut self) {
        if let Err(e) = self.try_persist() {
            log::error!("SpTxStore::persist() flush: {e}");
        }
    }

    pub fn try_persist(&mut self) -> Result<(), PersistError> {
        self.store.flush()
    }
}

/// A header store holding a single header, at `height`, dated `time`.
#[cfg(test)]
pub fn header_store_with_block_time(
    network: bitcoin::Network,
    height: u32,
    time: u32,
) -> Arc<HeaderStore> {
    use bitcoin::hashes::Hash;

    let header = bitcoin::block::Header {
        version: bitcoin::block::Version::ONE,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time,
        bits: bitcoin::CompactTarget::from_consensus(0x207fffff),
        nonce: 0,
    };
    let raw = bitcoin::consensus::serialize(&header).try_into().unwrap();
    HeaderStore::from_map(network, std::collections::BTreeMap::from([(height, raw)]))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use bitcoin::{hashes::Hash, BlockHash, Network, Txid};
    use bwk::bwk_electrum::{header_store::HeaderStore, tx_store::Inclusion};

    use crate::account::tx_store::{
        block_time, header_store_with_block_time, SpTxEntry, SpTxStore,
    };

    fn reported_at(height: u32) -> Inclusion {
        Inclusion::ConfirmedUnverified {
            height,
            block_hash: BlockHash::all_zeros(),
        }
    }

    fn entry_at(n: u8, height: Option<u32>) -> SpTxEntry {
        let mut entry = SpTxEntry::new(Txid::from_byte_array([n; 32]));
        entry.inclusion = height.map_or(Inclusion::Unconfirmed, reported_at);
        entry.timestamp = height.map(u64::from);
        entry
    }

    #[test]
    fn test_tx_store_roll_back() {
        let mut store = SpTxStore::new();
        store.insert(entry_at(1, Some(100)));
        store.insert(entry_at(2, Some(111)));
        store.insert(entry_at(3, Some(112)));
        store.insert(entry_at(4, None));
        let pending = HashSet::from([Txid::from_byte_array([3; 32])]);

        store.roll_back(110, &pending);

        assert_eq!(store.len(), 3);
        assert!(store.get(&Txid::from_byte_array([2; 32])).is_none());
        let kept = store.get(&Txid::from_byte_array([1; 32])).unwrap();
        assert_eq!(kept.height(), Some(100));
        assert_eq!(kept.timestamp(), Some(100));
        let unconfirmed = store.get(&Txid::from_byte_array([3; 32])).unwrap();
        assert_eq!(unconfirmed.height(), None);
        assert_eq!(unconfirmed.timestamp(), None);
        let mempool = store.get(&Txid::from_byte_array([4; 32])).unwrap();
        assert_eq!(mempool.height(), None);
    }

    #[test]
    fn restamp_stamps_an_entry_once_its_header_lands() {
        let mut store = SpTxStore::new();
        let mempool = Txid::from_byte_array([1; 32]);
        let confirmed = Txid::from_byte_array([2; 32]);
        store.insert(SpTxEntry::new(mempool));
        let mut entry = SpTxEntry::new(confirmed);
        entry.inclusion = reported_at(7);
        store.insert(entry);

        assert!(!store.restamp_missing_timestamps(&HeaderStore::new_in_memory(Network::Regtest)));
        assert_eq!(store.get(&confirmed).unwrap().timestamp(), None);

        let caught_up = header_store_with_block_time(Network::Regtest, 7, 1_700_000_000);
        assert!(store.restamp_missing_timestamps(&caught_up));
        assert_eq!(
            store.get(&confirmed).unwrap().timestamp(),
            Some(1_700_000_000)
        );
        assert_eq!(store.get(&mempool).unwrap().timestamp(), None);

        assert!(!store.restamp_missing_timestamps(&caught_up));
    }

    #[test]
    fn a_block_time_below_the_header_floor_asks_for_an_extension() {
        let header_store = header_store_with_block_time(Network::Regtest, 10, 1_700_000_000);

        assert_eq!(block_time(&header_store, 4), None);
        assert_eq!(header_store.extension_wanted(), Some(4));
    }

    #[test]
    fn a_block_time_the_header_store_holds_asks_for_nothing() {
        let header_store = header_store_with_block_time(Network::Regtest, 10, 1_700_000_000);

        assert_eq!(block_time(&header_store, 10), Some(1_700_000_000));
        assert_eq!(block_time(&header_store, 12), None);
        assert_eq!(header_store.extension_wanted(), None);
    }

    #[test]
    fn a_restamp_below_the_header_floor_asks_for_an_extension() {
        let mut store = SpTxStore::new();
        let mut entry = SpTxEntry::new(Txid::from_byte_array([3; 32]));
        entry.inclusion = reported_at(4);
        store.insert(entry);
        let header_store = header_store_with_block_time(Network::Regtest, 10, 1_700_000_000);

        assert!(!store.restamp_missing_timestamps(&header_store));
        assert_eq!(header_store.extension_wanted(), Some(4));
    }

    #[test]
    fn demoting_an_entry_clears_its_timestamp() {
        let mut store = SpTxStore::new();
        let txid = Txid::from_byte_array([5; 32]);
        store.insert(entry_at(5, Some(10)));

        store.update_inclusion(&txid, Inclusion::Unconfirmed);
        assert_eq!(store.get(&txid).unwrap().timestamp(), None);

        store.update_timestamp(&txid, 1_700_000_000);
        store.update_inclusion(
            &txid,
            Inclusion::VerifyFailed {
                height: 10,
                block_hash: BlockHash::all_zeros(),
            },
        );
        assert_eq!(store.get(&txid).unwrap().timestamp(), None);
    }

    #[test]
    fn a_refuted_tx_goes_with_its_block() {
        let mut store = SpTxStore::new();
        let txid = Txid::from_byte_array([6; 32]);
        let mut entry = SpTxEntry::new(txid);
        entry.inclusion = Inclusion::VerifyFailed {
            height: 111,
            block_hash: BlockHash::all_zeros(),
        };
        store.insert(entry);

        store.roll_back(110, &HashSet::new());

        assert!(store.is_empty());
    }
}
