//! The SHRINCS keys of an mr() account: the key table its scan derives addresses
//! through, persisted in the account's backend, what the table asks of the signers, and
//! the pruning of the keys of spent addresses.

use std::{
    collections::BTreeMap,
    fmt,
    str::FromStr,
    sync::{mpsc, Arc, Mutex},
};

use bwk_descriptor::derivator::ShrincsSpkDerivator;
use bwk_electrum::{derivator::ShrincsKeyring, notification::Notification};
use bwk_persist::{
    backend::PersistenceBackend, storage::ram::RamStore, PersistError, SHRINCS_KEYS_STORE_KEY,
};
use bwk_sign::shrincs_table::{
    self, decode_record, encode_record, ShrincsIssuance, ShrincsKeyRecord, ShrincsKeyTable,
};
use miniscript::{
    bitcoin::bip32::{Fingerprint, KeySource},
    descriptor::ShrincsKeyResolver,
    ShrincsPublicKey,
};

pub type KeyTable =
    ShrincsKeyTable<RamStore<Arc<dyn PersistenceBackend>, Fingerprint, ShrincsKeyRecord>>;

/// The key table of an mr() account, which its scan derives addresses through.
///
/// When the scan lacks keys, the table is refilled from the first index it lacks up to a
/// `batch` of indices past the wanted ones, so the signers are asked for keys by batches
/// rather than one address at a time.
pub struct AccountKeyring {
    account: String,
    table: Mutex<KeyTable>,
    /// The count of distinct SHRINCS keys of the descriptor.
    key_count: usize,
    batch: u32,
    /// The issuances the signers are asked for, by multipath position.
    requests: Mutex<BTreeMap<u32, Vec<ShrincsIssuance>>>,
    sender: mpsc::Sender<Notification>,
}

impl fmt::Debug for AccountKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountKeyring")
            .field("account", &self.account)
            .finish()
    }
}

impl AccountKeyring {
    /// The key table of `derivator`'s descriptor, read from `backend`; a corrupt record is
    /// an error.
    pub fn open(
        account: String,
        derivator: &ShrincsSpkDerivator,
        backend: Arc<dyn PersistenceBackend>,
        batch: u32,
        sender: mpsc::Sender<Notification>,
    ) -> Result<Self, shrincs_table::Error> {
        let store = RamStore::open(
            backend,
            SHRINCS_KEYS_STORE_KEY,
            |fingerprint: &Fingerprint| fingerprint.to_string(),
            |text| Fingerprint::from_str(text).map_err(|e| PersistError::Serde(e.to_string())),
            encode_record,
            decode_record,
        )?;
        let descriptor = derivator.descriptor();
        let mut keys = Vec::new();
        for key in descriptor.iter_shrincs() {
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        Ok(Self {
            account,
            table: Mutex::new(ShrincsKeyTable::from_store(derivator, store)?),
            key_count: keys.len(),
            batch,
            requests: Mutex::new(BTreeMap::new()),
            sender,
        })
    }

    /// The issuances the signers are asked for.
    pub fn issuances(&self) -> Vec<ShrincsIssuance> {
        self.requests
            .lock()
            .expect("poisoned")
            .values()
            .flatten()
            .cloned()
            .collect()
    }

    /// See [`ShrincsKeyTable::accept`].
    pub fn accept(
        &self,
        issuance: &ShrincsIssuance,
        keys: &[ShrincsPublicKey],
    ) -> Result<(), shrincs_table::Error> {
        self.table.lock().expect("poisoned").accept(issuance, keys)
    }

    /// Records `requests` as what the signers are asked for on `position`, and notifies
    /// them when it changed.
    fn ask(&self, position: u32, requests: Vec<ShrincsIssuance>) {
        let all = {
            let mut asked = self.requests.lock().expect("poisoned");
            if asked
                .get(&position)
                .is_some_and(|previous| *previous == requests)
            {
                return;
            }
            asked.insert(position, requests);
            asked.values().flatten().cloned().collect::<Vec<_>>()
        };
        if all.is_empty() {
            return;
        }
        let notification = Notification::ShrincsKeysNeeded {
            account: self.account.clone(),
            requests: all,
        };
        if let Err(e) = self.sender.send(notification) {
            log::error!("AccountKeyring::ask(): {e}");
        }
    }
}

impl ShrincsKeyResolver for AccountKeyring {
    fn shrincs_key(&self, origin: &KeySource) -> Option<ShrincsPublicKey> {
        self.table.lock().expect("poisoned").key(origin)
    }
}

impl ShrincsKeyring for AccountKeyring {
    fn wants(&self, position: u32, ready: u32, end: u32) {
        let requests = match end.checked_sub(ready) {
            None => Vec::new(),
            Some(lacking) => {
                let low_water = lacking + 1;
                let refill = self.table.lock().expect("poisoned").refill(
                    position,
                    ready,
                    low_water,
                    low_water + self.batch,
                );
                match refill {
                    Ok(requests) => requests,
                    Err(e) => {
                        log::error!("AccountKeyring::wants(): {e}");
                        return;
                    }
                }
            }
        };
        self.ask(position, requests);
    }

    fn spent(&self, position: u32, index: u32) {
        let mut table = self.table.lock().expect("poisoned");
        match table.missing(position, index) {
            Ok(missing) if missing.len() < self.key_count => {}
            Ok(_) => return,
            Err(e) => {
                log::error!("AccountKeyring::spent(): {e}");
                return;
            }
        }
        if let Err(e) = table.prune(position, index) {
            log::error!("AccountKeyring::spent(): {e}");
        }
    }
}
