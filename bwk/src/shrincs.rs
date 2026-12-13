//! The SHRINCS keys of an mr() account: the key table its scan derives addresses
//! through, persisted in the account's backend, what the table asks of the signers, and
//! the pruning of the keys of spent addresses. The keys of the account's hot signer are
//! issued on a thread of their own: a SHRINCS keygen is slow.

use std::{
    collections::BTreeMap,
    fmt,
    str::FromStr,
    sync::{mpsc, Arc, Mutex},
    thread::{self, JoinHandle},
};

use bwk_descriptor::derivator::ShrincsSpkDerivator;
use bwk_electrum::{
    address_store::AddressStore, derivator::ShrincsKeyring, notification::Notification,
    profile::ScanProfile,
};
use bwk_keys::shrincs::bdk::BdkShrincs;
use bwk_persist::{
    backend::PersistenceBackend, storage::ram::RamStore, PersistError, SHRINCS_KEYS_STORE_KEY,
};
use bwk_sign::{
    hot_signer::HotSigner,
    shrincs_table::{
        self, decode_record, encode_record, ShrincsIssuance, ShrincsKeyRecord, ShrincsKeyTable,
    },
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
    hot: Mutex<Option<HotIssuer>>,
}

/// The hot signer whose keys the account issues itself, and the thread issuing them.
struct HotIssuer {
    fingerprint: Fingerprint,
    jobs: mpsc::Sender<Vec<ShrincsIssuance>>,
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
            hot: Mutex::new(None),
        })
    }

    /// Issues the keys `signer` is asked for on a thread of its own, then derives the
    /// addresses of `address_store` they complete, until [`Self::stop_issuing`].
    pub fn issue_hot_keys<P: ScanProfile>(
        self: &Arc<Self>,
        signer: HotSigner,
        address_store: Arc<Mutex<AddressStore<P>>>,
    ) -> JoinHandle<()> {
        let (jobs, received) = mpsc::channel::<Vec<ShrincsIssuance>>();
        *self.hot.lock().expect("poisoned") = Some(HotIssuer {
            fingerprint: signer.fingerprint(),
            jobs,
        });
        let keyring = self.clone();
        thread::spawn(move || {
            for issuances in received {
                for issuance in &issuances {
                    if let Err(e) = keyring.issue(&signer, issuance) {
                        log::error!("AccountKeyring::issue_hot_keys(): {e}");
                    }
                }
                address_store.lock().expect("poisoned").refresh();
            }
        })
    }

    /// Ends the thread of [`Self::issue_hot_keys`] once it issued the key at hand.
    pub fn stop_issuing(&self) {
        self.hot.lock().expect("poisoned").take();
    }

    /// Generates and accepts the keys of `issuance` by `signer`, one key at a time so a
    /// stop lands between two keygens.
    fn issue(
        &self,
        signer: &HotSigner,
        issuance: &ShrincsIssuance,
    ) -> Result<(), shrincs_table::Error> {
        let mut keys = Vec::with_capacity(issuance.count());
        for index in issuance.start..=issuance.end {
            if self.hot.lock().expect("poisoned").is_none() {
                return Ok(());
            }
            let single = ShrincsIssuance {
                start: index,
                end: index,
                ..issuance.clone()
            };
            let issued = signer
                .issue_shrincs_keys(&BdkShrincs, &single)
                .map_err(|e| shrincs_table::Error::Backend(e.to_string()))?;
            keys.extend(issued);
        }
        self.accept(issuance, &keys)
    }

    fn hot_fingerprint(&self) -> Option<Fingerprint> {
        self.hot
            .lock()
            .expect("poisoned")
            .as_ref()
            .map(|hot| hot.fingerprint)
    }

    /// The issuances the account's external signers are asked for; those of its hot
    /// signer are issued by the account itself.
    pub fn issuances(&self) -> Vec<ShrincsIssuance> {
        let hot = self.hot_fingerprint();
        self.requests
            .lock()
            .expect("poisoned")
            .values()
            .flatten()
            .filter(|issuance| Some(issuance.fingerprint) != hot)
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

    /// Records `requests` as what the signers are asked for on `position` and, when
    /// it changed, hands those of the hot signer to its thread and notifies the others.
    fn ask(&self, position: u32, requests: Vec<ShrincsIssuance>) {
        {
            let mut asked = self.requests.lock().expect("poisoned");
            if asked
                .get(&position)
                .is_some_and(|previous| *previous == requests)
            {
                return;
            }
            asked.insert(position, requests.clone());
        }
        if let Some(hot) = self.hot.lock().expect("poisoned").as_ref() {
            let own: Vec<_> = requests
                .into_iter()
                .filter(|issuance| issuance.fingerprint == hot.fingerprint)
                .collect();
            if !own.is_empty() && hot.jobs.send(own).is_err() {
                log::error!("AccountKeyring::ask(): the hot key thread is gone");
            }
        }
        let external = self.issuances();
        if external.is_empty() {
            return;
        }
        let notification = Notification::ShrincsKeysNeeded {
            account: self.account.clone(),
            requests: external,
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
