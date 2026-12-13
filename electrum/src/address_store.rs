use bwk_coin::{ChangeTip, ChangeTipError, KeyChain};
use bwk_persist::{storage::Store, PersistError};
use miniscript::bitcoin::{self, address::NetworkUnchecked, Script, ScriptBuf, Txid};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{mpsc, Arc, Mutex},
};

use crate::{
    config::Tip,
    derivator::AddressDerivator,
    notification::{Notification, NotificationSender},
    profile::{DefaultBackend, RamProfile, ScanProfile},
};

impl From<Error> for ChangeTipError {
    fn from(error: Error) -> Self {
        match error {
            Error::ShrincsKeysMissing { index, .. } => ChangeTipError::ShrincsKeysMissing { index },
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the SHRINCS keys of {keychain:?} address {index} are not all issued")]
    ShrincsKeysMissing { keychain: KeyChain, index: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
pub enum AddressStatus {
    NotUsed,
    Used,
    Reused,
    Unknown,
}

#[derive(Debug, Clone, Copy)]
/// Represents the current tip of address generation for receiving and change.
///
/// # Fields
/// - `recv`: Last generated receiving address index.
/// - `change`: Last generated change address index.
pub struct AddressTip {
    pub recv: u32,
    pub change: u32,
}

pub struct ChangeTipUpdater<P: ScanProfile = RamProfile<DefaultBackend>>(
    Arc<Mutex<AddressStore<P>>>,
);

impl<P: ScanProfile> Clone for ChangeTipUpdater<P> {
    fn clone(&self) -> Self {
        ChangeTipUpdater(self.0.clone())
    }
}

impl<P: ScanProfile> ChangeTipUpdater<P> {
    pub fn new(store: Arc<Mutex<AddressStore<P>>>) -> Self {
        ChangeTipUpdater(store)
    }
}

impl<P: ScanProfile> ChangeTip for ChangeTipUpdater<P> {
    fn next_index(&mut self) -> Result<u32, ChangeTipError> {
        Ok(self.0.lock().expect("poisoned").next_change_index()?)
    }
}

/// Manages storage and generation of Bitcoin addresses.
///
/// Tracks generated receiving and change addresses, notifies listeners,
/// and populates addresses as needed.
///
/// # Fields
/// - `store`: Map of script public keys to address entries.
/// - `recv_generated_tip`: Last generated receiving address index.
/// - `change_generated_tip`: Last generated change address index.
/// - `signer`: Signer used to generate new addresses.
/// - `notification`: Channel for sending notifications about address
///   tips changes.
/// - `tx_listener`: Optional channel for sending address tip changes.
/// - `look_ahead`: Number of addresses to generate ahead of the current tip.
pub struct AddressStore<P: ScanProfile = RamProfile<DefaultBackend>> {
    store: BTreeMap<ScriptBuf, AddressEntry>,
    recv_generated_tip: u32,
    change_generated_tip: u32,
    /// The first receive index whose address is neither stored nor derivable: the
    /// watch window stops before it.
    recv_ready: u32,
    /// [`Self::recv_ready`] for change.
    change_ready: u32,
    derivator: AddressDerivator,
    notification: NotificationSender,
    tx_listener: Option<mpsc::Sender<AddressTip>>,
    look_ahead: u32,
    account_store: Arc<Mutex<P::AccountStore>>,
}

impl<P: ScanProfile> std::fmt::Debug for AddressStore<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AddressStore")
            .field("store_len", &self.store.len())
            .field("recv_generated_tip", &self.recv_generated_tip)
            .field("change_generated_tip", &self.change_generated_tip)
            .field("look_ahead", &self.look_ahead)
            .finish()
    }
}

impl AddressStore<RamProfile<DefaultBackend>> {
    /// Convenience constructor for the default RAM profile: wraps a
    /// noop-backed [`RamStore`](bwk_persist::storage::ram::RamStore) as the
    /// `AccountStore` so tests can use `AddressStore::new(...)` without
    /// threading a full profile.
    pub fn new(
        derivator: impl Into<AddressDerivator>,
        notification: impl Into<NotificationSender>,
        recv_tip: u32,
        change_tip: u32,
        look_ahead: u32,
    ) -> Self {
        use bwk_persist::{backend::noop::NoopBackend, storage::ram::RamStore};
        use std::sync::Arc;
        let noop: Arc<dyn bwk_persist::backend::PersistenceBackend> = Arc::new(NoopBackend);
        let account_store = Arc::new(Mutex::new(RamStore::empty(
            noop,
            bwk_persist::ACCOUNT_STORE_KEY,
            crate::profile::encode_account_key,
            crate::profile::encode_account_value,
        )));
        Self::with_account_store(
            derivator.into(),
            notification,
            recv_tip,
            change_tip,
            look_ahead,
            account_store,
        )
    }
}

impl<P: ScanProfile> AddressStore<P> {
    /// Creates a new `AddressStore` wrapping the given account-store
    /// `Arc<Mutex<_>>` (used to persist the `Tip` singleton).
    pub fn with_account_store(
        derivator: AddressDerivator,
        notification: impl Into<NotificationSender>,
        recv_tip: u32,
        change_tip: u32,
        look_ahead: u32,
        account_store: Arc<Mutex<P::AccountStore>>,
    ) -> Self {
        let mut store = Self {
            derivator,
            store: BTreeMap::new(),
            recv_generated_tip: recv_tip,
            change_generated_tip: change_tip,
            recv_ready: 0,
            change_ready: 0,
            notification: notification.into(),
            tx_listener: None,
            look_ahead,
            account_store,
        };
        store.populate_maybe();
        store.update_watch_tip();

        store
    }

    /// Notifies [`Account`] owner of address tip changes.
    ///
    /// This method sends a notification to the channel and updates the watch tip.
    fn notify(&self) {
        if let Err(e) = self.notification.send(Notification::AddressTipChanged) {
            log::error!("AddressStore::notify() fail to send notification: {e:?}");
        }
        self.update_watch_tip();
        #[cfg(feature = "hashcover")]
        if let Some(keyring) = self.derivator.keyring() {
            keyring.wants(
                KeyChain::Receive.into(),
                self.recv_ready,
                self.recv_wanted_tip(),
            );
            keyring.wants(
                KeyChain::Change.into(),
                self.change_ready,
                self.change_wanted_tip(),
            );
        }
    }

    /// Retry pending address-tip writes after a failed automatic flush.
    pub fn try_persist(&self) -> Result<(), PersistError> {
        self.account_store.lock().expect("poisoned").flush()
    }

    /// Updates the watch tip for receiving and change addresses.
    ///
    /// This method sends the current address tips to the transaction listener.
    fn update_watch_tip(&self) {
        if let Some(tx_listener) = &self.tx_listener {
            let recv = self.recv_watch_tip();
            let change = self.change_watch_tip();
            // NOTE: tx_listener thread must send notification itself if
            // fail to connect to electrum
            let _ = tx_listener.send(AddressTip { recv, change });
        }
        let mut store = self.account_store.lock().expect("poisoned");
        Tip::persist(
            &mut *store,
            self.recv_generated_tip,
            self.change_generated_tip,
        );
        // Write the tip through the RamStore write-back so it survives a
        // restart; without this the account store stays dirty in RAM only
        // and the tip reloads as 0.
        if let Err(e) = store.flush() {
            log::error!("AddressStore::update_watch_tip(): account store flush: {e}");
        }
    }

    /// Processes a received coin at the specified script public key.
    ///
    /// # Parameters
    /// - `spk`: The script public key of the received coin.
    ///
    /// A coin reported for a script outside the regenerated store (e.g. a
    /// stale persisted subscription past the restored watch window) extends
    /// the store to cover that script rather than panicking. A script that is
    /// not derivable within the recovery window is logged and ignored.
    pub fn recv_coin_at(&mut self, spk: &ScriptBuf) {
        if let Some(AddressEntry { account, index, .. }) = self.store.get(spk) {
            let (account, index) = (*account, *index);
            match account {
                KeyChain::Receive => self.update_recv(index),
                KeyChain::Change => self.update_change(index),
                KeyChain::Custom(_) => unimplemented!(),
            }
            return;
        }
        match self.locate_spk(spk) {
            Some((KeyChain::Receive, index)) => self.update_recv(index),
            Some((KeyChain::Change, index)) => self.update_change(index),
            Some((KeyChain::Custom(_), _)) => unimplemented!(),
            None => log::error!(
                "AddressStore::recv_coin_at(): spk {spk:?} absent from store and not derivable \
                 within the recovery window; ignoring"
            ),
        }
    }

    /// Locates the keychain and index of `spk` by deriving past the current
    /// watch window. Backs [`Self::recv_coin_at`] when a coin is reported for
    /// a script the store has not generated yet. Bounded by `RECOVER_GAP` so a
    /// foreign script cannot spin forever.
    fn locate_spk(&self, spk: &ScriptBuf) -> Option<(KeyChain, u32)> {
        const RECOVER_GAP: u32 = 10_000;
        [KeyChain::Receive, KeyChain::Change]
            .into_iter()
            .find_map(|keychain| {
                let start = self.watch_tip(keychain).saturating_add(1);
                // Past an address the key table cannot derive, none is watched.
                (start..=start.saturating_add(RECOVER_GAP))
                    .map_while(|i| Some((i, self.address_at(keychain, i)?)))
                    .find(|(_, address)| address.script_pubkey() == *spk)
                    .map(|(i, _)| (keychain, i))
            })
    }

    fn address_at(&self, keychain: KeyChain, index: u32) -> Option<bitcoin::Address> {
        match keychain {
            KeyChain::Receive => self.derivator.receive_at(index),
            KeyChain::Change => self.derivator.change_at(index),
            KeyChain::Custom(_) => unimplemented!(),
        }
    }

    /// Populates the address store with addresses up to the wanted tips, each keychain
    /// up to its first address the key table cannot derive.
    pub fn populate_maybe(&mut self) {
        self.recv_ready = self.populate(KeyChain::Receive, self.recv_wanted_tip());
        self.change_ready = self.populate(KeyChain::Change, self.change_wanted_tip());
    }

    /// Adds the addresses of `keychain` up to `tip` the store lacks, and returns the
    /// first index neither stored nor derivable, past `tip` when there is none.
    fn populate(&mut self, keychain: KeyChain, tip: u32) -> u32 {
        let stored: BTreeSet<u32> = self
            .store
            .values()
            .filter(|entry| entry.account == keychain)
            .map(|entry| entry.index)
            .collect();
        for index in 0..=tip {
            if stored.contains(&index) {
                continue;
            }
            let Some(address) = self.address_at(keychain, index) else {
                return index;
            };
            self.store.insert(
                address.script_pubkey(),
                AddressEntry::unused(address.as_unchecked().clone(), keychain, index),
            );
        }
        tip + 1
    }

    /// Stores the address of each script a previous scan watched, at its keychain and
    /// index: the SHRINCS keys of an mr() one may since be pruned, so it no longer
    /// derives.
    pub fn restore_watched(
        &mut self,
        network: bitcoin::Network,
        scripts: Vec<(ScriptBuf, KeyChain, u32)>,
    ) {
        for (script, keychain, index) in scripts {
            let address = match bitcoin::Address::from_script(&script, network) {
                Ok(address) => address.as_unchecked().clone(),
                Err(e) => {
                    log::error!("AddressStore::restore_watched(): {script:?}: {e}");
                    continue;
                }
            };
            self.store
                .entry(script)
                .or_insert_with(|| AddressEntry::unused(address, keychain, index));
        }
        self.populate_maybe();
    }

    /// Updates the receiving address tip and populates addresses if necessary.
    ///
    /// # Parameters
    /// - `index`: The new index for the receiving address.
    pub fn update_recv(&mut self, index: u32) {
        if index > self.recv_generated_tip {
            self.recv_generated_tip = index;
        }
        self.populate_maybe();
        self.notify();
    }
    /// Updates the change address tip and populates addresses if necessary.
    ///
    /// # Parameters
    /// - `index`: The new index for the change address.
    pub fn update_change(&mut self, index: u32) {
        if index > self.change_generated_tip {
            self.change_generated_tip = index;
        }
        self.populate_maybe();
        self.notify();
    }

    /// Derives the addresses the key table gained since the last population, and
    /// pushes the watch tips they extend.
    pub fn refresh(&mut self) {
        self.populate_maybe();
        self.notify();
    }

    /// Generates a new receiving address and updates the receiving address tip.
    ///
    /// Refused while the key table lacks a SHRINCS key of an address up to it: the scan
    /// would not watch it.
    pub fn new_recv_addr(&mut self) -> Result<bitcoin::Address, Error> {
        let index = self.recv_generated_tip + 1;
        let address = self.revealable(KeyChain::Receive, index)?;
        self.update_recv(index);
        Ok(address)
    }

    /// Generates a new change address and updates the change address tip, refused like
    /// [`Self::new_recv_addr`].
    pub fn new_change_addr(&mut self) -> Result<bitcoin::Address, Error> {
        let index = self.change_generated_tip + 1;
        let address = self.revealable(KeyChain::Change, index)?;
        self.update_change(index);
        Ok(address)
    }

    /// The address at `index` of `keychain`, when every address up to it is stored or
    /// derivable.
    fn revealable(&mut self, keychain: KeyChain, index: u32) -> Result<bitcoin::Address, Error> {
        self.populate_maybe();
        let ready = match keychain {
            KeyChain::Receive => self.recv_ready,
            KeyChain::Change => self.change_ready,
            KeyChain::Custom(_) => unimplemented!(),
        };
        let missing = Error::ShrincsKeysMissing { keychain, index };
        if index >= ready {
            return Err(missing);
        }
        self.address_at(keychain, index).ok_or(missing)
    }

    /// The next change index, refused while its SHRINCS keys are missing.
    pub fn next_change_index(&mut self) -> Result<u32, Error> {
        let index = self.change_generated_tip + 1;
        self.revealable(KeyChain::Change, index)?;
        self.update_change(index);
        Ok(index)
    }

    /// The index of the last generated change address plus the look-ahead, the watch
    /// window ending before the first address the key table cannot derive.
    pub fn change_watch_tip(&self) -> u32 {
        self.change_wanted_tip().min(self.change_ready)
    }

    /// The index of the last generated receiving address plus the look-ahead, the watch
    /// window ending before the first address the key table cannot derive.
    pub fn recv_watch_tip(&self) -> u32 {
        self.recv_wanted_tip().min(self.recv_ready)
    }

    fn watch_tip(&self, keychain: KeyChain) -> u32 {
        match keychain {
            KeyChain::Receive => self.recv_watch_tip(),
            KeyChain::Change => self.change_watch_tip(),
            KeyChain::Custom(_) => unimplemented!(),
        }
    }

    fn change_wanted_tip(&self) -> u32 {
        self.change_generated_tip + self.look_ahead + 1
    }

    fn recv_wanted_tip(&self) -> u32 {
        self.recv_generated_tip + self.look_ahead + 1
    }

    /// Returns the current receiving address tip index.
    ///
    /// # Returns
    /// The current receiving address tip index.
    pub fn recv_tip(&self) -> u32 {
        self.recv_generated_tip
    }

    /// Initializes the address store with a transaction poller.
    ///
    /// This method populates the address store and sets the transaction
    /// poller channel.
    ///
    /// # Parameters
    /// - `tx_listener`: The channel for sending address tips to the poller.
    pub fn init(&mut self, tx_listener: mpsc::Sender<AddressTip>) {
        self.populate_maybe();
        self.tx_listener = Some(tx_listener);
        self.notify();
    }

    /// Retrieves an address entry by its script public key.
    ///
    /// # Parameters
    /// - `spk`: The script public key of the address entry.
    ///
    /// # Returns
    /// An `Option<AddressEntry>` containing the address entry if found,
    /// or `None` if not.
    pub fn get_entry(&self, spk: &Script) -> Option<AddressEntry> {
        self.store.get(spk).cloned()
    }

    /// Retrieves a mutable reference to an address entry by its script
    /// public key.
    ///
    /// # Parameters
    /// - `spk`: The script public key of the address entry.
    ///
    /// # Returns
    /// An `Option<&mut AddressEntry>` containing a mutable reference to
    /// the address entry if found, or `None` if not.
    pub fn get_entry_mut(&mut self, spk: &Script) -> Option<&mut AddressEntry> {
        self.store.get_mut(spk)
    }

    /// Retrieves all unused receiving addresses.
    ///
    /// This method filters the address store for addresses that are not
    /// used and belong to the receiving account.
    ///
    /// # Returns
    /// An `Addresses` object containing all unused receiving addresses.
    pub fn get_unused(&self) -> Vec<AddressEntry> {
        let mut addrs = self
            .store
            .clone()
            .into_iter()
            .filter_map(|(_, entry)| {
                if entry.status == AddressStatus::NotUsed && entry.account == KeyChain::Receive {
                    Some(entry.clone())
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        addrs.sort_by(|a, b| {
            a.account
                .cmp(&b.account)
                .then_with(|| a.index.cmp(&b.index))
        });
        addrs.into_iter().collect()
    }

    /// Retrieves all addresses for a specific account type.
    ///
    /// # Parameters
    /// - `account`: The account type (receiving or change).
    ///
    /// # Returns
    /// An `Addresses` object containing all addresses for the specified
    /// account type.
    pub fn get(&self, account: KeyChain) -> Vec<AddressEntry> {
        let mut addrs = self
            .store
            .clone()
            .into_iter()
            .filter_map(|(_, entry)| {
                if entry.account == account {
                    Some(entry.clone())
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        addrs.sort_by(|a, b| {
            a.account
                .cmp(&b.account)
                .then_with(|| a.index.cmp(&b.index))
        });
        addrs.into_iter().collect()
    }

    /// Dumps the address store as a JSON value.
    ///
    /// # Returns
    /// A `Result` containing the serialized JSON value of the address store
    /// or an error if serialization fails.
    pub fn dump(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(&self.store)
    }

    /// Restores the address store from a JSON value.
    ///
    /// # Parameters
    /// - `value`: The JSON value to restore the address store from.
    ///
    /// # Returns
    /// A `Result` indicating success or failure of the restoration.
    pub fn restore(&mut self, value: serde_json::Value) -> Result<(), serde_json::Error> {
        self.store = serde_json::from_value(value)?;
        Ok(())
    }

    pub fn contains_spk(&self, spk: &ScriptBuf) -> bool {
        self.store.contains_key(spk)
    }

    /// Snapshot of every entry currently in the store. Cloned, so
    /// callers don't hold a borrow on the underlying map.
    pub fn entries(&self) -> Vec<AddressEntry> {
        self.store.values().cloned().collect()
    }

    pub fn get_generated_addresses(
        &self,
    ) -> (
        Vec<AddressEntry>, /* receive */
        Vec<AddressEntry>, /* change */
    ) {
        let mut recv = self
            .store
            .iter()
            .filter_map(|(_, entry)| {
                (entry.account == KeyChain::Receive && entry.index <= self.recv_generated_tip)
                    .then_some(entry)
            })
            .cloned()
            .collect::<Vec<_>>();
        recv.sort_by(|a, b| a.index.cmp(&b.index));
        let mut change = self
            .store
            .iter()
            .filter_map(|(_, entry)| {
                (entry.account == KeyChain::Change && entry.index <= self.change_generated_tip)
                    .then_some(entry)
            })
            .cloned()
            .collect::<Vec<_>>();
        change.sort_by(|a, b| a.index.cmp(&b.index));
        (recv, change)
    }
}

/// Represents an entry in the address store.
///
/// The `AddressEntry` contains information about a specific address, including its
/// status, account type, and index.
///
/// # Fields
/// - `status`: The status of the address (used, unused, etc.).
/// - `address`: The Bitcoin address associated with this entry.
/// - `account`: The account type (receiving or change).
/// - `index`: The index of the address in the generation sequence.
/// - `funding_txids`: txids of transactions that paid INTO this
///   address. Derived from the live coin map by
///   [`crate::coin_store::CoinStore::generate`]; rebuilt on every
///   generate call rather than stored independently.
/// - `spending_txids`: txids of transactions that SPENT outputs
///   paid to this address (i.e. an output at this spk appeared as
///   a `previous_output` of one of the tx's inputs). Same provenance
///   as `funding_txids`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressEntry {
    pub status: AddressStatus,
    pub address: bitcoin::Address<NetworkUnchecked>,
    pub account: KeyChain,
    pub index: u32,
    #[serde(default)]
    pub funding_txids: BTreeSet<Txid>,
    #[serde(default)]
    pub spending_txids: BTreeSet<Txid>,
}

impl AddressEntry {
    fn unused(address: bitcoin::Address<NetworkUnchecked>, keychain: KeyChain, index: u32) -> Self {
        Self {
            status: AddressStatus::NotUsed,
            address,
            account: keychain,
            index,
            funding_txids: BTreeSet::new(),
            spending_txids: BTreeSet::new(),
        }
    }

    /// Returns the script public key of the address.
    ///
    /// # Returns
    /// The script public key associated with this entry.
    pub fn script(&self) -> ScriptBuf {
        self.address.clone().assume_checked().script_pubkey()
    }
    /// Sets the status of the address entry.
    ///
    /// # Parameters
    /// - `status`: The new status to set for this entry.
    ///
    /// # Note
    /// The status is based on the Electrum protocol.
    /// https://electrumx.readthedocs.io/en/latest/protocol-basics.html#status
    pub fn set_status(&mut self, status: AddressStatus) {
        self.status = status;
    }
    /// Returns the status of the address entry.
    ///
    /// # Returns
    /// The current status of this entry.
    pub fn status(&self) -> AddressStatus {
        self.status
    }
    /// Replace the set of funding txids (txs that paid into this
    /// address). Called from [`crate::coin_store::CoinStore::generate`]
    /// after rebuilding the in-memory coin map.
    pub fn set_funding_txids(&mut self, txids: BTreeSet<Txid>) {
        self.funding_txids = txids;
    }
    /// Returns the set of funding txids for this address.
    pub fn funding_txids(&self) -> &BTreeSet<Txid> {
        &self.funding_txids
    }
    /// Replace the set of spending txids (txs that consumed an
    /// output paid to this address). Called from
    /// [`crate::coin_store::CoinStore::generate`] alongside
    /// [`Self::set_funding_txids`].
    pub fn set_spending_txids(&mut self, txids: BTreeSet<Txid>) {
        self.spending_txids = txids;
    }
    /// Returns the set of spending txids for this address.
    pub fn spending_txids(&self) -> &BTreeSet<Txid> {
        &self.spending_txids
    }
    /// Returns the string representation of the address.
    ///
    /// # Returns
    /// The address as a string.
    pub fn value(&self) -> String {
        self.address.clone().assume_checked().to_string()
    }
    /// Returns the account type of the address entry.
    ///
    /// # Returns
    /// The account type (receiving or change) of this entry.
    pub fn account(&self) -> KeyChain {
        self.account
    }
    /// Returns the account type as a u32 value.
    ///
    /// # Returns
    /// `0` for receiving and `1` for change accounts.
    pub fn account_u32(&self) -> u32 {
        match self.account {
            KeyChain::Receive => 0,
            KeyChain::Change => 1,
            KeyChain::Custom(c) => c,
        }
    }
    /// Returns the index of the address entry.
    ///
    /// # Returns
    /// The derivation index of this address.
    pub fn index(&self) -> u32 {
        self.index
    }
    /// Returns the Bitcoin address associated with this entry.
    ///
    /// # Returns
    /// The Bitcoin address of this entry.
    pub fn address(&self) -> bitcoin::Address<NetworkUnchecked> {
        self.address.clone()
    }

    /// Clones the address entry and returns it as a boxed instance.
    ///
    /// # Returns
    /// A `Box<Self>` containing the cloned address entry.
    pub fn clone_boxed(&self) -> Box<Self> {
        Box::new(self.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bwk_descriptor::{derivator::SpkDerivator, descriptor::tr_path};
    use bwk_sign::hot_signer::HotSigner;
    use bwk_tx::recipient::{
        ChangeRecipientProvider, FinalizationContext, PsbtOutputInfo, RecipientProvider,
    };
    use miniscript::bitcoin::{bip32::ChildNumber, Network};

    #[cfg(feature = "hashcover")]
    use crate::test_hashcover::{derivator, mr_descriptor, mr_descriptor_on, Keyring};

    fn test_derivator() -> SpkDerivator {
        let nw = Network::Regtest;
        let signer = HotSigner::new(nw).unwrap();
        let path = tr_path(nw, ChildNumber::from_hardened_idx(0).unwrap()).unwrap();
        let xpub = signer.xpub(&path);
        SpkDerivator::new_tr(xpub, nw).unwrap()
    }

    #[test]
    fn change_recipient_provider_tracks_correct_index() {
        let (tx, _rx) = mpsc::channel();
        let network = Network::Regtest;
        let derivator = test_derivator();
        let descriptor = derivator.descriptor();

        // Create AddressStore with change_generated_tip = 5
        let store = AddressStore::new(
            derivator, tx, 0,  // recv_tip
            5,  // change_tip - start at index 5
            20, // look_ahead
        );
        let store = Arc::new(Mutex::new(store));

        let tip_updater = ChangeTipUpdater::new(store);
        let mut provider =
            ChangeRecipientProvider::new_with_updater(tip_updater, descriptor, network);

        // Create a dummy finalization context
        let ctx = FinalizationContext {
            inputs: &[],
            network,
        };

        // Call create_script - this should use index 6 (5 + 1)
        provider.create_script(&ctx).unwrap();

        // Verify psbt_output_info returns the correct index
        let info = provider.psbt_output_info();
        match info {
            PsbtOutputInfo::Bip32 { origin, .. } => {
                assert_eq!(origin.0, KeyChain::Change);
                assert_eq!(origin.1, 6, "Expected change index 6, got {}", origin.1);
            }
            _ => panic!("Expected PsbtOutputInfo::Bip32"),
        }

        // Call create_script again - should use index 7
        provider.create_script(&ctx).unwrap();
        let info2 = provider.psbt_output_info();
        match info2 {
            PsbtOutputInfo::Bip32 { origin, .. } => {
                assert_eq!(origin.1, 7, "Expected change index 7, got {}", origin.1);
            }
            _ => panic!("Expected PsbtOutputInfo::Bip32"),
        }
    }

    #[test]
    fn get_generated_addresses_returns_freshly_generated_receive() {
        // Regression test for the receive bound bug: the RECEIVE filter must
        // compare against recv_generated_tip, not change_generated_tip. With
        // recv tip bumped (here index 1) while change tip stays at 0, the
        // newly-generated receive address must still be returned.
        let (tx, _rx) = mpsc::channel();
        let derivator = test_derivator();

        let mut store = AddressStore::new(
            derivator, tx, 0,  // recv_tip
            0,  // change_tip stays at 0
            20, // look_ahead
        );

        // Generate a fresh receive address; this bumps recv_generated_tip to 1
        // and leaves change_generated_tip at 0.
        let addr = store.new_recv_addr().unwrap();
        let spk = addr.script_pubkey();

        let (recv, _change) = store.get_generated_addresses();
        assert!(
            recv.iter().any(|e| e.address().assume_checked().script_pubkey() == spk),
            "freshly generated receive address (index 1) must be returned even though change tip is 0"
        );
        // Index 1 entry must be present (it would be filtered out by the old
        // buggy `<= change_generated_tip` (0) bound).
        assert!(recv.iter().any(|e| e.index() == 1));
    }

    #[test]
    fn recv_coin_at_unknown_spk_does_not_panic() {
        // A coin reported for a script outside the watch window must extend
        // the store, and a foreign script must be ignored, never panic.
        let (tx, _rx) = mpsc::channel();
        let derivator = test_derivator();

        let mut store = AddressStore::new(derivator.clone(), tx, 0, 0, 2);

        let high_index = store.change_watch_tip() + 5;
        let spk = derivator.change_at(high_index).script_pubkey();
        assert!(!store.contains_spk(&spk));
        store.recv_coin_at(&spk);
        assert!(
            store.contains_spk(&spk),
            "store must be extended to cover the reported script"
        );

        // A script we never derive must be logged and ignored: the store is not
        // extended for it and neither watch tip moves.
        let foreign = ScriptBuf::from_bytes(vec![0x00; 22]);
        assert!(!store.contains_spk(&foreign));
        let recv_tip_before = store.recv_watch_tip();
        let change_tip_before = store.change_watch_tip();
        store.recv_coin_at(&foreign);
        assert!(
            !store.contains_spk(&foreign),
            "foreign spk must not be added to the store"
        );
        assert_eq!(
            store.recv_watch_tip(),
            recv_tip_before,
            "watch tip must not move for a foreign spk"
        );
        assert_eq!(store.change_watch_tip(), change_tip_before);
    }

    /// An mr() address store over `keyring`, tips at 0 and a look-ahead of 3.
    #[cfg(feature = "hashcover")]
    fn mr_store(keyring: &Arc<Keyring>) -> AddressStore {
        let (tx, _rx) = mpsc::channel();
        AddressStore::new(derivator(mr_descriptor(), keyring), tx, 0, 0, 3)
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_watch_window_ends_before_the_first_missing_key() {
        let keyring = Arc::new(Keyring::default());
        keyring.issue(0, 0..=2);
        keyring.issue(1, 0..=1);
        let mut store = mr_store(&keyring);
        assert_eq!(store.recv_watch_tip(), 3);
        assert_eq!(store.change_watch_tip(), 2);
        let (recv, change) = (store.get(KeyChain::Receive), store.get(KeyChain::Change));
        assert_eq!(recv.iter().map(|e| e.index).collect::<Vec<_>>(), [0, 1, 2]);
        assert_eq!(change.iter().map(|e| e.index).collect::<Vec<_>>(), [0, 1]);
        assert!(keyring.wanted.lock().unwrap().is_empty());

        store.refresh();
        assert_eq!(*keyring.wanted.lock().unwrap(), [(0, 3, 4), (1, 2, 4)]);

        keyring.issue(0, 3..=4);
        store.refresh();
        assert_eq!(store.recv_watch_tip(), 4);
        assert_eq!(keyring.wanted.lock().unwrap()[2], (0, 5, 4));
    }

    /// The scan asks for keys by multipath position, and derives each address on the
    /// SHRINCS key's step at that position.
    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_watch_window_on_steps_apart_from_positions() {
        let keyring = Arc::new(Keyring::default());
        keyring.issue(2, 0..=2);
        keyring.issue(3, 0..=1);
        let (tx, _rx) = mpsc::channel();
        let mr = derivator(mr_descriptor_on("<2;3>"), &keyring);
        let mut store = AddressStore::new(mr, tx, 0, 0, 3);
        assert_eq!(store.recv_watch_tip(), 3);
        assert_eq!(store.change_watch_tip(), 2);

        store.refresh();
        assert_eq!(*keyring.wanted.lock().unwrap(), [(0, 3, 4), (1, 2, 4)]);
        store.new_recv_addr().unwrap();
        store.new_change_addr().unwrap();
        assert!(matches!(
            store.new_change_addr(),
            Err(Error::ShrincsKeysMissing {
                keychain: KeyChain::Change,
                index: 2
            })
        ));
        keyring.issue(3, 2..=2);
        store.new_change_addr().unwrap();
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_address_reveal_waits_for_its_keys() {
        let keyring = Arc::new(Keyring::default());
        keyring.issue(0, 0..=1);
        let mut store = mr_store(&keyring);
        let address = store.new_recv_addr().unwrap();
        assert_eq!(
            address.script_pubkey().witness_version().unwrap().to_num(),
            2
        );
        assert_eq!(store.recv_tip(), 1);

        assert!(matches!(
            store.new_recv_addr(),
            Err(Error::ShrincsKeysMissing {
                keychain: KeyChain::Receive,
                index: 2
            })
        ));
        assert_eq!(store.recv_tip(), 1);
        assert!(matches!(
            store.new_change_addr(),
            Err(Error::ShrincsKeysMissing {
                keychain: KeyChain::Change,
                index: 1
            })
        ));

        // A key issued past a missing one does not reveal its address.
        keyring.issue(0, 3..=3);
        assert!(store.new_recv_addr().is_err());
        keyring.issue(0, 2..=2);
        store.new_recv_addr().unwrap();
        assert_eq!(store.recv_tip(), 2);
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_change_index_waits_for_its_keys() {
        let keyring = Arc::new(Keyring::default());
        keyring.issue(1, 0..=1);
        let store = Arc::new(Mutex::new(mr_store(&keyring)));
        let mut tip = ChangeTipUpdater::new(store.clone());
        assert_eq!(tip.next_index(), Ok(1));
        assert_eq!(
            tip.next_index(),
            Err(ChangeTipError::ShrincsKeysMissing { index: 2 })
        );
        // The refused index was not handed out.
        keyring.issue(1, 2..=2);
        assert_eq!(tip.next_index(), Ok(2));
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_restored_addresses_extend_the_watch_window() {
        let keyring = Arc::new(Keyring::default());
        keyring.issue(0, 0..=4);
        let mr = derivator(mr_descriptor(), &keyring);
        let spk = mr.receive_at(0).unwrap().script_pubkey();
        keyring.prune(0, 0);
        let (tx, _rx) = mpsc::channel();
        let mut store = AddressStore::new(mr, tx, 0, 0, 3);
        assert_eq!(store.recv_watch_tip(), 0);
        store.restore_watched(Network::Regtest, vec![(spk.clone(), KeyChain::Receive, 0)]);
        assert!(store.contains_spk(&spk));
        assert_eq!(store.recv_watch_tip(), 4);
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_pruned_address_stays_watched() {
        let keyring = Arc::new(Keyring::default());
        keyring.issue(0, 0..=4);
        let mut store = mr_store(&keyring);
        let spk = store.get(KeyChain::Receive)[0].script();
        keyring.prune(0, 0);
        store.refresh();
        assert!(store.contains_spk(&spk));
        assert_eq!(store.recv_watch_tip(), 4);
    }

    #[test]
    #[should_panic(expected = "psbt_output_info() called before create_script()")]
    fn change_recipient_provider_panics_without_create_script() {
        let (tx, _rx) = mpsc::channel();
        let network = Network::Regtest;
        let derivator = test_derivator();
        let descriptor = derivator.descriptor();

        let store = AddressStore::new(derivator, tx, 0, 0, 20);
        let store = Arc::new(Mutex::new(store));

        let tip_updater = ChangeTipUpdater::new(store);
        let provider = ChangeRecipientProvider::new_with_updater(tip_updater, descriptor, network);

        // This should panic because create_script() was never called
        let _info = provider.psbt_output_info();
    }
}
