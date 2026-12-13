use std::{
    collections::BTreeMap,
    slice,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use bwk_descriptor::descriptor::Descriptor;

#[cfg(feature = "hashcover")]
use bwk_descriptor::derivator::ShrincsSpkDerivator;
use bwk_electrum::{
    coin_store::{ChangeTipUpdater, SpendRecorder},
    config::Endpoint,
    header_follower::HeaderFollower,
    header_store::HeaderStore,
    history::{AccountHistory, TxContribution},
    notification::{Notification, SignerNotification},
    open,
    persistence::{BackendFactory, BackendIdentity, BackendKind},
    profile::{
        DefaultBackend, OpenScanFromBackend, RamProfile, ReopenStatuses, ScanProfile, ScanStores,
    },
    reconcile::Reconciler,
    scanner::ElectrumScanner,
};
use bwk_persist::{
    backend::PersistenceBackend,
    config_store::{ConfigStore, NoopConfigStore},
    PersistError,
};
use bwk_sign::{
    hot_signer::HotSigner,
    identity::{SignerId, SignerInfo, SignerState},
    manager::{self, SigningManager},
    protocol::{RequestId, Response},
    signing_manager::HotManager,
};
#[cfg(feature = "hashcover")]
use bwk_tx::{mr::MrInputs, ShrincsKeys};
use bwk_tx::{recipient::ChangeRecipientProvider, tx_builder::TxBuilder};
use crossbeam::channel;

#[cfg(feature = "musig")]
use bwk_coin::{
    derive_descriptor, max_input_satisfaction_size, Coin, KeyChain,
    TAPROOT_KEYSPEND_SATISFACTION_WU,
};
#[cfg(feature = "musig")]
use bwk_descriptor::{
    restrict::{restrict_input_to_key_path, restrict_input_to_leaf},
    wallet::{WalletDefiniteKey, WalletDescriptorExt, WalletKey},
};
#[cfg(feature = "musig")]
use bwk_keys::{musig::MusigKey, nums};
use miniscript::{
    bitcoin::{self, secp256k1::Secp256k1, Txid},
    psbt::PsbtExt,
};
#[cfg(feature = "musig")]
use miniscript::{
    bitcoin::{
        absolute,
        bip32::Fingerprint,
        relative,
        taproot::{LeafVersion, TapLeafHash, TAPROOT_CONTROL_BASE_SIZE, TAPROOT_CONTROL_NODE_SIZE},
        OutPoint, Sequence, VarInt,
    },
    descriptor::{SinglePubKey, Tr},
    DescriptorPublicKey, Miniscript, MiniscriptKey, ScriptContext, Tap, Terminal,
};

#[cfg(feature = "hashcover")]
use bwk_keys::shrincs::bdk::BdkShrincs;
#[cfg(feature = "hashcover")]
use bwk_sign::shrincs_table::{self, ShrincsIssuance};
#[cfg(feature = "hashcover")]
use miniscript::ShrincsPublicKey;

use crate::config::Config;
#[cfg(feature = "hashcover")]
use crate::shrincs::AccountKeyring;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("a signing manager is already attached under this name")]
    ManagerAlreadyAttached,
    #[error("no signer with that id")]
    UnknownSigner,
    #[error("signer is not ready")]
    SignerNotReady,
    #[error("signing error: {0}")]
    Signing(#[from] manager::Error),
    #[error("finalize failed: {0}")]
    Finalize(String),
    #[cfg(feature = "musig")]
    #[error("musig: {0}")]
    Musig(String),
    #[cfg(feature = "musig")]
    #[error("no such spend path")]
    UnknownSpendPath,
    #[cfg(feature = "musig")]
    #[error("the key path is unspendable: the internal key is the BIP-341 NUMS point")]
    UnspendableKeyPath,
    #[cfg(feature = "musig")]
    #[error("the leaf is unspendable: every key in it is the BIP-341 NUMS point")]
    UnspendableLeaf,
    #[cfg(feature = "hashcover")]
    #[error("the account descriptor has no SHRINCS key")]
    NoShrincsKeys,
    #[cfg(feature = "hashcover")]
    #[error("SHRINCS key table: {0}")]
    ShrincsKeyTable(#[from] shrincs_table::Error),
}

/// How an input is spent: the key path or one tap leaf.
#[cfg(feature = "musig")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpendPath {
    KeyPath,
    Leaf(bitcoin::taproot::TapLeafHash),
}

/// One spend path of the account descriptor, as the leaf picker shows it.
#[cfg(feature = "musig")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendLeaf {
    pub path: SpendPath,
    /// Master fingerprints of the keys that sign it (the musig subset, or the one key).
    pub signers: Vec<bitcoin::bip32::Fingerprint>,
    /// `older()` blocks on the leaf.
    pub relative: Option<u16>,
    /// `after()` height on the leaf.
    pub absolute: Option<u32>,
    /// Every given coin's timelock on this path is met at the current tip; an
    /// `older()` path with no given coin is not spendable.
    pub spendable: bool,
    /// Witness weight of one input spent this way, control block included.
    pub satisfaction_wu: u64,
}

/// Well-known name of the hot manager an `Account` attaches at construction
/// when the config carries a mnemonic.
const HOT_MANAGER_NAME: &str = "hot";

/// One runtime-attached signing manager plus the pump thread forwarding its
/// responses into the account's notification sender.
pub struct AttachedManager {
    pub manager: Box<dyn SigningManager>,
    pub stop: Arc<AtomicBool>,
    pub pump: Option<JoinHandle<()>>,
}

/// One cached signer identity plus the name of the manager it came from, so
/// [`Account::detach_signing_manager`] can drop exactly that manager's
/// entries.
pub struct CachedSigner {
    pub manager: String,
    pub info: SignerInfo,
}

/// Replaces every cached entry owned by `manager` with `list`: a signer whose
/// state changes is dropped and re-registered rather than mutated, so a roster
/// update is a wholesale replacement, not a merge.
pub fn replace_manager_signers(
    cache: &Mutex<BTreeMap<SignerId, CachedSigner>>,
    manager: &str,
    list: Vec<SignerInfo>,
) {
    let mut cache = cache.lock().expect("poisoned");
    cache.retain(|_, entry| entry.manager != manager);
    for info in list {
        cache.insert(
            info.id.clone(),
            CachedSigner {
                manager: manager.to_string(),
                info,
            },
        );
    }
}

/// Every currently cached signer, across every attached manager. Used to
/// emit `SignerNotification::Signers` with the account-wide list rather than
/// one manager's slice.
pub fn signers_snapshot(cache: &Mutex<BTreeMap<SignerId, CachedSigner>>) -> Vec<SignerInfo> {
    cache
        .lock()
        .expect("poisoned")
        .values()
        .map(|cached| cached.info.clone())
        .collect()
}

/// Resolves `signer_id` to the name of the manager that owns it, rejecting an
/// unknown id or a signer that is not [`SignerState::Ready`] before any
/// manager is touched. Shared by [`dispatch`] and [`dispatch_mut`] so the
/// lookup exists once in the workspace, not once per account type.
pub fn resolve_manager(
    cache: &Mutex<BTreeMap<SignerId, CachedSigner>>,
    signer_id: &SignerId,
) -> Result<String, Error> {
    let cache = cache.lock().expect("poisoned");
    let entry = cache.get(signer_id).ok_or(Error::UnknownSigner)?;
    if !matches!(entry.info.state, SignerState::Ready) {
        return Err(Error::SignerNotReady);
    }
    Ok(entry.manager.clone())
}

/// Routes a `&self` [`SigningManager`] operation to the manager owning
/// `signer_id`, the id-to-manager resolution every account type shares.
pub fn dispatch<F>(
    managers: &BTreeMap<String, AttachedManager>,
    signers: &Mutex<BTreeMap<SignerId, CachedSigner>>,
    signer_id: &SignerId,
    f: F,
) -> Result<RequestId, Error>
where
    F: FnOnce(&dyn SigningManager) -> Result<RequestId, manager::Error>,
{
    let name = resolve_manager(signers, signer_id)?;
    let attached = managers.get(&name).ok_or(Error::UnknownSigner)?;
    f(attached.manager.as_ref()).map_err(Error::from)
}

/// Routes a `&mut self` [`SigningManager`] operation (`init`,
/// `register_descriptor`) to the manager owning `signer_id`. See
/// [`dispatch`].
pub fn dispatch_mut<F>(
    managers: &mut BTreeMap<String, AttachedManager>,
    signers: &Mutex<BTreeMap<SignerId, CachedSigner>>,
    signer_id: &SignerId,
    f: F,
) -> Result<RequestId, Error>
where
    F: FnOnce(&mut dyn SigningManager) -> Result<RequestId, manager::Error>,
{
    let name = resolve_manager(signers, signer_id)?;
    let attached = managers.get_mut(&name).ok_or(Error::UnknownSigner)?;
    f(attached.manager.as_mut()).map_err(Error::from)
}

/// Adapts a shared [`HotManager`] to [`SigningManager`] so it can sit in
/// [`Account::managers`] like any other attached manager.
pub struct HotManagerHandle(pub Arc<Mutex<HotManager>>);

impl SigningManager for HotManagerHandle {
    fn signers(&self) -> Vec<SignerInfo> {
        self.0.lock().expect("poisoned").signers()
    }

    fn subscribe(&mut self, sender: channel::Sender<Response>) {
        self.0.lock().expect("poisoned").subscribe(sender);
    }

    fn set_polling(&mut self, enabled: bool) {
        self.0.lock().expect("poisoned").set_polling(enabled);
    }

    fn init(&mut self, signer: &SignerId) -> Result<RequestId, manager::Error> {
        self.0.lock().expect("poisoned").init(signer)
    }

    fn info(&self, signer: &SignerId) -> Result<RequestId, manager::Error> {
        self.0.lock().expect("poisoned").info(signer)
    }

    fn get_xpub(
        &self,
        signer: &SignerId,
        path: bitcoin::bip32::DerivationPath,
        display: bool,
    ) -> Result<RequestId, manager::Error> {
        self.0
            .lock()
            .expect("poisoned")
            .get_xpub(signer, path, display)
    }

    fn is_descriptor_registered(
        &self,
        signer: &SignerId,
        descriptor: Descriptor,
    ) -> Result<RequestId, manager::Error> {
        self.0
            .lock()
            .expect("poisoned")
            .is_descriptor_registered(signer, descriptor)
    }

    fn register_descriptor(
        &mut self,
        signer: &SignerId,
        descriptor: Descriptor,
    ) -> Result<RequestId, manager::Error> {
        self.0
            .lock()
            .expect("poisoned")
            .register_descriptor(signer, descriptor)
    }

    fn sign(
        &self,
        signer: &SignerId,
        descriptor: Descriptor,
        psbt: Vec<u8>,
    ) -> Result<RequestId, manager::Error> {
        self.0
            .lock()
            .expect("poisoned")
            .sign(signer, descriptor, psbt)
    }

    fn raw(&self, signer: &SignerId, request: Vec<u8>) -> Result<RequestId, manager::Error> {
        self.0.lock().expect("poisoned").raw(signer, request)
    }
}

/// Checks a signed PSBT's bytes on receipt, returning the failure reason on
/// rejection. Installed on [`spawn_pump`] by account types that know how to
/// verify their own signed PSBTs (e.g. `bwk_sp::account::Account`'s BIP375
/// check); [`Account`] installs none.
pub type PsbtVerifier = Arc<dyn Fn(&[u8]) -> Result<(), String> + Send + Sync>;

/// Bridges an attached manager's `crossbeam` response channel onto the
/// account's `std::sync::mpsc` notification sender. Polls on a timeout so a
/// `stop` request is picked up promptly even when the manager never answers.
///
/// Also keeps `signers` current: `Response::Signers` and
/// `Response::SignersChanged` both carry a full roster for `manager_name`, so
/// either one replaces that manager's cached entries wholesale before the
/// account-wide snapshot is emitted.
///
/// `verifier`, when installed, is applied to every `Response::Signed`'s bytes:
/// `Ok` emits `PsbtVerified`, `Err` emits `PsbtVerificationFailed` and drops
/// the bytes. With no verifier the plain `PsbtUpdated` is emitted.
pub fn spawn_pump(
    manager_name: String,
    rx: channel::Receiver<Response>,
    sender: mpsc::Sender<Notification>,
    stop: Arc<AtomicBool>,
    signers: Arc<Mutex<BTreeMap<SignerId, CachedSigner>>>,
    verifier: Option<PsbtVerifier>,
) -> JoinHandle<()> {
    thread::spawn(move || loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(response) => {
                let notif = match response {
                    Response::Signers { signers: list, .. }
                    | Response::SignersChanged { signers: list } => {
                        replace_manager_signers(&signers, &manager_name, list);
                        SignerNotification::Signers(signers_snapshot(&signers))
                    }
                    Response::Initialized { request, signer } => {
                        SignerNotification::Initialized { request, signer }
                    }
                    Response::Info {
                        request,
                        signer,
                        info,
                    } => SignerNotification::Info {
                        request,
                        signer,
                        info,
                    },
                    Response::Xpub {
                        request,
                        signer,
                        xpub,
                    } => SignerNotification::Xpub {
                        request,
                        signer,
                        xpub,
                    },
                    Response::DescriptorIsRegistered {
                        request,
                        signer,
                        registered,
                    } => SignerNotification::DescriptorIsRegistered {
                        request,
                        signer,
                        registered,
                    },
                    Response::DescriptorRegistered {
                        request,
                        signer,
                        registered,
                    } => SignerNotification::DescriptorRegistered {
                        request,
                        signer,
                        registered,
                    },
                    Response::Signed {
                        request,
                        signer,
                        psbt,
                    } => match &verifier {
                        None => SignerNotification::PsbtUpdated {
                            request,
                            signer,
                            psbt,
                        },
                        Some(verify) => match verify(&psbt) {
                            Ok(()) => SignerNotification::PsbtVerified {
                                request,
                                signer,
                                psbt,
                            },
                            // Bytes are withheld: a tampered PSBT must not be routable
                            // into finalize by a consumer that missed the reason.
                            Err(reason) => SignerNotification::PsbtVerificationFailed {
                                request,
                                signer,
                                reason,
                            },
                        },
                    },
                    Response::Raw {
                        request,
                        signer,
                        payload,
                    } => SignerNotification::Raw {
                        request,
                        signer,
                        payload,
                    },
                    Response::Error {
                        request,
                        signer,
                        message,
                    } => SignerNotification::Error {
                        request,
                        signer,
                        message,
                    },
                };
                if sender.send(notif.into()).is_err() {
                    log::debug!("signer pump: consumer receiver dropped");
                }
            }
            Err(channel::RecvTimeoutError::Timeout) => {}
            Err(channel::RecvTimeoutError::Disconnected) => return,
        }
    })
}

/// Test doubles for the signing-manager machinery, exposed so other account
/// types (e.g. `bwk_sp::account::Account`) can exercise it in their own tests
/// without duplicating a stub.
#[cfg(feature = "test")]
pub mod test_support {
    use std::sync::{Arc, Mutex};

    use bwk_descriptor::descriptor::Descriptor;
    use bwk_sign::{
        identity::{SignerId, SignerInfo},
        manager::{self, SigningManager},
        protocol::{RequestId, RequestIdSource, Response},
    };
    use crossbeam::channel;
    use miniscript::bitcoin::bip32::DerivationPath;

    /// The signer, descriptor and PSBT bytes of the last `sign` call a
    /// [`StubManager`] received.
    pub type LastSign = Arc<Mutex<Option<(SignerId, Descriptor, Vec<u8>)>>>;

    /// Shared stub for signing-manager attach/detach tests.
    /// Records every call it receives and keeps the sender handed to it by
    /// `subscribe` in a shared slot, so a test can push a `Response` on it
    /// after attaching.
    pub struct StubManager {
        calls: Arc<Mutex<Vec<String>>>,
        captured_sender: Arc<Mutex<Option<channel::Sender<Response>>>>,
        requests: RequestIdSource,
        initial_signers: Vec<SignerInfo>,
        /// When set, every request method panics instead of recording and
        /// answering, so a test can assert that a non-blocking call never
        /// reaches one.
        panic_on_request: bool,
        last_sign: LastSign,
        last_register_descriptor: Arc<Mutex<Option<(SignerId, Descriptor)>>>,
    }

    impl StubManager {
        pub fn new(
            calls: Arc<Mutex<Vec<String>>>,
            captured_sender: Arc<Mutex<Option<channel::Sender<Response>>>>,
        ) -> Self {
            Self {
                calls,
                captured_sender,
                requests: RequestIdSource::new(),
                initial_signers: Vec::new(),
                panic_on_request: false,
                last_sign: Arc::new(Mutex::new(None)),
                last_register_descriptor: Arc::new(Mutex::new(None)),
            }
        }

        pub fn with_signers(mut self, signers: Vec<SignerInfo>) -> Self {
            self.initial_signers = signers;
            self
        }

        pub fn panicking(mut self) -> Self {
            self.panic_on_request = true;
            self
        }

        fn record(&self, call: &str) {
            self.calls.lock().expect("poisoned").push(call.to_string());
        }

        fn deny_request(&self, call: &str) {
            if self.panic_on_request {
                panic!("request method {call} reached on a non-blocking call");
            }
        }

        pub fn last_sign(&self) -> LastSign {
            self.last_sign.clone()
        }

        pub fn last_register_descriptor(&self) -> Arc<Mutex<Option<(SignerId, Descriptor)>>> {
            self.last_register_descriptor.clone()
        }
    }

    impl SigningManager for StubManager {
        fn signers(&self) -> Vec<SignerInfo> {
            self.record("signers");
            self.initial_signers.clone()
        }

        fn subscribe(&mut self, sender: channel::Sender<Response>) {
            self.record("subscribe");
            *self.captured_sender.lock().expect("poisoned") = Some(sender);
        }

        fn set_polling(&mut self, _enabled: bool) {
            self.record("set_polling");
        }

        fn init(&mut self, _signer: &SignerId) -> Result<RequestId, manager::Error> {
            self.deny_request("init");
            self.record("init");
            Ok(self.requests.next())
        }

        fn info(&self, _signer: &SignerId) -> Result<RequestId, manager::Error> {
            self.deny_request("info");
            self.record("info");
            Ok(self.requests.next())
        }

        fn get_xpub(
            &self,
            _signer: &SignerId,
            _path: DerivationPath,
            _display: bool,
        ) -> Result<RequestId, manager::Error> {
            self.deny_request("get_xpub");
            self.record("get_xpub");
            Ok(self.requests.next())
        }

        fn is_descriptor_registered(
            &self,
            _signer: &SignerId,
            _descriptor: Descriptor,
        ) -> Result<RequestId, manager::Error> {
            self.deny_request("is_descriptor_registered");
            self.record("is_descriptor_registered");
            Ok(self.requests.next())
        }

        fn register_descriptor(
            &mut self,
            signer: &SignerId,
            descriptor: Descriptor,
        ) -> Result<RequestId, manager::Error> {
            self.deny_request("register_descriptor");
            self.record("register_descriptor");
            *self.last_register_descriptor.lock().expect("poisoned") =
                Some((signer.clone(), descriptor));
            Ok(self.requests.next())
        }

        fn sign(
            &self,
            signer: &SignerId,
            descriptor: Descriptor,
            psbt: Vec<u8>,
        ) -> Result<RequestId, manager::Error> {
            self.deny_request("sign");
            self.record("sign");
            *self.last_sign.lock().expect("poisoned") = Some((signer.clone(), descriptor, psbt));
            Ok(self.requests.next())
        }

        fn raw(&self, _signer: &SignerId, _request: Vec<u8>) -> Result<RequestId, manager::Error> {
            self.deny_request("raw");
            self.record("raw");
            Ok(self.requests.next())
        }
    }
}

/// A descriptor wallet: one [`ElectrumScanner`] watching the descriptor, one
/// [`HeaderStore`] validating the chain, and the reconciliation between them.
///
/// The scanner records what the server reports and never reads a header. The
/// header store validates the chain and fetches inclusion proofs over its own
/// connection. This type owns both, plus the signers, and runs the pass that
/// promotes what the scanner recorded into verified state.
///
/// With [`ScannerConfig::header_scanner`](bwk_electrum::config::ScannerConfig::header_scanner)
/// off there is no header store and no reconcile pass: the scanner takes the
/// confirmations the server reports as is.
pub struct Account<P: ScanProfile = RamProfile<DefaultBackend>> {
    scanner: ElectrumScanner<P>,
    managers: BTreeMap<String, AttachedManager>,
    /// Cache of every signer reachable through `managers`, keyed by its
    /// unique [`SignerId`] (never by fingerprint: several signers can share
    /// one). Seeded from a manager's `signers()` on attach, dropped on
    /// detach, and kept current by each manager's pump thread.
    signers: Arc<Mutex<BTreeMap<SignerId, CachedSigner>>>,
    /// Wallet-level half of [`Config`]; the scanner owns the rest.
    mnemonic: Option<String>,
    sender: mpsc::Sender<Notification>,
    receiver: Option<mpsc::Receiver<Notification>>,
    /// Persistence sink for the config. [`NoopConfigStore`] by default.
    /// Consumers wire whatever shape suits them, a
    /// [`bwk_persist::config_store::FileConfigStore`] for file-backed persistence, a
    /// [`bwk_persist::config_store::CallbackConfigStore`] to bridge save/load through
    /// host-supplied closures, or any other [`ConfigStore`] impl.
    config_store: Arc<dyn ConfigStore<Config>>,
    /// The SHRINCS key table of an mr() account.
    #[cfg(feature = "hashcover")]
    keyring: Option<Arc<AccountKeyring>>,
    /// The thread issuing the SHRINCS keys of the hot signer.
    #[cfg(feature = "hashcover")]
    hot_issuer: Option<JoinHandle<()>>,
    /// `None` when the account runs without a header scanner. Declared last so
    /// its reconcile thread is joined after the scanner's: both hold the
    /// persistence backend alive, and the account directory stays locked until
    /// each of them has exited.
    header_scanner: Option<HeaderScanner<P>>,
}

/// The validated header chain an account promotes its scan against, and the
/// pass doing it.
struct HeaderScanner<P: ScanProfile> {
    /// This account's own chain or one shared across accounts. The reconcile
    /// thread reads it on every chain-tip advance and fetches its merkle
    /// proofs through it.
    headers: HeaderFollower<P>,
    reconciler: Reconciler<P>,
}

impl<P: OpenScanFromBackend> HeaderScanner<P> {
    /// Follow `target` and run the reconcile pass. A store already running
    /// against `target` (the usual case at open) is left alone.
    fn start(&mut self, target: Endpoint) {
        self.headers
            .follow(Some(target), slice::from_ref(&self.reconciler));
        self.reconciler.start();
    }

    /// Idle the header store, when this account owns it, and the reconcile
    /// pass.
    fn stop(&mut self) {
        self.headers.stop();
        self.reconciler.stop();
    }

    /// Reconnect the header store to `target`, see [`HeaderFollower::reconnect`].
    fn reconnect(&mut self, target: Endpoint) {
        self.headers
            .reconnect(target, slice::from_ref(&self.reconciler));
    }
}

impl<P: ScanProfile> std::fmt::Debug for Account<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account").finish()
    }
}

impl<P: ScanProfile> Drop for Account<P> {
    fn drop(&mut self) {
        #[cfg(feature = "hashcover")]
        if let Some(keyring) = &self.keyring {
            keyring.stop_issuing();
        }
        #[cfg(feature = "hashcover")]
        if let Some(Err(e)) = self.hot_issuer.take().map(JoinHandle::join) {
            log::error!("Account::drop(): the hot SHRINCS key thread panicked: {e:?}");
        }
        let names: Vec<String> = self.managers.keys().cloned().collect();
        for name in names {
            self.detach_signing_manager(&name);
        }
    }
}

fn default_config_store() -> Arc<dyn ConfigStore<Config>> {
    Arc::new(NoopConfigStore::<Config>::default())
}

// Generic constructors over any profile that knows how to open its
// store bundle from a single `Arc<dyn PersistenceBackend>`.
impl<P: OpenScanFromBackend> Account<P> {
    /// Creates a new `Account` instance with the given configuration.
    ///
    /// Opens the profile's stores against whatever backend the config
    /// selects ([`JsonBackend`][bwk_persist::backend::json::JsonBackend] by default,
    /// `SqliteBackend` under `PersistenceKind::Sqlite`). Defaults to
    /// the [`RamProfile<DefaultBackend>`] storage strategy via the
    /// `Account` struct's default type parameter.
    ///
    /// Builds its own [`HeaderStore`] from `config`, unless it runs without a
    /// header scanner; use [`Account::try_new_with_header_store`] to share an
    /// existing one instead.
    ///
    /// Config persistence defaults to [`NoopConfigStore`]; use
    /// [`Account::try_with_config_store`] to wire a concrete impl
    /// ([`bwk_persist::config_store::FileConfigStore`] for file-backed,
    /// [`bwk_persist::config_store::CallbackConfigStore`] to bridge through
    /// caller-supplied closures, or any other [`ConfigStore`]).
    ///
    /// Returns [`open::Error`] if the account name is empty, the descriptor is
    /// not one the scan can derive from, the backend cannot be built (e.g. the
    /// account directory is already locked by another instance), or a stored
    /// blob fails to decode.
    pub fn try_new(config: Config) -> Result<Self, open::Error> {
        let (sender, receiver) = mpsc::channel();
        let mut account = Self::try_new_inner(config, None, sender, default_config_store())?;
        account.receiver = Some(receiver);
        Ok(account)
    }

    /// Open caller-owned wallet and header backends. `header_store` shares an
    /// existing chain instead of requesting a header backend from `factory`.
    /// Runtime config clones retain the factory; serialized metadata does not.
    pub fn try_with_backend_factory(
        mut config: Config,
        factory: Arc<dyn BackendFactory>,
        config_store: Arc<dyn ConfigStore<Config>>,
        header_store: Option<Arc<HeaderStore<P::HeaderStore>>>,
    ) -> Result<Self, open::Error> {
        config.scanner.backend_factory = Some(factory);
        let (sender, receiver) = mpsc::channel();
        let mut account = Self::try_new_inner(config, header_store, sender, config_store)?;
        account.receiver = Some(receiver);
        Ok(account)
    }

    /// Like [`Account::try_new`] but sharing an existing [`HeaderStore`]
    /// handle instead of building one. An account without a header scanner
    /// leaves it unused.
    pub fn try_new_with_header_store(
        config: Config,
        header_store: Arc<HeaderStore<P::HeaderStore>>,
    ) -> Result<Self, open::Error> {
        let (sender, receiver) = mpsc::channel();
        let mut account =
            Self::try_new_inner(config, Some(header_store), sender, default_config_store())?;
        account.receiver = Some(receiver);
        Ok(account)
    }

    /// Like [`Account::try_new`] but with an explicit config store.
    pub fn try_with_config_store(
        config: Config,
        config_store: Arc<dyn ConfigStore<Config>>,
    ) -> Result<Self, open::Error> {
        let (sender, receiver) = mpsc::channel();
        let mut account = Self::try_new_inner(config, None, sender, config_store)?;
        account.receiver = Some(receiver);
        Ok(account)
    }

    /// Like [`Account::try_new`] but with an external notification sender.
    pub fn try_new_with_sender(
        config: Config,
        sender: mpsc::Sender<Notification>,
    ) -> Result<Self, open::Error> {
        Self::try_new_inner(config, None, sender, default_config_store())
    }

    /// Like [`Account::try_new_with_sender`] but sharing an existing
    /// [`HeaderStore`] handle instead of building one: one validated chain
    /// across several accounts routed through the same notification channel.
    pub fn try_new_with_sender_and_header_store(
        config: Config,
        header_store: Arc<HeaderStore<P::HeaderStore>>,
        sender: mpsc::Sender<Notification>,
    ) -> Result<Self, open::Error> {
        Self::try_new_inner(config, Some(header_store), sender, default_config_store())
    }

    /// Infallible test helper. Not exposed to consumers: production
    /// callers use [`Account::try_new`] so a bad/locked store surfaces
    /// as an error instead of aborting.
    #[cfg(any(test, feature = "test"))]
    pub fn new(config: Config) -> Self {
        Self::try_new(config).expect("Account::new: failed to open stores")
    }

    /// Infallible test helper; see [`Account::new`].
    #[cfg(any(test, feature = "test"))]
    pub fn with_config_store(config: Config, config_store: Arc<dyn ConfigStore<Config>>) -> Self {
        Self::try_with_config_store(config, config_store)
            .expect("Account::with_config_store: failed to open stores")
    }

    /// `header_store == None` builds the account its own store, which it then
    /// owns and may idle from [`Account::stop_electrum`]. No store at all
    /// without a header scanner.
    fn try_new_inner(
        config: Config,
        header_store: Option<Arc<HeaderStore<P::HeaderStore>>>,
        sender: mpsc::Sender<Notification>,
        config_store: Arc<dyn ConfigStore<Config>>,
    ) -> Result<Self, open::Error> {
        if config.scanner.account.is_empty() {
            return Err(open::Error::EmptyAccount);
        }
        #[cfg(not(feature = "hashcover"))]
        config.scanner.validate_descriptor()?;
        #[cfg(feature = "hashcover")]
        let shrincs_derivator = shrincs_derivator(&config)?;
        let headers = match (
            config.scanner.header_scanner,
            header_store,
            &config.scanner.backend_factory,
        ) {
            (false, _, _) => None,
            (true, Some(store), _) => Some(HeaderFollower::borrowed(store, sender.clone())),
            (true, None, Some(factory)) => Some(HeaderFollower::from_factory(
                (!config.scanner.stay_offline())
                    .then(|| config.scanner.endpoint().configured().cloned())
                    .flatten(),
                factory.as_ref(),
                BackendIdentity {
                    account: config.scanner.account.clone(),
                    network: config.scanner.network,
                    kind: BackendKind::Headers,
                },
                config.scanner.header_checkpoint,
                sender.clone(),
            )?),
            (true, None, None) => Some(HeaderFollower::open(
                // An account asked to stay offline opens its store idle; the
                // first start points it at the configured endpoint.
                (!config.scanner.stay_offline())
                    .then(|| config.scanner.endpoint().configured().cloned())
                    .flatten(),
                config.scanner.network,
                config.scanner.persistence,
                config.scanner.account_dir(),
                config.scanner.header_checkpoint,
                sender.clone(),
            )?),
        };
        let backend: Arc<dyn PersistenceBackend> = config.scanner.build_backend()?;
        let reopen_backend = backend.clone();
        let reopen_statuses: ReopenStatuses<P> =
            Arc::new(move || P::open_statuses(reopen_backend.clone()));
        #[cfg(feature = "hashcover")]
        let keyring = shrincs_derivator
            .map(|derivator| {
                AccountKeyring::open(
                    config.scanner.account.clone(),
                    &derivator,
                    backend.clone(),
                    config.scanner.look_ahead + 1,
                    sender.clone(),
                )
                .map(Arc::new)
            })
            .transpose()?;
        let stores = <P as OpenScanFromBackend>::open(backend)?;
        Self::from_stores(
            config,
            headers,
            sender,
            config_store,
            stores,
            Some(reopen_statuses),
            #[cfg(feature = "hashcover")]
            keyring,
        )
    }

    fn from_stores(
        config: Config,
        headers: Option<HeaderFollower<P>>,
        sender: mpsc::Sender<Notification>,
        config_store: Arc<dyn ConfigStore<Config>>,
        stores: ScanStores<P>,
        reopen_statuses: Option<ReopenStatuses<P>>,
        #[cfg(feature = "hashcover")] keyring: Option<Arc<AccountKeyring>>,
    ) -> Result<Self, open::Error> {
        let Config {
            scanner: scanner_config,
            mnemonic,
        } = config;
        let stay_offline = scanner_config.stay_offline();
        #[cfg(not(feature = "hashcover"))]
        let mut scanner =
            ElectrumScanner::from_stores(scanner_config, sender.clone(), stores, reopen_statuses);
        #[cfg(feature = "hashcover")]
        let mut scanner = match &keyring {
            Some(keyring) => ElectrumScanner::from_stores_with_keyring(
                scanner_config,
                sender.clone(),
                stores,
                reopen_statuses,
                keyring.clone(),
            )?,
            None => ElectrumScanner::from_stores(
                scanner_config,
                sender.clone(),
                stores,
                reopen_statuses,
            ),
        };
        scanner.try_persist()?;
        let header_scanner = headers.map(|headers| {
            // Once per account, not per reconciler: a store shared by several
            // accounts would otherwise report the same event to this channel as
            // many times as it has reconcilers on it.
            headers.store().register_notifications(sender.clone());
            let reconciler = Reconciler::spawn(&scanner, headers.store().clone(), sender.clone());
            HeaderScanner {
                headers,
                reconciler,
            }
        });
        let mut account = Account {
            scanner,
            managers: BTreeMap::new(),
            signers: Arc::new(Mutex::new(BTreeMap::new())),
            mnemonic,
            sender,
            receiver: None,
            config_store,
            #[cfg(feature = "hashcover")]
            keyring,
            #[cfg(feature = "hashcover")]
            hot_issuer: None,
            header_scanner,
        };
        // A hot manager is seeded from the config mnemonic and attached like
        // any other manager; registration stays consumer-driven, so no
        // descriptor is pushed here.
        if let Some(mnemo) = account.mnemonic.clone() {
            let mut hot_manager = HotManager::new();
            let signer = HotSigner::new_from_mnemonics(account.scanner.network(), &mnemo)
                .map_err(open::Error::Mnemonic)?;
            #[cfg(feature = "hashcover")]
            account.issue_shrincs_keys(&signer);
            hot_manager.add_bip32_signer(signer);
            let hot = Arc::new(Mutex::new(hot_manager));
            if account
                .attach_signing_manager(HOT_MANAGER_NAME, Box::new(HotManagerHandle(hot)))
                .is_err()
            {
                log::error!("from_stores(): hot manager name unexpectedly already attached");
            }
        }
        // Asks the signers for the keys of the watch window even while offline.
        #[cfg(feature = "hashcover")]
        if account.keyring.is_some() {
            account.refresh_addresses();
        }
        if !stay_offline {
            account.start_electrum();
        }
        Ok(account)
    }

    /// Reconnect every Electrum connection in place, keeping the `Account` and
    /// all its channels alive. The connection state is driven by the scanner,
    /// which marks itself online once connected; with no endpoint configured
    /// nothing starts and the account stays disconnected.
    pub fn restart_electrum(&mut self) {
        self.scanner.stop();
        // The header store still holds the same dead socket, which it cannot
        // see by itself, so reconnect it too or `Verified` promotions would
        // stall. Done first, so the `start_electrum` below finds it running and
        // leaves it.
        if let (Some(target), Some(header_scanner)) = (
            self.scanner.config().endpoint().configured().cloned(),
            self.header_scanner.as_mut(),
        ) {
            header_scanner.reconnect(target);
        }
        self.start_electrum();
    }
}

impl<P: ScanProfile> Account<P> {
    /// Flush wallet data and metadata, returning the first failure. This is not
    /// a shutdown operation; stop workers before using it as a durability check.
    pub fn try_persist(&mut self) -> Result<(), PersistError> {
        self.scanner.try_persist()?;
        if let Some(headers) = &self.header_scanner {
            headers.headers.store().try_persist()?;
        }
        self.config_store.save(&self.get_config().for_persistence())
    }

    /// Push the current config to the configured [`ConfigStore`].
    ///
    /// Under [`bwk_persist::PersistenceKind::Sqlite`] the saved view has
    /// signer material stripped via [`Config::for_persistence`].
    fn persist_config(&self) {
        let cfg = self.get_config().for_persistence();
        if let Err(e) = self.config_store.save(&cfg) {
            log::warn!("config save failed: {e}");
        }
    }
}

// Non (b)locking API
impl<P: ScanProfile> Account<P> {
    /// The scanner this account watches its descriptor with.
    pub fn scanner(&self) -> &ElectrumScanner<P> {
        &self.scanner
    }

    /// Mutable counterpart of [`Account::scanner`], for the scanner calls that
    /// take `&mut self` (address generation, endpoint changes).
    pub fn scanner_mut(&mut self) -> &mut ElectrumScanner<P> {
        &mut self.scanner
    }

    pub fn receiver(&mut self) -> Option<mpsc::Receiver<Notification>> {
        self.receiver.take()
    }

    /// Returns the configuration of the account: the scanner's own config plus
    /// the wallet-level settings this type owns.
    pub fn get_config(&self) -> Config {
        Config {
            scanner: self.scanner.config().clone(),
            mnemonic: self.mnemonic.clone(),
        }
    }

    /// Attaches a runtime signing manager under `name`. Non-blocking: this
    /// only subscribes to the manager's response channel and spawns its pump
    /// thread, it never registers a descriptor, requests an xpub, or polls
    /// for devices.
    ///
    /// Refuses a duplicate `name` rather than replacing the existing
    /// manager.
    pub fn attach_signing_manager(
        &mut self,
        name: &str,
        mut manager: Box<dyn SigningManager>,
    ) -> Result<(), Error> {
        if self.managers.contains_key(name) {
            return Err(Error::ManagerAlreadyAttached);
        }
        let (tx, rx) = channel::unbounded();
        manager.subscribe(tx);
        let stop = Arc::new(AtomicBool::new(false));
        let pump = spawn_pump(
            name.to_string(),
            rx,
            self.sender.clone(),
            stop.clone(),
            self.signers.clone(),
            None,
        );
        // A synchronous read of what the manager already knows, not a
        // request, so it does not violate the non-blocking rule.
        let initial = manager.signers();
        replace_manager_signers(&self.signers, name, initial);
        self.managers.insert(
            name.to_string(),
            AttachedManager {
                manager,
                stop,
                pump: Some(pump),
            },
        );
        let _ = self.sender.send(
            SignerNotification::ManagerAttached {
                manager: name.to_string(),
            }
            .into(),
        );
        let _ = self
            .sender
            .send(SignerNotification::Signers(signers_snapshot(&self.signers)).into());
        Ok(())
    }

    /// Detaches the manager registered under `name`, stopping its pump
    /// thread and dropping its signers from the cache. Returns whether a
    /// manager was actually removed.
    pub fn detach_signing_manager(&mut self, name: &str) -> bool {
        let Some(mut attached) = self.managers.remove(name) else {
            return false;
        };
        attached.stop.store(true, Ordering::Relaxed);
        drop(attached.manager);
        if let Some(pump) = attached.pump.take() {
            let _ = pump.join();
        }
        self.signers
            .lock()
            .expect("poisoned")
            .retain(|_, entry| entry.manager != name);
        let _ = self.sender.send(
            SignerNotification::ManagerDetached {
                manager: name.to_string(),
            }
            .into(),
        );
        let _ = self
            .sender
            .send(SignerNotification::Signers(signers_snapshot(&self.signers)).into());
        true
    }

    /// Names of every currently attached signing manager.
    pub fn signing_manager_names(&self) -> Vec<String> {
        self.managers.keys().cloned().collect()
    }

    /// Every signer reachable through an attached manager, from the local
    /// cache. Keyed by unique id, never by fingerprint: two signers sharing a
    /// fingerprint both appear. Synchronous and never touches a device.
    pub fn signers(&self) -> Vec<SignerInfo> {
        self.signers
            .lock()
            .expect("poisoned")
            .values()
            .map(|cached| cached.info.clone())
            .collect()
    }

    /// The cached identity of one signer, if it is currently known.
    pub fn signer(&self, id: &SignerId) -> Option<SignerInfo> {
        self.signers
            .lock()
            .expect("poisoned")
            .get(id)
            .map(|cached| cached.info.clone())
    }

    /// Re-reads `signers()` from every attached manager and refreshes the
    /// cache. Synchronous and cheap: it only reads what each manager already
    /// holds, it never sends a request to a device.
    pub fn refresh_signers(&self) {
        for (name, attached) in self.managers.iter() {
            let list = attached.manager.signers();
            replace_manager_signers(&self.signers, name, list);
        }
    }

    /// Turns device discovery on and off on every attached manager, mirroring
    /// silent's `Host::requestSignerPolling`.
    pub fn set_signer_polling(&mut self, enabled: bool) {
        for attached in self.managers.values_mut() {
            attached.manager.set_polling(enabled);
        }
    }

    /// Routes a `&self` [`SigningManager`] operation to the manager owning
    /// `signer_id`, through the free [`dispatch`].
    fn dispatch<F>(&self, signer_id: &SignerId, f: F) -> Result<RequestId, Error>
    where
        F: FnOnce(&dyn SigningManager) -> Result<RequestId, manager::Error>,
    {
        dispatch(&self.managers, &self.signers, signer_id, f)
    }

    /// Routes a `&mut self` [`SigningManager`] operation (`init`,
    /// `register_descriptor`) to the manager owning `signer_id`, through the
    /// free [`dispatch_mut`].
    fn dispatch_mut<F>(&mut self, signer_id: &SignerId, f: F) -> Result<RequestId, Error>
    where
        F: FnOnce(&mut dyn SigningManager) -> Result<RequestId, manager::Error>,
    {
        dispatch_mut(&mut self.managers, &self.signers, signer_id, f)
    }

    /// Initializes the signer, e.g. an unlock or pairing handshake. Returns
    /// immediately; the result arrives later as a notification.
    pub fn init_signer(&mut self, signer_id: &SignerId) -> Result<RequestId, Error> {
        self.dispatch_mut(signer_id, |manager| manager.init(signer_id))
    }

    /// Requests the signer's info payload. Returns immediately; the result
    /// arrives later as a notification.
    pub fn signer_info(&self, signer_id: &SignerId) -> Result<RequestId, Error> {
        self.dispatch(signer_id, |manager| manager.info(signer_id))
    }

    /// Requests an xpub at `path` from the signer. Returns immediately; the
    /// result arrives later as a notification.
    pub fn signer_xpub(
        &self,
        signer_id: &SignerId,
        path: bitcoin::bip32::DerivationPath,
        display: bool,
    ) -> Result<RequestId, Error> {
        self.dispatch(signer_id, |manager| {
            manager.get_xpub(signer_id, path, display)
        })
    }

    /// Asks the signer whether `descriptor` is already registered. Returns
    /// immediately; the result arrives later as a notification.
    pub fn is_descriptor_registered(
        &self,
        signer_id: &SignerId,
        descriptor: Descriptor,
    ) -> Result<RequestId, Error> {
        self.dispatch(signer_id, |manager| {
            manager.is_descriptor_registered(signer_id, descriptor)
        })
    }

    /// Registers `descriptor` with the signer. Consumer-driven: nothing in
    /// `bwk` calls this on the consumer's behalf. Returns immediately; the
    /// result arrives later as a notification.
    pub fn register_descriptor(
        &mut self,
        signer_id: &SignerId,
        descriptor: Descriptor,
    ) -> Result<RequestId, Error> {
        self.dispatch_mut(signer_id, |manager| {
            manager.register_descriptor(signer_id, descriptor)
        })
    }

    /// Asks the signer to sign `psbt` against `descriptor`. Non-blocking: the
    /// bytes cross untouched, never parsed, never stored, and the result
    /// arrives later as a notification.
    pub fn sign(
        &self,
        signer_id: &SignerId,
        descriptor: Descriptor,
        psbt: Vec<u8>,
    ) -> Result<RequestId, Error> {
        self.dispatch(signer_id, |manager| {
            manager.sign(signer_id, descriptor, psbt)
        })
    }

    /// Sends an opaque, manager-defined request to the signer. Returns
    /// immediately; the result arrives later as a notification.
    pub fn signer_raw(&self, signer_id: &SignerId, request: Vec<u8>) -> Result<RequestId, Error> {
        self.dispatch(signer_id, |manager| manager.raw(signer_id, request))
    }
}

// Locking API
impl<P: ScanProfile> Account<P> {
    /// The builder of a transaction spending the account's coins, its change sent back
    /// to the account. The mr() inputs and change of an mr() account derive through its
    /// SHRINCS key table, its inputs weighed and filled for their cheapest leaf by
    /// default, see [`TxBuilder::mr_inputs`].
    pub fn tx_builder(&self) -> TxBuilder {
        let tip_updater = ChangeTipUpdater::new(self.scanner.coin_store().clone());
        let change_provider = ChangeRecipientProvider::new_with_updater(
            tip_updater,
            self.scanner.descriptor(),
            self.scanner.network(),
        );
        let coin_source = Box::new(self.scanner.coin_source());
        #[cfg(feature = "hashcover")]
        if let Some(keys) = self.shrincs_keys() {
            let change_provider = Box::new(change_provider.shrincs_keys(keys.clone()));
            return TxBuilder::new(change_provider)
                .coin_source(coin_source)
                .mr_inputs(MrInputs::new(keys));
        }
        TxBuilder::new(Box::new(change_provider)).coin_source(coin_source)
    }

    pub fn spend_recorder(&self) -> SpendRecorder<P> {
        SpendRecorder::new(self.scanner.coin_store().clone())
    }
}

// SHRINCS keys of an mr() account
#[cfg(feature = "hashcover")]
impl<P: ScanProfile> Account<P> {
    /// The SHRINCS keys the signers are asked for, the requests of the last
    /// [`Notification::ShrincsKeysNeeded`]: an mr() address is watched and revealed
    /// only once every signer issued its keys. Empty for an account without SHRINCS
    /// keys.
    pub fn shrincs_issuances(&self) -> Vec<ShrincsIssuance> {
        self.keyring
            .as_ref()
            .map(|keyring| keyring.issuances())
            .unwrap_or_default()
    }

    /// Merges the keys a signer issued for `issuance` into the key table, entry `j` the
    /// key of child `start + j`, then watches the addresses they complete. A prefix of
    /// the range is merged, and the rest asked again. Refused, the table unchanged, when
    /// the issuance is not one of the descriptor's, there is no key or more than it asks,
    /// or a key already held comes back different.
    pub fn accept_shrincs_keys(
        &self,
        issuance: &ShrincsIssuance,
        keys: &[ShrincsPublicKey],
    ) -> Result<(), Error> {
        self.keyring
            .as_ref()
            .ok_or(Error::NoShrincsKeys)?
            .accept(issuance, keys)?;
        self.refresh_addresses();
        Ok(())
    }

    /// Issues the SHRINCS keys of the hot `signer` when the account has a key table.
    fn issue_shrincs_keys(&mut self, signer: &HotSigner) {
        if let Some(keyring) = &self.keyring {
            let address_store = self
                .scanner
                .coin_store()
                .lock()
                .expect("poisoned")
                .address_store();
            self.hot_issuer = Some(keyring.issue_hot_keys(signer.clone(), address_store));
        }
    }

    /// The SHRINCS key table of an mr() account, which its mr() coins and change derive
    /// through.
    pub fn shrincs_keys(&self) -> Option<ShrincsKeys> {
        self.keyring.clone().map(|keyring| keyring as ShrincsKeys)
    }

    /// Derives the addresses the key table gained, see
    /// [`AddressStore::refresh`](bwk_electrum::address_store::AddressStore::refresh).
    fn refresh_addresses(&self) {
        let address_store = self
            .scanner
            .coin_store()
            .lock()
            .expect("poisoned")
            .address_store();
        address_store.lock().expect("poisoned").refresh();
    }
}

// Spend paths, MuSig2 status and finalize
impl<P: ScanProfile> Account<P> {
    /// Complete transaction-independent alternatives for one coin. Maturity is
    /// evaluated separately with an explicit chain snapshot, never device state.
    #[cfg(feature = "musig")]
    pub fn spend_variants(
        &self,
        outpoint: &OutPoint,
    ) -> Result<bwk_descriptor::spend::SpendVariants, Error> {
        let (_, (keychain, index)) = self
            .bip32_coin(outpoint)
            .ok_or_else(|| Error::Musig(format!("unknown coin {outpoint}")))?;
        let keychain = match keychain {
            KeyChain::Receive => 0,
            KeyChain::Change => 1,
            KeyChain::Custom(_) => return Err(Error::Musig("unsupported keychain".into())),
        };
        let descriptor = self.scanner.descriptor();
        #[cfg(feature = "hashcover")]
        if let Some(keyring) = &self.keyring {
            return bwk_descriptor::spend::spend_variants_with(
                &descriptor,
                keychain,
                index,
                keyring.as_ref(),
            )
            .map_err(to_musig);
        }
        bwk_descriptor::spend::spend_variants(&descriptor, keychain, index).map_err(to_musig)
    }

    /// Every spend path of the descriptor, key path first then leaves in DFS order,
    /// `spendable` evaluated for `outpoints` against the current tip.
    ///
    /// The coins are the scanner's and the tip its validated header chain's, through
    /// [`Account::spend_leaves_for`].
    #[cfg(feature = "musig")]
    pub fn spend_leaves(&self, outpoints: &[OutPoint]) -> Result<Vec<SpendLeaf>, Error> {
        let coins = outpoints
            .iter()
            .map(|outpoint| {
                self.scanner
                    .get_coin(outpoint)
                    .ok_or_else(|| Error::Musig(format!("unknown coin {outpoint}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        // Without a header scanner there is no validated tip: a timelocked leaf is
        // then reported unspendable.
        let tip = self
            .header_scanner
            .as_ref()
            .and_then(|header_scanner| header_scanner.headers.store().tip());
        self.spend_leaves_for(&coins, tip)
    }

    /// Every spend path of the descriptor, key path first then leaves in DFS order,
    /// `spendable` evaluated for `coins` against `tip`: coins of this account's
    /// descriptor the caller tracks itself, e.g. from another blockchain source than
    /// the scanner. Only their derivation and height are read. A `tip` of `None`
    /// reports every timelocked leaf unspendable.
    ///
    /// A tr() whose internal key is the BIP-341 NUMS point has no key path: it is
    /// left out rather than listed as not spendable, as no signer can ever spend it.
    /// An mr() has none either.
    /// So is a leaf whose keys are all that point, like bwk-bup's padding leaf.
    ///
    /// A leaf hash depends on the derivation index, so each leaf's hash is computed
    /// at the derivation of the first coin (receive index 0 when `coins` is empty);
    /// [`Account::restrict_spend_path_for`] resolves it by its position.
    ///
    /// A silent payment coin is an error.
    #[cfg(feature = "musig")]
    pub fn spend_leaves_for(
        &self,
        coins: &[Coin],
        tip: Option<u32>,
    ) -> Result<Vec<SpendLeaf>, Error> {
        let descriptor = self.scanner.descriptor();
        let coin_paths = coins
            .iter()
            .map(|coin| {
                coin.coin_path().ok_or_else(|| {
                    Error::Musig(format!("{} is not a descriptor coin", coin.outpoint))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let heights: Vec<Option<u64>> = coins.iter().map(|coin| coin.height).collect();
        let (keychain, index) = coin_paths
            .first()
            .copied()
            .unwrap_or((KeyChain::Receive, 0));
        #[cfg(feature = "hashcover")]
        if let miniscript::Descriptor::Mr(template) = &descriptor {
            return self.mr_spend_leaves(template, keychain, index, &heights, tip);
        }
        let miniscript::Descriptor::Tr(template) = &descriptor else {
            return Ok(vec![SpendLeaf {
                path: SpendPath::KeyPath,
                signers: descriptor
                    .plain_keys()
                    .iter()
                    .map(DescriptorPublicKey::master_fingerprint)
                    .collect(),
                relative: None,
                absolute: None,
                spendable: true,
                satisfaction_wu: max_input_satisfaction_size(&descriptor) as u64,
            }]);
        };
        let miniscript::Descriptor::Tr(definite) =
            derive_descriptor(&descriptor, keychain, index).map_err(to_musig)?
        else {
            return Err(Error::Musig("derived descriptor is not tr()".into()));
        };
        let mut leaves = Vec::new();
        if !is_nums(template.internal_key()) {
            leaves.push(SpendLeaf {
                path: SpendPath::KeyPath,
                signers: template.internal_key().master_fingerprints(),
                relative: None,
                absolute: None,
                spendable: true,
                satisfaction_wu: TAPROOT_KEYSPEND_SATISFACTION_WU,
            });
        }
        for ((_, template_ms), (depth, definite_ms)) in
            template.iter_scripts().zip(definite.iter_scripts())
        {
            if is_unspendable_leaf(template_ms) {
                continue;
            }
            let locks = LeafLocks::of(template_ms);
            leaves.push(SpendLeaf {
                path: SpendPath::Leaf(leaf_hash(definite_ms)),
                signers: leaf_signers(template_ms),
                relative: locks.relative,
                absolute: locks.absolute,
                spendable: locks.met(tip, &heights),
                satisfaction_wu: leaf_satisfaction_wu(
                    definite_ms,
                    TAPROOT_CONTROL_BASE_SIZE,
                    depth,
                )?,
            });
        }
        Ok(leaves)
    }

    /// The leaves of an mr() descriptor, as [`Account::spend_leaves_for`] lists them: a
    /// P2MR output has no key path, its leaves derive through the SHRINCS key table.
    #[cfg(feature = "hashcover")]
    fn mr_spend_leaves(
        &self,
        template: &miniscript::descriptor::Mr<WalletKey>,
        keychain: KeyChain,
        index: u32,
        heights: &[Option<u64>],
        tip: Option<u32>,
    ) -> Result<Vec<SpendLeaf>, Error> {
        let keyring = self.keyring.as_ref().ok_or(Error::NoShrincsKeys)?;
        let miniscript::Descriptor::Mr(definite) = bwk_coin::derive_descriptor_with(
            &self.scanner.descriptor(),
            keychain,
            index,
            keyring.as_ref(),
        )
        .map_err(to_musig)?
        else {
            return Err(Error::Musig("derived descriptor is not mr()".into()));
        };
        let mut leaves = Vec::new();
        for ((_, template_ms), (depth, definite_ms)) in
            template.iter_scripts().zip(definite.iter_scripts())
        {
            if is_unspendable_leaf(template_ms) {
                continue;
            }
            let locks = LeafLocks::of(template_ms);
            leaves.push(SpendLeaf {
                path: SpendPath::Leaf(leaf_hash(definite_ms)),
                signers: leaf_signers(template_ms),
                relative: locks.relative,
                absolute: locks.absolute,
                spendable: locks.met(tip, heights),
                satisfaction_wu: leaf_satisfaction_wu(definite_ms, P2MR_CONTROL_BASE_SIZE, depth)?,
            });
        }
        Ok(leaves)
    }

    /// Keeps only `path` in every input spending a coin of the scanner, through
    /// [`Account::restrict_spend_path_for`].
    #[cfg(feature = "musig")]
    pub fn restrict_spend_path(
        &self,
        psbt: &mut bitcoin::Psbt,
        path: SpendPath,
    ) -> Result<(), Error> {
        let coins: Vec<Coin> = psbt
            .unsigned_tx
            .input
            .iter()
            .filter_map(|txin| self.scanner.get_coin(&txin.previous_output))
            .collect();
        self.restrict_spend_path_for(psbt, path, &coins)
    }

    /// Keeps only `path` in every input: drops the other leaves' `tap_scripts`, their
    /// leaf hashes in `tap_key_origins`, and the 0x1a entries of aggregates `path`
    /// does not use. Called on the prepared PSBT before round 1.
    ///
    /// Every `tap_key_origins` entry stays, with no leaf hash on the key path and
    /// for a key outside the leaf: a Coldcard skips an input whose origins do not
    /// list every key of its enrolled wallet (`bwk_descriptor::restrict`).
    ///
    /// Only inputs spending one of `coins` are touched: coins of this account's
    /// descriptor the caller tracks itself, e.g. from another blockchain source than
    /// the scanner, of which only the derivation is read. A silent payment coin is
    /// left alone.
    ///
    /// A `Leaf` hash is resolved to its depth-first position through any owned input
    /// holding it, then every owned input keeps its own leaf at that position: inputs at
    /// different indexes share one tree shape but not the leaf hashes.
    /// `Error::UnknownSpendPath` when no owned input holds it, the PSBT unchanged.
    /// `KeyPath` on a tr() whose internal key is the BIP-341 NUMS point is
    /// `Error::UnspendableKeyPath`, the PSBT unchanged. A `Leaf` whose keys are all
    /// that point is `Error::UnspendableLeaf`, the PSBT unchanged.
    ///
    /// A `Leaf` also writes its timelocks, which the signature covers: the leaf's
    /// `older()` as each owned input's sequence, its `after()` as the locktime.
    ///
    /// Signers skip the key path of a PSBT restricted to a leaf, except on a
    /// single-leaf tree: restricted to its leaf it is the unrestricted PSBT, so a
    /// holder of a plain internal key may still sign the key path.
    #[cfg(feature = "musig")]
    pub fn restrict_spend_path_for(
        &self,
        psbt: &mut bitcoin::Psbt,
        path: SpendPath,
        coins: &[Coin],
    ) -> Result<(), Error> {
        let descriptor = self.scanner.descriptor();
        if let miniscript::Descriptor::Tr(tr) = &descriptor {
            if path == SpendPath::KeyPath && is_nums(tr.internal_key()) {
                return Err(Error::UnspendableKeyPath);
            }
        }
        let mut owned: BTreeMap<usize, Tr<WalletDefiniteKey>> = BTreeMap::new();
        for (input_index, txin) in psbt.unsigned_tx.input.iter().enumerate() {
            let Some((keychain, index)) = coins
                .iter()
                .find(|coin| coin.outpoint == txin.previous_output)
                .and_then(Coin::coin_path)
            else {
                continue;
            };
            match derive_descriptor(&descriptor, keychain, index).map_err(to_musig)? {
                miniscript::Descriptor::Tr(tr) => {
                    owned.insert(input_index, tr);
                }
                _ if path == SpendPath::KeyPath => {}
                _ => return Err(Error::UnknownSpendPath),
            }
        }
        match path {
            SpendPath::KeyPath => {
                for (input_index, input) in psbt.inputs.iter_mut().enumerate() {
                    if let Some(tr) = owned.get(&input_index) {
                        restrict_input_to_key_path(input, tr);
                    }
                }
            }
            SpendPath::Leaf(hash) => {
                let position = owned
                    .values()
                    .find_map(|tr| tr.iter_scripts().position(|(_, ms)| leaf_hash(ms) == hash))
                    .ok_or(Error::UnknownSpendPath)?;
                if let miniscript::Descriptor::Tr(template) = &descriptor {
                    if template
                        .iter_scripts()
                        .nth(position)
                        .is_some_and(|(_, ms)| is_unspendable_leaf(ms))
                    {
                        return Err(Error::UnspendableLeaf);
                    }
                }
                let leaves = owned
                    .iter()
                    .map(|(input_index, tr)| {
                        tr.iter_scripts()
                            .nth(position)
                            .map(|(_, ms)| (*input_index, ms))
                            .ok_or(Error::UnknownSpendPath)
                    })
                    .collect::<Result<BTreeMap<_, _>, _>>()?;
                for (input_index, input) in psbt.inputs.iter_mut().enumerate() {
                    if let Some(ms) = leaves.get(&input_index) {
                        restrict_input_to_leaf(input, ms);
                    }
                }
                set_leaf_locks(&mut psbt.unsigned_tx, &leaves);
            }
        }
        Ok(())
    }

    /// The coin at `outpoint` and its (keychain, index), when it is a descriptor
    /// coin of this account.
    #[cfg(feature = "musig")]
    fn bip32_coin(&self, outpoint: &OutPoint) -> Option<(Coin, (KeyChain, u32))> {
        let coin = self.scanner.get_coin(outpoint)?;
        let coin_path = coin.coin_path()?;
        Some((coin, coin_path))
    }

    /// The account's descriptor (standard text through Display).
    pub fn descriptor(&self) -> Descriptor {
        self.scanner.wallet_descriptor()
    }

    /// Signing progress of `psbt` per cosigner, cosigners from the account descriptor.
    #[cfg(feature = "musig")]
    pub fn musig_status(
        &self,
        psbt: &bitcoin::Psbt,
    ) -> Result<bwk_sign::musig::MusigStatus, Error> {
        bwk_sign::musig::musig_status(psbt, &self.scanner.descriptor()).map_err(to_musig)
    }

    /// Aggregates complete partial signatures; the count aggregated.
    #[cfg(feature = "musig")]
    pub fn aggregate_musig(&self, psbt: &mut bitcoin::Psbt) -> Result<usize, Error> {
        bwk_sign::musig::aggregate_partial_sigs(psbt, &self.scanner.descriptor()).map_err(to_musig)
    }

    /// Aggregates musig partial signatures (under `musig`), finalizes the P2MR inputs
    /// (under `hashcover`), then miniscript finalize, then extracts.
    pub fn finalize(&self, psbt: &mut bitcoin::Psbt) -> Result<bitcoin::Transaction, Error> {
        #[cfg(feature = "musig")]
        self.aggregate_musig(psbt)?;
        #[cfg(feature = "hashcover")]
        bwk_sign::p2mr::finalize_p2mr_inputs(psbt, &BdkShrincs)
            .map_err(|(index, e)| Error::Finalize(format!("input {index}: {e}")))?;
        PsbtExt::finalize_mut(psbt, &Secp256k1::verification_only()).map_err(|errors| {
            let errors: Vec<String> = errors.iter().map(ToString::to_string).collect();
            Error::Finalize(errors.join("; "))
        })?;
        Ok(psbt.clone().extract_tx_unchecked_fee_rate())
    }
}

/// The derivator of a descriptor with SHRINCS keys, through a key table; `None` for
/// any other descriptor, checked as the scan derives it.
#[cfg(feature = "hashcover")]
fn shrincs_derivator(config: &Config) -> Result<Option<ShrincsSpkDerivator>, open::Error> {
    let has_shrincs_keys = config
        .scanner
        .miniscript_descriptor()
        .is_some_and(|descriptor| descriptor.iter_shrincs().next().is_some());
    if !has_shrincs_keys {
        config.scanner.validate_descriptor()?;
        return Ok(None);
    }
    config.scanner.shrincs_derivator().map(Some)
}

#[cfg(feature = "musig")]
fn to_musig<E: std::fmt::Display>(error: E) -> Error {
    Error::Musig(error.to_string())
}

/// `key` is the BIP-341 NUMS point before any derivation: a plain key or an xpub
/// whose own public key has H's x coordinate, either y parity, since taproot keys
/// are x-only. Its derived children are not H, so this is checked on the descriptor
/// template, not on a derived descriptor.
#[cfg(feature = "musig")]
fn is_nums(key: &WalletKey) -> bool {
    let MusigKey::Plain(key) = key else {
        return false;
    };
    match key {
        DescriptorPublicKey::Single(single) => match single.key {
            SinglePubKey::FullKey(key) => nums::is_nums(&key.inner),
            SinglePubKey::XOnly(key) => nums::is_nums_x_only(&key),
        },
        DescriptorPublicKey::XPub(xpub) => nums::is_nums(&xpub.xkey.public_key),
        DescriptorPublicKey::MultiXPub(xpub) => nums::is_nums(&xpub.xkey.public_key),
    }
}

/// The leaf version byte of a P2MR control block, before its merkle path.
#[cfg(feature = "hashcover")]
const P2MR_CONTROL_BASE_SIZE: usize = 1;

/// No signer can ever spend the leaf: every key of `ms` is the BIP-341 NUMS point
/// and every satisfaction needs a signature (miniscript's `s` property), so a
/// branch without a signature like `or_d(pk(NUMS),older(N))` stays spendable.
#[cfg(feature = "musig")]
fn is_unspendable_leaf<Ctx: ScriptContext>(ms: &Miniscript<WalletKey, Ctx>) -> bool {
    let mut keys = ms.iter_pk().peekable();
    keys.peek().is_some() && keys.all(|key| is_nums(&key)) && ms.requires_sig()
}

#[cfg(feature = "musig")]
fn leaf_hash<Ctx: ScriptContext>(ms: &Miniscript<WalletDefiniteKey, Ctx>) -> TapLeafHash {
    TapLeafHash::from_script(&ms.encode(), LeafVersion::TapScript)
}

/// Fingerprints of every key of the leaf, cosigners included, in first-seen order.
#[cfg(feature = "musig")]
fn leaf_signers<Ctx: ScriptContext>(ms: &Miniscript<WalletKey, Ctx>) -> Vec<Fingerprint> {
    let mut signers = Vec::new();
    for fingerprint in ms.iter_pk().flat_map(|key| key.master_fingerprints()) {
        if !signers.contains(&fingerprint) {
            signers.push(fingerprint);
        }
    }
    signers
}

#[cfg(feature = "musig")]
fn compact_size_len(n: usize) -> usize {
    VarInt(n as u64).size()
}

/// Witness weight of spending through one leaf at `depth`, its control block
/// `control_base` bytes before the merkle path: the per-leaf term of miniscript's
/// `Tr::max_weight_to_satisfy`.
#[cfg(feature = "musig")]
fn leaf_satisfaction_wu<Ctx: ScriptContext>(
    ms: &Miniscript<WalletDefiniteKey, Ctx>,
    control_base: usize,
    depth: u8,
) -> Result<u64, Error> {
    let script_size = ms.script_size();
    let elems = ms.max_satisfaction_witness_elements().map_err(to_musig)?;
    let sat = ms.max_satisfaction_size().map_err(to_musig)?;
    let control_block = control_base + TAPROOT_CONTROL_NODE_SIZE * depth as usize;
    // +1 stack element for the control block, the script is counted in `elems`.
    let wu = compact_size_len(elems + 1) - compact_size_len(0)
        + sat
        + compact_size_len(script_size)
        + script_size
        + compact_size_len(control_block)
        + control_block;
    Ok(wu as u64)
}

/// The height-based timelocks of one leaf.
#[cfg(feature = "musig")]
#[derive(Default)]
struct LeafLocks {
    /// Largest `older()` in blocks.
    relative: Option<u16>,
    /// Largest `after()` height.
    absolute: Option<u32>,
    /// The leaf holds a time-based lock, never reported as spendable.
    time_based: bool,
    /// Largest `older()` (heights and times), the input sequence it requires.
    sequence: Option<Sequence>,
    /// Largest `after()` (heights and times), the transaction locktime it requires.
    lock_time: Option<u32>,
}

#[cfg(feature = "musig")]
impl LeafLocks {
    fn of<Pk: MiniscriptKey, Ctx: ScriptContext>(ms: &Miniscript<Pk, Ctx>) -> Self {
        let mut locks = LeafLocks::default();
        for node in ms.iter() {
            match &node.node {
                Terminal::Older(lock) => {
                    locks.sequence = locks.sequence.max(Some(Sequence::from(*lock)));
                    match relative::LockTime::from(*lock) {
                        relative::LockTime::Blocks(height) => {
                            locks.relative = locks.relative.max(Some(height.value()));
                        }
                        relative::LockTime::Time(_) => locks.time_based = true,
                    }
                }
                Terminal::After(lock) => {
                    locks.lock_time = locks.lock_time.max(Some(lock.to_consensus_u32()));
                    match absolute::LockTime::from(*lock) {
                        absolute::LockTime::Blocks(height) => {
                            locks.absolute = locks.absolute.max(Some(height.to_consensus_u32()));
                        }
                        absolute::LockTime::Seconds(_) => locks.time_based = true,
                    }
                }
                _ => {}
            }
        }
        locks
    }

    /// A transaction mined in the block after `tip` meets every lock, spending
    /// coins confirmed at `heights`: a locktime `a` tx is final at `tip + 1` when
    /// `tip >= a`, and an `older(r)` input when `tip + 1 >= height + r`.
    fn met(&self, tip: Option<u32>, heights: &[Option<u64>]) -> bool {
        if self.time_based {
            return false;
        }
        if self.relative.is_none() && self.absolute.is_none() {
            return true;
        }
        let Some(tip) = tip else {
            return false;
        };
        let next = u64::from(tip) + 1;
        let absolute = self.absolute.is_none_or(|absolute| tip >= absolute);
        // No coin to measure the delay from: an `older()` leaf is not spendable.
        let relative = self.relative.is_none_or(|relative| {
            !heights.is_empty()
                && heights
                    .iter()
                    .all(|height| height.is_some_and(|height| next >= height + u64::from(relative)))
        });
        absolute && relative
    }
}

/// Writes the timelocks of each owned input's leaf, covered by the signature, so the
/// spend can be finalized: `older()` as that input's sequence, `after()` as the
/// transaction locktime with the input's sequence kept non-final.
#[cfg(feature = "musig")]
fn set_leaf_locks(
    tx: &mut bitcoin::Transaction,
    leaves: &BTreeMap<usize, &Miniscript<WalletDefiniteKey, Tap>>,
) {
    for (input_index, ms) in leaves {
        let locks = LeafLocks::of(*ms);
        let txin = &mut tx.input[*input_index];
        if let Some(sequence) = locks.sequence {
            txin.sequence = sequence;
        }
        if let Some(lock_time) = locks.lock_time {
            if txin.sequence.is_final() {
                txin.sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;
            }
            tx.lock_time = absolute::LockTime::from_consensus(lock_time);
        }
    }
}

impl<P: ScanProfile> AccountHistory for Account<P> {
    fn tx_contributions(&self) -> BTreeMap<Txid, TxContribution> {
        self.scanner.tx_contributions()
    }
}

// Electrum specific implementation. Bound to `OpenScanFromBackend`, which pins the
// header store to the concrete backend-backed one the worker drives.
impl<P: OpenScanFromBackend> Account<P> {
    /// Sets the Electrum server URL and port for the account.
    pub fn set_electrum(&mut self, url: String, port: String) {
        if let Ok(port) = port.parse::<u16>() {
            self.scanner.set_electrum(Some(url), Some(port));
            self.persist_config();
        } else {
            self.sender
                .send(Notification::InvalidElectrumConfig)
                .expect("cannot fail");
        }
    }

    /// Start every Electrum connection this account drives: the scanner's
    /// listener and, with a header scanner, the header store's worker and
    /// merkle clients and the reconcile pass. Records that this account should come up online again on
    /// the next open.
    pub fn start_electrum(&mut self) {
        let Some(target) = self.scanner.config().endpoint().configured().cloned() else {
            // No endpoint to connect to: nothing can listen, so record staying
            // offline instead of persisting an online intent nothing honours.
            self.scanner.set_stay_offline(true);
            self.persist_config();
            return;
        };
        self.scanner.set_stay_offline(false);
        self.scanner.start();
        // A store this account owns comes back up with it.
        if let Some(header_scanner) = self.header_scanner.as_mut() {
            header_scanner.start(target);
        }
        self.persist_config();
    }

    /// Stop every Electrum connection this account drives, and record that it
    /// should stay offline on the next open. The header store is only idled
    /// when this account owns it: one shared across accounts (see
    /// [`Account::try_new_with_header_store`]) is the sharer's to stop.
    pub fn stop_electrum(&mut self) {
        self.scanner.stop();
        if let Some(header_scanner) = self.header_scanner.as_mut() {
            header_scanner.stop();
        }
        self.scanner.set_stay_offline(true);
        self.persist_config();
    }

    /// True while the scanner has no live Electrum connection. Says nothing
    /// about [`bwk_electrum::config::ScannerConfig::stay_offline`], which is
    /// the persisted intent to not connect at all.
    pub fn electrum_offline(&self) -> bool {
        !self.scanner.online()
    }

    /// The validated header chain this account's scan promotes against, `None`
    /// without a header scanner.
    pub fn header_store(&self) -> Option<&Arc<HeaderStore<P::HeaderStore>>> {
        self.header_scanner
            .as_ref()
            .map(|header_scanner| header_scanner.headers.store())
    }

    /// Sets the look-ahead value for the account.
    pub fn set_look_ahead(&mut self, look_ahead: String) {
        if let Ok(la) = look_ahead.parse::<u32>() {
            self.scanner.set_look_ahead(la);
            self.persist_config();
        } else {
            self.sender
                .send(Notification::InvalidLookAhead)
                .expect("cannot fail");
        }
    }
}

#[cfg(all(test, feature = "test"))]
mod tests {
    use super::*;
    use bip39::Mnemonic;
    use bwk_descriptor::{descriptor::ScriptType, wallet::to_wallet};
    use bwk_persist::{config_store::FileConfigStore, storage::Store, PersistenceKind};
    use bwk_sign::{hot_signer::HotSigner, identity::SignerState};
    use miniscript::{
        bitcoin::{
            bip32::{self, ChildNumber, DerivationPath},
            Network, ScriptBuf,
        },
        Descriptor, DescriptorPublicKey,
    };
    use std::{path::PathBuf, str::FromStr};
    use temp_dir::TempDir;

    use crate::{account::test_support::StubManager, config::CONFIG_FILENAME};
    #[cfg(feature = "hashcover")]
    use bwk_coin::KeyChain;
    #[cfg(feature = "hashcover")]
    use bwk_electrum::tx_store::{Inclusion, TxEntry};
    #[cfg(feature = "hashcover")]
    use miniscript::bitcoin::{hashes::Hash, BlockHash, OutPoint};

    fn persisted_offline_config(dir: &TempDir, look_ahead: u32) -> Config {
        let mnemonic = Mnemonic::generate(12).unwrap();
        let mut config = Config::new(
            Some(mnemonic.to_string()),
            "acct".to_string(),
            Network::Regtest,
            ScriptType::Segwit(ChildNumber::from_hardened_idx(0).unwrap()),
            dir.path().to_path_buf(),
            ".bwk".to_string(),
            Some(PersistenceKind::Json),
        )
        .unwrap();
        config.scanner.look_ahead = look_ahead;
        config.scanner.set_stay_offline(true);
        config
    }

    // A descriptor the scan cannot derive from (single path, no `<0;1>`) must
    // fail the open: the coin store derives from it and would otherwise panic
    // while the account is being built.
    #[test]
    fn a_descriptor_the_scan_cannot_derive_from_fails_the_open() {
        let mnemonic = Mnemonic::generate(12).unwrap();
        let signer =
            HotSigner::new_from_mnemonics(Network::Regtest, &mnemonic.to_string()).unwrap();
        let xpub = signer.xpub(&DerivationPath::from_str("m/84'/1'/0'").unwrap());
        let single_path = Descriptor::<DescriptorPublicKey>::from_str(&format!(
            "wpkh([{}/{}]{}/0/*)",
            xpub.origin.0, xpub.origin.1, xpub.xkey
        ))
        .unwrap();
        let config = Config::new(
            Some(mnemonic.to_string()),
            "acct".to_string(),
            Network::Regtest,
            ScriptType::Descriptor(Box::new(to_wallet(single_path))),
            PathBuf::default(),
            ".bwk".to_string(),
            None,
        )
        .unwrap();

        let opened: Result<Account, _> = Account::try_new(config);
        assert!(matches!(opened, Err(open::Error::Descriptor(_))));
    }

    #[test]
    fn an_invalid_mnemonic_fails_the_open() {
        let dir = TempDir::new().unwrap();
        let mut config = persisted_offline_config(&dir, 2);
        config.mnemonic = Some("not a mnemonic".to_string());
        let opened: Result<Account, _> = Account::try_new(config);
        assert!(matches!(opened, Err(open::Error::Mnemonic(_))));
    }

    // Pointed at a closed local port, an account with a header scanner fails
    // the open on its header store. Without one it opens: no header store is
    // built, so nothing connects for headers.
    #[test]
    fn an_account_without_header_scanner_starts_no_header_connection() {
        let dir = TempDir::new().unwrap();
        let mut config = persisted_offline_config(&dir, 2);
        config.scanner.set_stay_offline(false);
        config.set_electrum_url("127.0.0.1".to_string());
        config.set_electrum_port("1".to_string());

        let opened: Result<Account, _> = Account::try_new(config.clone());
        assert!(matches!(opened, Err(open::Error::HeaderStore(_))));

        config.scanner.header_scanner = false;
        let account: Account = Account::try_new(config).unwrap();
        assert!(account.header_store().is_none());
    }

    #[test]
    fn restart_restores_deep_change_tip_and_high_index_history_no_panic() {
        // Regression for the `address_store.rs "must be there"` panic on
        // wallets whose used range exceeds look_ahead. Drive the change tip
        // past look_ahead, reopen, then deliver history for a script beyond
        // the restored window.
        let dir = TempDir::new().unwrap();
        let config = persisted_offline_config(&dir, 2);
        let saved = config.clone();

        let derivator;
        {
            let mut account: Account = Account::new(config);
            for _ in 0..10 {
                account.scanner_mut().new_change_addr().unwrap();
            }
            derivator = account.scanner().derivator();
            assert!(account.scanner().change_watch_tip() >= 10);
            drop(account);
        }

        // Reopen: the tip must be restored (fix 1), not reset to 0.
        let account: Account = Account::new(saved);
        assert!(
            account.scanner().change_watch_tip() >= 10,
            "change tip must survive restart, got {}",
            account.scanner().change_watch_tip()
        );

        // History for a change script past the restored window must extend the
        // store rather than panic (fix 3).
        let beyond = account.scanner().change_watch_tip() + 5;
        let spk = derivator.change_at(beyond).unwrap().script_pubkey();
        {
            let mut store = account.scanner.coin_store().lock().expect("poisoned");
            let mut map = BTreeMap::new();
            map.insert(spk.clone(), vec![]);
            store.handle_history_response(map);
        }
        assert!(
            account.scanner().change_watch_tip() > beyond,
            "store must extend to cover the reported high-index script"
        );
        drop(account);
    }

    #[test]
    fn tip_restored_from_statuses_when_account_store_empty() {
        // The watch window must cover persisted subscriptions even when the
        // tip rows are absent (fix 2): seed statuses with a high-index change
        // script, write no tip, then open the account.
        let dir = TempDir::new().unwrap();
        let config = persisted_offline_config(&dir, 2);

        let account_dir = config.scanner.account_dir();
        {
            let backend: Arc<dyn PersistenceBackend> =
                Arc::new(bwk_persist::backend::json::JsonBackend::open(account_dir).unwrap());
            let mut statuses = bwk_persist::storage::ram::RamStore::open(
                backend,
                bwk_persist::STATUSES_STORE_KEY,
                bwk_electrum::profile::encode_status_key,
                bwk_electrum::profile::decode_status_key,
                bwk_electrum::profile::encode_status_value,
                bwk_electrum::profile::decode_status_value,
            )
            .unwrap();
            statuses
                .insert(ScriptBuf::from_bytes(vec![0x00; 22]), (None, 1, 30))
                .unwrap();
            statuses.flush().unwrap();
        }

        let account: Account = Account::new(config);
        assert!(
            account.scanner().change_watch_tip() >= 30,
            "change tip must be floored by the statuses max index, got {}",
            account.scanner().change_watch_tip()
        );
        drop(account);
    }

    #[cfg(feature = "test")]
    #[test]
    fn statuses_floor_does_not_inflate_generated_tip() {
        // The statuses store spans the whole watch window (generated tip plus
        // look-ahead), so its max index is `generated + look_ahead`. Flooring the
        // restored tip with that raw max would climb the generated tip by one
        // look-ahead on every reopen. Seed a change status at the top of the
        // window for generated tip 10 (look-ahead 2, so index 12) and assert the
        // restored watch tip is 13 (generated 10 + 2 + 1), not 15 (an inflated
        // generated tip of 12).
        let look_ahead = 2u32;
        let generated = 10u32;
        let dir = TempDir::new().unwrap();
        let config = persisted_offline_config(&dir, look_ahead);

        let account_dir = config.scanner.account_dir();
        {
            let backend: Arc<dyn PersistenceBackend> =
                Arc::new(bwk_persist::backend::json::JsonBackend::open(account_dir).unwrap());
            let mut statuses = bwk_persist::storage::ram::RamStore::open(
                backend,
                bwk_persist::STATUSES_STORE_KEY,
                bwk_electrum::profile::encode_status_key,
                bwk_electrum::profile::decode_status_key,
                bwk_electrum::profile::encode_status_value,
                bwk_electrum::profile::decode_status_value,
            )
            .unwrap();
            statuses
                .insert(
                    ScriptBuf::from_bytes(vec![0x01; 22]),
                    (None, 1, generated + look_ahead),
                )
                .unwrap();
            statuses.flush().unwrap();
        }

        let account: Account = Account::new(config);
        assert_eq!(
            account.scanner().change_watch_tip(),
            generated + look_ahead + 1,
            "generated tip must not be inflated by the look-ahead on reopen"
        );
        drop(account);
    }

    #[cfg(feature = "hashcover")]
    const MR_ORIGIN: &str = "m/87'/1'/0'/2";

    /// An offline watch-only config of `mr({pk(A),and_v(v:shrincs(Q),pk(B))})` under
    /// `dir`, `A` and the SHRINCS key `Q` of `signer`, a look-ahead of 2.
    #[cfg(feature = "hashcover")]
    fn mr_config(dir: &TempDir, signer: &HotSigner) -> Config {
        let path = DerivationPath::from_str(MR_ORIGIN).unwrap();
        let a = signer.xpub(&path);
        let b = HotSigner::new(Network::Regtest).unwrap().xpub(&path);
        let shrincs = format!("[{}/87'/1'/0'/2]<0;1>/*", signer.fingerprint());
        let descriptor =
            format!("mr({{pk({a}/<0;1>/*),and_v(v:shrincs({shrincs}),pk({b}/<0;1>/*))}})");
        let mut config = Config::new_from_descriptor(
            None,
            "mr".to_string(),
            Network::Regtest,
            &descriptor,
            dir.path().to_path_buf(),
            ".bwk".to_string(),
            Some(PersistenceKind::Json),
        )
        .unwrap();
        config.scanner.look_ahead = 2;
        config.scanner.set_stay_offline(true);
        config
    }

    #[cfg(feature = "hashcover")]
    fn issuance(signer: &HotSigner, leg: u32, start: u32, end: u32) -> ShrincsIssuance {
        ShrincsIssuance {
            fingerprint: signer.fingerprint(),
            path: DerivationPath::from_str(MR_ORIGIN).unwrap(),
            leg,
            start,
            end,
        }
    }

    /// Stand-in keys for `issuance`: the table holds whatever the signer issued.
    #[cfg(feature = "hashcover")]
    fn fake_keys(issuance: &ShrincsIssuance) -> Vec<ShrincsPublicKey> {
        (issuance.start..=issuance.end)
            .map(|index| {
                let mut key = [issuance.leg as u8; 48];
                key[44..].copy_from_slice(&index.to_be_bytes());
                ShrincsPublicKey::from_byte_array(key)
            })
            .collect()
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_account_reveals_addresses_once_their_keys_are_accepted() {
        let dir = TempDir::new().unwrap();
        let signer = HotSigner::new(Network::Regtest).unwrap();
        let mut account: Account = Account::new(mr_config(&dir, &signer));
        let receiver = account.receiver().unwrap();

        // The watch window is 0..=3, refilled a window ahead: 0..=6 on both legs.
        let requests = vec![issuance(&signer, 0, 0, 6), issuance(&signer, 1, 0, 6)];
        let notified: Vec<_> = receiver
            .try_iter()
            .filter_map(|notification| match notification {
                Notification::ShrincsKeysNeeded { account, requests } => {
                    assert_eq!(account, "mr");
                    Some(requests)
                }
                _ => None,
            })
            .collect();
        assert_eq!(notified, [requests[..1].to_vec(), requests.clone()]);
        assert_eq!(account.shrincs_issuances(), requests);
        assert!(matches!(
            account.scanner_mut().new_recv_addr(),
            Err(bwk_electrum::address_store::Error::ShrincsKeysMissing {
                keychain: KeyChain::Receive,
                index: 1
            })
        ));
        assert_eq!(account.scanner().recv_watch_tip(), 0);

        let short = issuance(&signer, 0, 0, 5);
        assert!(matches!(
            account.accept_shrincs_keys(&short, &fake_keys(&requests[0])),
            Err(Error::ShrincsKeyTable(_))
        ));
        let partial = &fake_keys(&requests[0])[..3];
        account.accept_shrincs_keys(&requests[0], partial).unwrap();
        let rest = vec![issuance(&signer, 0, 3, 6), requests[1].clone()];
        assert_eq!(account.shrincs_issuances(), rest);
        for request in &rest {
            account
                .accept_shrincs_keys(request, &fake_keys(request))
                .unwrap();
        }
        assert!(account.shrincs_issuances().is_empty());
        assert_eq!(account.scanner().recv_watch_tip(), 3);
        let address = account.scanner_mut().new_recv_addr().unwrap();
        assert_eq!(
            address.script_pubkey().witness_version().unwrap().to_num(),
            2
        );
        let config = account.get_config();
        drop(account);

        let reopened: Account = Account::new(config);
        assert!(reopened.shrincs_issuances().is_empty());
        assert_eq!(reopened.scanner().recv_at(1), Some(address));
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_keys_are_pruned_once_a_verified_transaction_spends_the_address() {
        let dir = TempDir::new().unwrap();
        let signer = HotSigner::new(Network::Regtest).unwrap();
        let account: Account = Account::new(mr_config(&dir, &signer));
        for leg in [0, 1] {
            let request = issuance(&signer, leg, 0, 6);
            account
                .accept_shrincs_keys(&request, &fake_keys(&request))
                .unwrap();
        }
        let spk = account.scanner().recv_at(1).unwrap().script_pubkey();
        let funding = bwk_utils::test::funding_tx(spk.clone(), 0.5);
        let outpoint = OutPoint::new(funding.compute_txid(), (funding.output.len() - 1) as u32);
        let spend = bwk_utils::test::spending_tx(outpoint);
        let spend_txid = spend.compute_txid();
        {
            let mut coin_store = account.scanner().coin_store().lock().unwrap();
            coin_store.tx_store_mut().update(TxEntry::for_test(funding));
            coin_store.tx_store_mut().update(TxEntry::for_test(spend));
            coin_store.generate();
        }
        assert!(account.scanner().recv_at(1).is_some());

        {
            let mut coin_store = account.scanner().coin_store().lock().unwrap();
            coin_store.tx_store_mut().update_inclusion(
                &spend_txid,
                Inclusion::Verified {
                    height: 1,
                    block_hash: BlockHash::all_zeros(),
                },
            );
            coin_store.generate();
        }
        assert_eq!(account.scanner().recv_at(1), None);
        assert!(account.scanner().recv_at(2).is_some());
        let address_store = account
            .scanner()
            .coin_store()
            .lock()
            .unwrap()
            .address_store();
        assert!(address_store.lock().unwrap().contains_spk(&spk));
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_account_issues_the_keys_of_its_hot_signer() {
        let dir = TempDir::new().unwrap();
        let mnemonic = Mnemonic::generate(12).unwrap().to_string();
        let signer = HotSigner::new_from_mnemonics(Network::Regtest, &mnemonic).unwrap();
        let mut config = mr_config(&dir, &signer);
        config.mnemonic = Some(mnemonic);
        config.scanner.look_ahead = 0;
        let mut account: Account = Account::new(config);
        let receiver = account.receiver().unwrap();

        // Look-ahead 0: the watch window is 0..=1, refilled to 0..=2 on both legs.
        let mut backoff = bwk_backoff::Backoff::new_ms(100);
        while account.scanner().change_watch_tip() < 1 {
            backoff.snooze();
        }
        assert_eq!(account.scanner().recv_watch_tip(), 1);
        assert!(account.shrincs_issuances().is_empty());
        assert!(!receiver
            .try_iter()
            .any(|notification| matches!(notification, Notification::ShrincsKeysNeeded { .. })));
        let address = account.scanner_mut().new_recv_addr().unwrap();
        let config = account.get_config();
        drop(account);

        let reopened: Account = Account::new(config);
        assert_eq!(reopened.scanner().recv_at(1), Some(address));
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn accepting_keys_needs_shrincs_keys() {
        let dir = TempDir::new().unwrap();
        let account: Account = Account::new(persisted_offline_config(&dir, 2));
        let signer = HotSigner::new(Network::Regtest).unwrap();
        let request = issuance(&signer, 0, 0, 0);
        assert!(account.shrincs_issuances().is_empty());
        assert!(matches!(
            account.accept_shrincs_keys(&request, &fake_keys(&request)),
            Err(Error::NoShrincsKeys)
        ));
    }

    #[test]
    fn account_rejects_sp_descriptor() {
        let sp_str = "sp(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1,\
                       0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)";
        let dir = TempDir::new().unwrap();
        let mut config = persisted_offline_config(&dir, 20);
        config.scanner.descriptor =
            bwk_descriptor::descriptor::Descriptor::from_str(sp_str).unwrap();
        let account_dir = config.scanner.account_dir();
        let header_store = HeaderStore::new_in_memory(config.scanner.network);

        let result: Result<Account, open::Error> =
            Account::try_new_with_header_store(config, header_store);

        assert!(matches!(result, Err(open::Error::SpDescriptor)));
        assert!(
            !account_dir.exists(),
            "account directory must not be created for a rejected config"
        );
    }

    #[test]
    fn wallet_descriptor_returns_the_enum() {
        let dir = TempDir::new().unwrap();
        let config = persisted_offline_config(&dir, 20);
        let account: Account = Account::new(config);

        let wallet_descriptor = account.scanner().wallet_descriptor();

        assert!(matches!(
            wallet_descriptor,
            bwk_descriptor::descriptor::Descriptor::Miniscript(_)
        ));
        assert_eq!(
            wallet_descriptor.to_string(),
            account.scanner().descriptor_str()
        );
    }

    #[test]
    fn no_signer_file_is_written() {
        let temp = TempDir::new().unwrap();
        let mnemonic = Mnemonic::generate(12).unwrap().to_string();

        let cfg = Config::new(
            Some(mnemonic),
            "alice".to_string(),
            Network::Regtest,
            ScriptType::Segwit(ChildNumber::from_hardened_idx(0).unwrap()),
            temp.path().to_path_buf(),
            "wallet".to_string(),
            Some(PersistenceKind::Json),
        )
        .unwrap();

        let account_dir = cfg.scanner.account_dir();
        let config_store: Arc<dyn ConfigStore<Config>> = Arc::new(FileConfigStore::<Config>::new(
            account_dir.join(CONFIG_FILENAME),
        ));
        let account: Account = Account::with_config_store(cfg.clone(), config_store);
        account.persist_config();
        drop(account);

        assert!(
            !account_dir.join("signers.json").exists(),
            "no signer file should ever be written, hot signers are in-memory only"
        );
    }

    #[test]
    fn mnemonic_still_yields_a_hot_signer() {
        // bwk has no persistence path for signer material; the config's
        // mnemonic must still yield a derived, in-memory hot signer.
        let mnemonic = Mnemonic::generate(12).unwrap();
        let dir = TempDir::new().unwrap();
        let mut config = Config::new(
            Some(mnemonic.to_string()),
            "acct".to_string(),
            Network::Regtest,
            ScriptType::Segwit(ChildNumber::from_hardened_idx(0).unwrap()),
            dir.path().to_path_buf(),
            ".bwk".to_string(),
            Some(PersistenceKind::Json),
        )
        .unwrap();
        config.scanner.set_stay_offline(true);
        let account: Account = Account::new(config);

        let expected_fingerprint =
            HotSigner::new_from_mnemonics(Network::Regtest, &mnemonic.to_string())
                .unwrap()
                .fingerprint();
        let signers = account.signers();
        assert_eq!(signers.len(), 1);
        assert_eq!(signers[0].fingerprint, expected_fingerprint);
    }

    fn account_for_signing_tests() -> (Account, TempDir) {
        let dir = TempDir::new().unwrap();
        let config = persisted_offline_config(&dir, 20);
        (Account::new(config), dir)
    }

    /// Like [`account_for_signing_tests`] but watch-only: no mnemonic, so no
    /// hot manager is attached at construction and the signer cache starts
    /// empty.
    fn watch_only_account_for_signing_tests() -> (Account, TempDir) {
        let mnemonic = Mnemonic::generate(12).unwrap();
        let signer =
            HotSigner::new_from_mnemonics(Network::Regtest, &mnemonic.to_string()).unwrap();
        let xpub = signer.xpub(&DerivationPath::from_str("m/84'/0'/0'/1").unwrap());
        let descriptor = to_wallet(bwk_descriptor::descriptor::wpkh(xpub));
        let dir = TempDir::new().unwrap();
        let mut config = Config::new(
            None,
            "watch-only".to_string(),
            Network::Regtest,
            ScriptType::Descriptor(Box::new(descriptor)),
            dir.path().to_path_buf(),
            "wallet".to_string(),
            Some(PersistenceKind::Json),
        )
        .unwrap();
        config.scanner.set_stay_offline(true);
        (Account::new(config), dir)
    }

    #[test]
    fn attach_then_detach_stops_the_pump() {
        let (mut account, _dir) = account_for_signing_tests();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let captured_sender = Arc::new(Mutex::new(None));
        let stub = StubManager::new(calls, captured_sender);
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();
        assert!(account
            .signing_manager_names()
            .contains(&"stub".to_string()));

        assert!(account.detach_signing_manager("stub"));
        assert!(!account
            .signing_manager_names()
            .contains(&"stub".to_string()));
        assert!(!account.detach_signing_manager("stub"));
    }

    #[test]
    fn duplicate_manager_name_is_refused() {
        let (mut account, _dir) = account_for_signing_tests();
        let calls_a = Arc::new(Mutex::new(Vec::new()));
        let calls_b = Arc::new(Mutex::new(Vec::new()));
        account
            .attach_signing_manager(
                "stub",
                Box::new(StubManager::new(calls_a, Arc::new(Mutex::new(None)))),
            )
            .unwrap();

        let result = account.attach_signing_manager(
            "stub",
            Box::new(StubManager::new(calls_b, Arc::new(Mutex::new(None)))),
        );
        assert!(matches!(result, Err(Error::ManagerAlreadyAttached)));
        assert!(account
            .signing_manager_names()
            .contains(&"stub".to_string()));
    }

    /// Blocks until a `Notification` matching `pred` arrives, or panics after
    /// a short timeout. Used by the signer notification tests below, which
    /// race the pump thread.
    fn recv_signer_notif_matching(
        receiver: &mpsc::Receiver<Notification>,
        mut pred: impl FnMut(&SignerNotification) -> bool,
    ) -> SignerNotification {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            match receiver.recv_timeout(Duration::from_millis(50)) {
                Ok(Notification::Signer(n)) if pred(&n) => return n,
                _ => {}
            }
        }
        panic!("expected matching Notification::Signer within timeout");
    }

    #[test]
    fn manager_responses_reach_the_account_channel() {
        let (mut account, _dir) = account_for_signing_tests();
        let receiver = account.receiver().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let captured_sender = Arc::new(Mutex::new(None));
        let stub = StubManager::new(calls, captured_sender.clone());
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();

        let sender = captured_sender.lock().unwrap().clone().unwrap();
        sender
            .send(Response::SignersChanged { signers: vec![] })
            .unwrap();

        recv_signer_notif_matching(&receiver, |n| matches!(n, SignerNotification::Signers(_)));

        // The pump thread is still alive: it accepts a second send.
        sender
            .send(Response::SignersChanged { signers: vec![] })
            .unwrap();

        assert!(account.detach_signing_manager("stub"));
    }

    #[test]
    fn signed_response_arrives_as_psbt_updated() {
        let (mut account, _dir) = account_for_signing_tests();
        let receiver = account.receiver().unwrap();
        let captured_sender = Arc::new(Mutex::new(None));
        let stub = StubManager::new(Arc::new(Mutex::new(Vec::new())), captured_sender.clone());
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();
        let sender = captured_sender.lock().unwrap().clone().unwrap();

        let request = RequestId::new(7);
        let signer = SignerId::new("s1");
        sender
            .send(Response::Signed {
                request,
                signer: signer.clone(),
                psbt: vec![1, 2, 3],
            })
            .unwrap();

        let notif = recv_signer_notif_matching(&receiver, |n| {
            matches!(n, SignerNotification::PsbtUpdated { .. })
        });
        match notif {
            SignerNotification::PsbtUpdated {
                request: req,
                signer: sid,
                psbt,
            } => {
                assert_eq!(req, request);
                assert_eq!(sid, signer);
                assert_eq!(psbt, vec![1, 2, 3]);
            }
            other => panic!("expected PsbtUpdated, got {other:?}"),
        }
    }

    #[test]
    fn error_response_keeps_optional_ids() {
        let (mut account, _dir) = account_for_signing_tests();
        let receiver = account.receiver().unwrap();
        let captured_sender = Arc::new(Mutex::new(None));
        let stub = StubManager::new(Arc::new(Mutex::new(Vec::new())), captured_sender.clone());
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();
        let sender = captured_sender.lock().unwrap().clone().unwrap();

        sender
            .send(Response::Error {
                request: None,
                signer: None,
                message: "device gone".to_string(),
            })
            .unwrap();

        let notif = recv_signer_notif_matching(&receiver, |n| {
            matches!(n, SignerNotification::Error { .. })
        });
        match notif {
            SignerNotification::Error {
                request,
                signer,
                message,
            } => {
                assert!(request.is_none());
                assert!(signer.is_none());
                assert_eq!(message, "device gone");
            }
            other => panic!("expected Error, got {other:?}"),
        }
    }

    #[test]
    fn roster_response_emits_full_list() {
        let (mut account, _dir) = account_for_signing_tests();
        let receiver = account.receiver().unwrap();
        let a = signer_info("roster-full-a", [1, 1, 1, 1], SignerState::Ready);
        let b = signer_info("roster-full-b", [2, 2, 2, 2], SignerState::Ready);
        let captured_sender_b = Arc::new(Mutex::new(None));
        let stub_a = StubManager::new(Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(None)))
            .with_signers(vec![a.clone()]);
        let stub_b = StubManager::new(Arc::new(Mutex::new(Vec::new())), captured_sender_b.clone())
            .with_signers(vec![b.clone()]);
        account
            .attach_signing_manager("stub-a", Box::new(stub_a))
            .unwrap();
        account
            .attach_signing_manager("stub-b", Box::new(stub_b))
            .unwrap();
        let sender_b = captured_sender_b.lock().unwrap().clone().unwrap();

        let b_locked = SignerInfo::new(
            b.id.clone(),
            b.fingerprint,
            b.wallet_name.clone(),
            SignerState::Locked,
        )
        .with_detail("locked");
        sender_b
            .send(Response::Signers {
                request: RequestId::new(1),
                signers: vec![b_locked.clone()],
            })
            .unwrap();

        let notif = recv_signer_notif_matching(&receiver, |n| match n {
            SignerNotification::Signers(list) => list.contains(&a) && list.contains(&b_locked),
            _ => false,
        });
        match notif {
            SignerNotification::Signers(list) => {
                assert!(list.contains(&a));
                assert!(list.contains(&b_locked));
                assert!(!list.contains(&b));
            }
            other => panic!("expected Signers, got {other:?}"),
        }
    }

    #[test]
    fn attach_and_detach_are_announced() {
        let (mut account, _dir) = watch_only_account_for_signing_tests();
        let receiver = account.receiver().unwrap();
        let stub = StubManager::new(Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(None)));
        account
            .attach_signing_manager("announced", Box::new(stub))
            .unwrap();

        recv_signer_notif_matching(
            &receiver,
            |n| matches!(n, SignerNotification::ManagerAttached { manager } if manager == "announced"),
        );
        recv_signer_notif_matching(&receiver, |n| matches!(n, SignerNotification::Signers(_)));

        assert!(account.detach_signing_manager("announced"));

        recv_signer_notif_matching(
            &receiver,
            |n| matches!(n, SignerNotification::ManagerDetached { manager } if manager == "announced"),
        );
        let notif =
            recv_signer_notif_matching(&receiver, |n| matches!(n, SignerNotification::Signers(_)));
        match notif {
            SignerNotification::Signers(list) => assert!(list.is_empty()),
            other => panic!("expected Signers, got {other:?}"),
        }
    }

    #[test]
    fn pump_survives_a_dropped_receiver() {
        let (mut account, _dir) = account_for_signing_tests();
        let receiver = account.receiver().unwrap();
        drop(receiver);

        let captured_sender = Arc::new(Mutex::new(None));
        let stub = StubManager::new(Arc::new(Mutex::new(Vec::new())), captured_sender.clone());
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();
        let sender = captured_sender.lock().unwrap().clone().unwrap();

        sender
            .send(Response::Signed {
                request: RequestId::new(1),
                signer: SignerId::new("s1"),
                psbt: vec![1],
            })
            .unwrap();
        sender
            .send(Response::Error {
                request: None,
                signer: None,
                message: "boom".to_string(),
            })
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));

        // The pump thread is still alive and joinable: detach completes.
        assert!(account.detach_signing_manager("stub"));
    }

    // The account keeps no in-flight PSBT registry, so there is no accessor
    // returning a stored PSBT to assert against: this only proves a signed
    // response is consumed and the manager still detaches.
    #[test]
    fn account_stores_no_returned_psbt() {
        let (mut account, _dir) = account_for_signing_tests();
        let captured_sender = Arc::new(Mutex::new(None));
        let stub = StubManager::new(Arc::new(Mutex::new(Vec::new())), captured_sender.clone());
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();
        let sender = captured_sender.lock().unwrap().clone().unwrap();
        sender
            .send(Response::Signed {
                request: RequestId::new(1),
                signer: SignerId::new("s1"),
                psbt: vec![1, 2, 3],
            })
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert!(account.detach_signing_manager("stub"));
    }

    #[test]
    fn watch_only_account_attaches_no_manager() {
        let (account, _dir) = watch_only_account_for_signing_tests();
        assert!(account.signing_manager_names().is_empty());
    }

    #[test]
    fn attach_does_not_register_descriptors() {
        let (mut account, _dir) = account_for_signing_tests();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let stub = StubManager::new(calls.clone(), Arc::new(Mutex::new(None)));
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();

        let seen = calls.lock().unwrap().clone();
        assert_eq!(seen, vec!["subscribe".to_string(), "signers".to_string()]);
    }

    fn signer_info(id: &str, fingerprint: [u8; 4], state: SignerState) -> SignerInfo {
        SignerInfo::new(
            SignerId::new(id),
            bip32::Fingerprint::from(fingerprint),
            "wallet".to_string(),
            state,
        )
    }

    #[test]
    fn attach_seeds_the_signer_list() {
        let (mut account, _dir) = account_for_signing_tests();
        let a = signer_info("seed-a", [1, 1, 1, 1], SignerState::Ready);
        let b = signer_info("seed-b", [2, 2, 2, 2], SignerState::Ready);
        let stub = StubManager::new(Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(None)))
            .with_signers(vec![a.clone(), b.clone()]);
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();

        let ids: Vec<SignerId> = account
            .signers()
            .into_iter()
            .map(|info| info.id)
            .filter(|id| *id == a.id || *id == b.id)
            .collect();
        assert_eq!(ids, vec![a.id.clone(), b.id.clone()]);
    }

    #[test]
    fn two_signers_share_a_fingerprint() {
        let (mut account, _dir) = account_for_signing_tests();
        let fingerprint = [9, 9, 9, 9];
        let a = signer_info("dup-a", fingerprint, SignerState::Ready);
        let b = signer_info("dup-b", fingerprint, SignerState::Ready);
        let stub = StubManager::new(Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(None)))
            .with_signers(vec![a.clone(), b.clone()]);
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();

        let signers = account.signers();
        assert!(signers.contains(&a));
        assert!(signers.contains(&b));
    }

    #[test]
    fn detach_removes_only_that_managers_signers() {
        let (mut account, _dir) = account_for_signing_tests();
        let a = signer_info("mgr-a-signer", [1, 1, 1, 1], SignerState::Ready);
        let b = signer_info("mgr-b-signer", [2, 2, 2, 2], SignerState::Ready);
        let stub_a = StubManager::new(Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(None)))
            .with_signers(vec![a.clone()]);
        let stub_b = StubManager::new(Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(None)))
            .with_signers(vec![b.clone()]);
        account
            .attach_signing_manager("stub-a", Box::new(stub_a))
            .unwrap();
        account
            .attach_signing_manager("stub-b", Box::new(stub_b))
            .unwrap();

        assert!(account.detach_signing_manager("stub-a"));

        let signers = account.signers();
        assert!(!signers.contains(&a));
        assert!(signers.contains(&b));
    }

    #[test]
    fn roster_update_replaces_wholesale() {
        let (mut account, _dir) = account_for_signing_tests();
        let a = signer_info("roster-a", [3, 3, 3, 3], SignerState::Ready);
        let b = signer_info("roster-b", [4, 4, 4, 4], SignerState::Ready);
        let captured_sender = Arc::new(Mutex::new(None));
        let stub = StubManager::new(Arc::new(Mutex::new(Vec::new())), captured_sender.clone())
            .with_signers(vec![a.clone(), b.clone()]);
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();

        let a_locked = SignerInfo::new(
            a.id.clone(),
            a.fingerprint,
            a.wallet_name.clone(),
            SignerState::Locked,
        )
        .with_detail("locked");

        let sender = captured_sender.lock().unwrap().clone().unwrap();
        sender
            .send(Response::SignersChanged {
                signers: vec![a_locked.clone()],
            })
            .unwrap();

        let mut updated = false;
        for _ in 0..50 {
            std::thread::sleep(Duration::from_millis(20));
            let signers = account.signers();
            if signers.contains(&a_locked) && !signers.contains(&a) && !signers.contains(&b) {
                updated = true;
                break;
            }
        }
        assert!(updated, "roster update was not replaced wholesale in time");
    }

    #[test]
    fn signers_is_non_blocking() {
        let (mut account, _dir) = account_for_signing_tests();
        let stub = StubManager::new(Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(None)))
            .panicking();
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();

        let _ = account.signers();
        account.refresh_signers();
    }

    #[test]
    fn polling_flag_reaches_every_manager() {
        let (mut account, _dir) = account_for_signing_tests();
        let calls_a = Arc::new(Mutex::new(Vec::new()));
        let calls_b = Arc::new(Mutex::new(Vec::new()));
        account
            .attach_signing_manager(
                "stub-a",
                Box::new(StubManager::new(
                    calls_a.clone(),
                    Arc::new(Mutex::new(None)),
                )),
            )
            .unwrap();
        account
            .attach_signing_manager(
                "stub-b",
                Box::new(StubManager::new(
                    calls_b.clone(),
                    Arc::new(Mutex::new(None)),
                )),
            )
            .unwrap();

        account.set_signer_polling(true);
        account.set_signer_polling(false);

        let expected = vec![
            "subscribe".to_string(),
            "signers".to_string(),
            "set_polling".to_string(),
            "set_polling".to_string(),
        ];
        assert_eq!(calls_a.lock().unwrap().clone(), expected);
        assert_eq!(calls_b.lock().unwrap().clone(), expected);
    }

    fn test_miniscript_descriptor() -> bwk_descriptor::descriptor::Descriptor {
        let mnemonic = Mnemonic::generate(12).unwrap();
        let signer =
            HotSigner::new_from_mnemonics(Network::Regtest, &mnemonic.to_string()).unwrap();
        let xpub = signer.xpub(&DerivationPath::from_str("m/84'/0'/0'/1").unwrap());
        bwk_descriptor::descriptor::wpkh(xpub).into()
    }

    fn test_sp_descriptor() -> bwk_descriptor::descriptor::Descriptor {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let scan = bip32::Xpriv::new_master(Network::Regtest, &[0x09; 64]).unwrap();
        let spend = bip32::Xpriv::new_master(Network::Regtest, &[0x0a; 64]).unwrap();
        let spend_xpub = bip32::Xpub::from_priv(&secp, &spend);
        bwk_descriptor::sp_descriptor::SpDescriptor::from_str(&format!(
            "sp([deadbeef/352h/1h/0h]{scan}/0h,{spend_xpub}/0h)"
        ))
        .unwrap()
        .into()
    }

    #[test]
    fn sign_forwards_bytes_untouched() {
        let (mut account, _dir) = account_for_signing_tests();
        let a = signer_info("signer-1", [1, 1, 1, 1], SignerState::Ready);
        let stub = StubManager::new(Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(None)))
            .with_signers(vec![a.clone()]);
        let last_sign = stub.last_sign();
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();

        let descriptor = test_miniscript_descriptor();
        account
            .sign(&a.id, descriptor.clone(), vec![0xde, 0xad, 0xbe, 0xef])
            .unwrap();

        let (signer, sent_descriptor, bytes) = last_sign.lock().unwrap().clone().unwrap();
        assert_eq!(signer, a.id);
        assert_eq!(sent_descriptor, descriptor);
        assert_eq!(bytes, vec![0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn sign_returns_immediately() {
        let (mut account, _dir) = account_for_signing_tests();
        let a = signer_info("signer-1", [1, 1, 1, 1], SignerState::Ready);
        let stub = StubManager::new(Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(None)))
            .with_signers(vec![a.clone()]);
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();

        // The stub records the call and never sends a `Response` on its
        // channel; if `sign` waited for one instead of returning the queued
        // `RequestId` straight away, this call would hang.
        account
            .sign(&a.id, test_miniscript_descriptor(), vec![1, 2, 3])
            .unwrap();
    }

    #[test]
    fn sign_rejects_unknown_signer() {
        let (mut account, _dir) = account_for_signing_tests();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let stub = StubManager::new(calls.clone(), Arc::new(Mutex::new(None)));
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();

        let unknown = SignerId::new("does-not-exist");
        let result = account.sign(&unknown, test_miniscript_descriptor(), vec![1]);
        assert!(matches!(result, Err(Error::UnknownSigner)));
        assert!(!calls.lock().unwrap().contains(&"sign".to_string()));
    }

    #[test]
    fn sign_rejects_locked_signer() {
        let (mut account, _dir) = account_for_signing_tests();
        let locked = signer_info("locked-1", [2, 2, 2, 2], SignerState::Locked);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let stub = StubManager::new(calls.clone(), Arc::new(Mutex::new(None)))
            .with_signers(vec![locked.clone()]);
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();

        let result = account.sign(&locked.id, test_miniscript_descriptor(), vec![1]);
        assert!(matches!(result, Err(Error::SignerNotReady)));
        assert!(!calls.lock().unwrap().contains(&"sign".to_string()));
    }

    #[test]
    fn register_descriptor_is_consumer_driven() {
        let (mut account, _dir) = account_for_signing_tests();
        let a = signer_info("signer-1", [3, 3, 3, 3], SignerState::Ready);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let stub = StubManager::new(calls.clone(), Arc::new(Mutex::new(None)))
            .with_signers(vec![a.clone()]);
        let last_register = stub.last_register_descriptor();
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();

        assert!(!calls
            .lock()
            .unwrap()
            .contains(&"register_descriptor".to_string()));

        let descriptor = test_miniscript_descriptor();
        account
            .register_descriptor(&a.id, descriptor.clone())
            .unwrap();

        let seen = calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| *c == "register_descriptor")
            .count();
        assert_eq!(seen, 1);
        let (signer, sent) = last_register.lock().unwrap().clone().unwrap();
        assert_eq!(signer, a.id);
        assert_eq!(sent, descriptor);
    }

    #[test]
    fn sign_routes_to_the_owning_manager() {
        let (mut account, _dir) = account_for_signing_tests();
        let a = signer_info("mgr-a-signer", [4, 4, 4, 4], SignerState::Ready);
        let b = signer_info("mgr-b-signer", [5, 5, 5, 5], SignerState::Ready);
        let calls_a = Arc::new(Mutex::new(Vec::new()));
        let calls_b = Arc::new(Mutex::new(Vec::new()));
        let stub_a = StubManager::new(calls_a.clone(), Arc::new(Mutex::new(None)))
            .with_signers(vec![a.clone()]);
        let stub_b = StubManager::new(calls_b.clone(), Arc::new(Mutex::new(None)))
            .with_signers(vec![b.clone()]);
        account
            .attach_signing_manager("stub-a", Box::new(stub_a))
            .unwrap();
        account
            .attach_signing_manager("stub-b", Box::new(stub_b))
            .unwrap();

        account
            .sign(&b.id, test_miniscript_descriptor(), vec![9])
            .unwrap();

        assert!(!calls_a.lock().unwrap().contains(&"sign".to_string()));
        assert!(calls_b.lock().unwrap().contains(&"sign".to_string()));
    }

    #[test]
    fn sp_descriptor_reaches_the_manager() {
        let (mut account, _dir) = account_for_signing_tests();
        let a = signer_info("signer-1", [6, 6, 6, 6], SignerState::Ready);
        let stub = StubManager::new(Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(None)))
            .with_signers(vec![a.clone()]);
        let last_sign = stub.last_sign();
        account
            .attach_signing_manager("stub", Box::new(stub))
            .unwrap();

        let descriptor = test_sp_descriptor();
        account.sign(&a.id, descriptor.clone(), vec![7]).unwrap();

        let (_, sent, _) = last_sign.lock().unwrap().clone().unwrap();
        assert!(sent.is_sp());
        assert_eq!(sent, descriptor);
    }
}

#[cfg(test)]
mod integration_tests {

    use rand::random_range;
    use std::{
        collections::BTreeSet,
        sync::{mpsc, Once},
        thread::sleep,
        time::Duration,
    };

    use crate::{
        account::Account,
        config::{maybe_create_dir, Config},
    };
    use bip39::Mnemonic;
    use bwk_coin::CoinStatus;
    use bwk_descriptor::descriptor::{Descriptor, ScriptType};
    use bwk_electrum::{
        client::Client,
        coin_store::{Payment, PaymentStatus},
        notification::{Notification, TxListenerNotif},
        raw_client::CertificateCheck,
        tx_store::Inclusion,
    };
    use bwk_persist::PersistenceKind;
    use bwk_sign::hot_signer::HotSigner;
    use bwk_utils::test::{
        electrsd,
        regtest::{
            self, generate, get_block_hash_str, get_block_height, invalidate_block, wait_until,
        },
        temp_dir::TempDir,
        TestBitcoinD,
    };
    use miniscript::bitcoin::{
        self, bip32::ChildNumber, Address, Amount, Network, Transaction, Txid,
    };
    #[cfg(feature = "musig")]
    use std::str::FromStr;

    #[cfg(feature = "musig")]
    use crate::account::{is_unspendable_leaf, Error, SpendPath};
    #[cfg(feature = "musig")]
    use bwk_bup::{Locktime, OXpub, Path, Policy, PolicyType, Semantic, TapPosition};
    #[cfg(feature = "musig")]
    use bwk_coin::{derive_descriptor, Coin, CoinSpendInfo, KeyChain};
    #[cfg(feature = "musig")]
    use bwk_descriptor::{musig::musig_descriptor_to_string, wallet::WalletKey};
    #[cfg(feature = "musig")]
    use bwk_keys::nums::bip341_nums;
    #[cfg(feature = "musig")]
    use bwk_sign::musig::MusigRound;
    #[cfg(feature = "musig")]
    use bwk_tx::bwk_psbt::musig::musig_input_participants_all;
    #[cfg(feature = "musig")]
    use miniscript::{
        bitcoin::{
            absolute,
            bip32::{ChainCode, DerivationPath, Fingerprint, Xpub},
            hashes::Hash,
            taproot::TapLeafHash,
            NetworkKind, OutPoint, Psbt, Sequence,
        },
        Miniscript, Tap,
    };

    #[cfg(feature = "hashcover")]
    use bip377::ll::{
        decode, encode_request, encode_response,
        request::{self, Descriptor as QrDescriptor, DescriptorBody},
        response, types, Message as QrMessage, Request as QrRequest, RequestId as QrRequestId,
        Response as QrResponse, SignResponseKind,
    };
    #[cfg(feature = "hashcover")]
    use bwk_descriptor::{
        derivator::ShrincsSpkDerivator,
        musig::parse_musig_descriptor,
        spend::{PathId, Requirements},
        wallet::WalletDescriptor,
    };
    #[cfg(feature = "hashcover")]
    use bwk_keys::{musig::MusigKey, shrincs::bdk::BdkShrincs};
    #[cfg(feature = "hashcover")]
    use bwk_persist::{backend::noop::NoopBackend, storage::ram::RamStore};
    #[cfg(feature = "hashcover")]
    use bwk_sign::{
        identity::SignerId,
        protocol::{Request, RequestId},
        qr_musig::{encode_record, encode_registered, QrMusigPeer, QrMusigPeerRecord},
        qr_musig_host::{encode_host_record, QrMusigHost, QrMusigHostResponse},
        qr_shrincs::{issue_request, shrincs_key_entries},
        shrincs_table::{self, ShrincsIssuance, ShrincsKeyTable},
    };
    #[cfg(feature = "hashcover")]
    use bwk_tx::{
        bwk_psbt::p2mr::{p2mr_input_leaf_scripts, p2mr_sighash, KeyVersion},
        mr::{MrInputs, MrSpend},
    };
    use electrsd::{
        bitcoind::{bitcoincore_rpc::RpcApi, BitcoinD},
        ElectrsD,
    };
    #[cfg(feature = "hashcover")]
    use miniscript::{
        bitcoin::{
            relative,
            secp256k1::{Message, Secp256k1, XOnlyPublicKey},
            sighash::{Prevouts, SighashCache, TapSighashType},
        },
        ShrincsPublicKey,
    };

    pub fn bootstrap_electrs() -> (
        String, /* url */
        u16,    /* port */
        ElectrsD,
        TestBitcoinD,
    ) {
        let bootstrapped = regtest::bootstrap_electrs();

        // Without root we cannot raise electrsd's priority directly, so lower
        // the test process instead. Gives electrsd's indexer relatively more
        // CPU when the host is under load (the source of past flakes). Done
        // after the spawn so the daemons keep the priority they started with.
        #[cfg(unix)]
        unsafe {
            libc::nice(5);
        }

        bootstrapped
    }

    #[allow(unused)]
    pub fn tcp_client() -> (Client, ElectrsD, TestBitcoinD) {
        let (url, port, e, b) = bootstrap_electrs();
        let client = Client::new(&url, port, CertificateCheck::Validate).unwrap();

        (client, e, b)
    }

    pub fn send_to_address(bitcoind: &BitcoinD, addr: &Address, amount: Amount) -> Txid {
        let txid = bitcoind
            .client
            .send_to_address(addr, amount, None, None, None, None, None, None)
            .unwrap();
        log::debug!("send_to_address({addr}, {amount}) => {txid}");
        txid
    }

    #[allow(unused)]
    pub fn get_tx(bitcoind: &BitcoinD, txid: Txid) -> Transaction {
        bitcoind.client.get_raw_transaction(&txid, None).unwrap()
    }

    #[allow(unused)]
    pub fn broadcast(bitcoind: &BitcoinD, transaction: Transaction) {
        let _txid = bitcoind.client.send_raw_transaction(&transaction).unwrap();
    }

    pub fn reorg_chain(bitcoind: &BitcoinD, blocks: u32) {
        let chain_height: u32 = get_block_height(bitcoind);
        let reorg_height = chain_height - blocks;
        let block_hash = get_block_hash_str(bitcoind, reorg_height);

        invalidate_block(bitcoind, block_hash);

        generate(bitcoind, blocks);
    }

    pub fn dump_logs(e: &mut ElectrsD) {
        while let Ok(msg) = e.logs.try_recv() {
            println!("{msg}");
        }
    }

    static INIT: Once = Once::new();

    #[allow(unused)]
    pub fn setup_logger() {
        INIT.call_once(|| {
            env_logger::builder()
                .is_test(true)
                .filter_level(log::LevelFilter::Debug)
                .filter_module("bitcoind", log::LevelFilter::Info)
                .filter_module("bitcoincore_rpc", log::LevelFilter::Info)
                .filter_module("bwk::account", log::LevelFilter::Debug)
                .filter_module("bwk-electrum::electrum", log::LevelFilter::Debug)
                .filter_module("bwk-electrum::raw_client", log::LevelFilter::Debug)
                .init();
        });
    }

    /// [`wait_until`] for a `timeout` in seconds, panicking when the condition
    /// never holds.
    pub fn wait_until_timeout<F>(condition: F, timeout: u64)
    where
        F: FnMut() -> bool,
    {
        assert!(
            wait_until(Duration::from_secs(timeout), condition),
            "Timeout elapsed while waiting for condition."
        );
    }

    /// Per-block wait budget for integration tests.
    ///
    /// `n_blocks * 3` was the historical formula but flaked in CI when
    /// `random_range(2..15)` returned the low end (6 s isn't enough for
    /// electrs to index + notify + bwk to process under load). Floor at
    /// 30 s and use a higher per-block factor.
    pub fn block_wait(blocks: u32) -> u64 {
        ((blocks as u64) * 5).max(30)
    }

    #[test]
    fn test_reorg() {
        // setup_logger();
        let (_, _, _electrsd, bitcoind) = bootstrap_electrs();
        generate(&bitcoind, 100);

        reorg_chain(&bitcoind, 5);
    }

    #[test]
    fn simple_wallet() {
        let (url, port, _electrsd, bitcoind) = bootstrap_electrs();
        generate(&bitcoind, 100);

        const TIMEOUT: u64 = 120;
        const BLOCKS: u32 = 1;

        let look_ahead = 20;

        let dir = TempDir::new().unwrap();
        let mut path = dir.path().to_path_buf();
        path.push(".bwk");
        maybe_create_dir(&path);
        let path = path.parent().unwrap().to_path_buf();

        let mnemonic = Mnemonic::generate(12).unwrap();
        let mut config = Config::new(
            Some(mnemonic.to_string()),
            "account_dir".to_string(),
            bitcoin::Network::Regtest,
            ScriptType::Segwit(ChildNumber::from_hardened_idx(0).unwrap()),
            path,
            ".bwk".to_string(),
            Some(PersistenceKind::Json),
        )
        .unwrap();
        config.scanner.network = Network::Regtest;
        config.scanner.look_ahead = look_ahead;
        config.set_electrum_url(url.clone());
        config.set_electrum_port(port.to_string());
        config.set_mnemonic(mnemonic.to_string());
        let mut account: Account = Account::new(config);
        sleep(Duration::from_millis(300));

        let recv_addr = account.scanner.new_recv_addr().unwrap();
        let change_addr = account.scanner_mut().new_change_addr().unwrap();

        send_to_address(&bitcoind, &recv_addr, Amount::from_btc(0.1).unwrap());
        generate(&bitcoind, BLOCKS);
        wait_until_timeout(
            || {
                let coins = account.scanner().coins();
                coins.len() == 1
            },
            TIMEOUT,
        );

        // Test change address
        send_to_address(&bitcoind, &change_addr, Amount::from_btc(0.1).unwrap());
        generate(&bitcoind, BLOCKS);
        wait_until_timeout(
            || {
                let coins = account.scanner().coins();
                coins.len() == 2
            },
            TIMEOUT,
        );

        // receive at look_ahead bound
        let recv_addr = account.scanner().recv_at(look_ahead).unwrap();
        send_to_address(&bitcoind, &recv_addr, Amount::from_btc(0.1).unwrap());
        generate(&bitcoind, BLOCKS);
        wait_until_timeout(
            || {
                let coins = account.scanner().coins();
                coins.len() == 3
            },
            TIMEOUT,
        );

        // change at look_ahead bound
        let change_addr = account.scanner().change_at(look_ahead).unwrap();
        send_to_address(&bitcoind, &change_addr, Amount::from_btc(0.1).unwrap());
        generate(&bitcoind, BLOCKS);
        wait_until_timeout(
            || {
                let coins = account.scanner().coins();
                coins.len() == 4
            },
            TIMEOUT,
        );

        let undiscovered_tip = account.scanner().recv_watch_tip() + 1;

        // receive beyond the look_ahead bound
        let recv_addr = account.scanner().recv_at(undiscovered_tip).unwrap();
        send_to_address(&bitcoind, &recv_addr, Amount::from_btc(0.1).unwrap());
        generate(&bitcoind, BLOCKS);
        let coins = account.scanner().coins();
        // the coin is not detected for receiving address
        assert_eq!(coins.len(), 4);

        // change beyond the look_ahead bound
        let change_addr = account.scanner().change_at(undiscovered_tip).unwrap();
        send_to_address(&bitcoind, &change_addr, Amount::from_btc(0.1).unwrap());
        generate(&bitcoind, BLOCKS);
        let coins = account.scanner().coins();
        // the coin is not detected for change address
        assert_eq!(coins.len(), 4);

        // move the watch tip forward
        account.scanner.new_recv_addr().unwrap();
        account.scanner.new_recv_addr().unwrap();
        wait_until_timeout(
            || {
                let coins = account.scanner().coins();
                coins.len() == 5
            },
            TIMEOUT,
        );

        account.scanner_mut().new_change_addr().unwrap();
        account.scanner_mut().new_change_addr().unwrap();
        wait_until_timeout(
            || {
                let coins = account.scanner().coins();
                coins.len() == 6
            },
            TIMEOUT,
        );
    }

    /// Without a header scanner the account trusts its server: a received coin
    /// comes out `Confirmed` at the mined height, stamped with that block's
    /// time, from the header the scanner fetched on its own connection.
    #[test]
    fn an_account_without_header_scanner_confirms_at_the_block_time() {
        let (url, port, _electrsd, bitcoind) = bootstrap_electrs();
        generate(&bitcoind, 100);

        let dir = TempDir::new().unwrap();
        let mnemonic = Mnemonic::generate(12).unwrap();
        let mut config = Config::new(
            Some(mnemonic.to_string()),
            "account".to_string(),
            bitcoin::Network::Regtest,
            ScriptType::Segwit(ChildNumber::from_hardened_idx(0).unwrap()),
            dir.path().to_path_buf(),
            ".bwk".to_string(),
            Some(PersistenceKind::Json),
        )
        .unwrap();
        config.set_electrum_url(url);
        config.set_electrum_port(port.to_string());
        config.scanner.header_scanner = false;
        let mut account: Account = Account::new(config);
        assert!(account.header_store().is_none());

        let recv_addr = account.scanner_mut().new_recv_addr().unwrap();
        let txid = send_to_address(&bitcoind, &recv_addr, Amount::from_btc(0.1).unwrap());
        generate(&bitcoind, 1);
        let height = get_block_height(&bitcoind);
        let block_hash = get_block_hash_str(&bitcoind, height);
        let block_time = bitcoind
            .client
            .get_block_header_info(&bitcoind.client.get_block_hash(height as u64).unwrap())
            .unwrap()
            .time as u64;

        wait_until_timeout(
            || {
                let coins = account.scanner().coins();
                coins.len() == 1 && coins.values().all(|c| c.status() == CoinStatus::Confirmed)
            },
            block_wait(1),
        );

        let coin = account.scanner().coins().pop_first().unwrap().1;
        assert_eq!(coin.height(), Some(height as u64));
        let entry = account
            .scanner()
            .tx_history()
            .into_iter()
            .find(|entry| entry.txid() == txid)
            .unwrap();
        match entry.inclusion() {
            Inclusion::ConfirmedUnverified {
                height: confirmed_at,
                block_hash: confirmed_in,
            } => {
                assert_eq!(*confirmed_at, height);
                assert_eq!(confirmed_in.to_string(), block_hash);
            }
            other => panic!("expected ConfirmedUnverified, got {other:?}"),
        }
        assert_eq!(entry.timestamp(), Some(block_time));
        let payment = account
            .scanner()
            .payment_history()
            .into_iter()
            .find(|payment| payment.txid == txid.to_string())
            .unwrap();
        assert_eq!(payment.status, PaymentStatus::Verified);
        assert_eq!(payment.timestamp, Some(block_time));
    }

    #[test]
    fn simple_reorg_e2e() {
        // setup_logger();
        let (url, port, mut electrsd, bitcoind) = bootstrap_electrs();
        generate(&bitcoind, 110);

        const TIMEOUT: u64 = 120;

        let look_ahead = 20;

        let dir = TempDir::new().unwrap();
        let mut path = dir.path().to_path_buf();
        path.push(".bwk");
        maybe_create_dir(&path);
        let path = path.parent().unwrap().to_path_buf();

        let mnemonic = Mnemonic::generate(12).unwrap();
        let mut config = Config::new(
            Some(mnemonic.to_string()),
            "account".to_string(),
            bitcoin::Network::Regtest,
            ScriptType::Segwit(ChildNumber::from_hardened_idx(0).unwrap()),
            path,
            ".bwk".to_string(),
            Some(PersistenceKind::Json),
        )
        .unwrap();
        config.scanner.look_ahead = look_ahead;
        config.set_electrum_url(url.clone());
        config.set_electrum_port(port.to_string());
        config.set_mnemonic(mnemonic.to_string());
        let mut account: Account = Account::new(config);
        sleep(Duration::from_millis(300));

        let recv_addr = account.scanner.new_recv_addr().unwrap();
        let change_addr = account.scanner_mut().new_change_addr().unwrap();

        sleep(Duration::from_secs(1));

        // send to recv address
        let recv_txid = send_to_address(&bitcoind, &recv_addr, Amount::from_btc(0.1).unwrap());
        let recv_tx = bitcoind
            .client
            .get_raw_transaction(&recv_txid, None)
            .unwrap();

        generate(&bitcoind, 1);

        sleep(Duration::from_secs(1));
        dump_logs(&mut electrsd);

        // send to change address
        let change_txid = send_to_address(&bitcoind, &change_addr, Amount::from_btc(0.1).unwrap());
        let change_tx = bitcoind
            .client
            .get_raw_transaction(&change_txid, None)
            .unwrap();
        generate(&bitcoind, 1);

        wait_until_timeout(
            || {
                let coins = account.scanner().coins();
                coins.len() == 2 && coins.values().all(|c| c.height().is_some())
            },
            TIMEOUT,
        );

        let height_before_reorg = get_block_height(&bitcoind);
        let h_before_reorg = get_block_hash_str(&bitcoind, height_before_reorg);

        sleep(Duration::from_secs(2));

        electrsd.clear_logs();
        log::warn!(" ------------------------------- reorg now ------------------------");
        reorg_chain(&bitcoind, 7);
        generate(&bitcoind, 2);
        dump_logs(&mut electrsd);
        sleep(Duration::from_secs(2));
        dump_logs(&mut electrsd);

        // FIXME:
        // NOTE: here we likely hitting an `electrs` bug:
        // - we can see in the electrs logs that 2 status (None) updates are assumed sent
        //   from electrs end
        // - only 1 status update is received on our raw client TCP stream end

        log::warn!(" ------------------------------- rebroadcast recv ------------------------");
        let _ = bitcoind.client.send_raw_transaction(&recv_tx);
        generate(&bitcoind, 1);
        sleep(Duration::from_secs(2));
        dump_logs(&mut electrsd);

        log::warn!(" ------------------------------- rebroadcast change ------------------------");
        let _ = bitcoind.client.send_raw_transaction(&change_tx);
        generate(&bitcoind, 1);
        sleep(Duration::from_secs(2));
        dump_logs(&mut electrsd);

        let new_h = get_block_hash_str(&bitcoind, height_before_reorg);
        assert_ne!(h_before_reorg, new_h);

        let coins = account.scanner().coins();
        // there is still 2 coins
        assert_eq!(coins.len(), 2);
    }

    #[cfg(feature = "test")]
    use bwk_tx::tx_builder::TxBuilder;

    /// Signs `psbt` with a fresh [`HotSigner`] built from `mnemonic`,
    /// registering `descriptor` on it first.
    fn sign_with_mnemonic(
        psbt: &mut bitcoin::Psbt,
        network: Network,
        mnemonic: &str,
        descriptor: Descriptor,
    ) {
        let mut signer = HotSigner::new_from_mnemonics(network, mnemonic).unwrap();
        signer.inner_register_descriptor(descriptor);
        signer.sign(psbt);
    }

    #[cfg(feature = "test")]
    fn spend(
        account: &mut Account,
        builder: &mut TxBuilder,
        bitcoind: &BitcoinD,
        amount: u64,
        mnemonic: &str,
    ) -> (bitcoin::Txid, u32) {
        let coins = account
            .scanner()
            .spendable_coins()
            .coins
            .into_values()
            .collect();
        builder.new_template();
        builder.tx_template.inputs = coins;
        builder.dummy_external_output(amount);
        let mut psbt = builder.generate().unwrap();
        sign_with_mnemonic(
            &mut psbt,
            account.scanner().network(),
            mnemonic,
            account.scanner().wallet_descriptor(),
        );
        let tx = account.finalize(&mut psbt).unwrap();
        let txid = bitcoind.client.send_raw_transaction(&tx).unwrap();
        let blocks: u32 = random_range(2..15);
        generate(bitcoind, blocks);
        (txid, blocks)
    }

    fn receive(account: &mut Account, bitcoind: &BitcoinD, amount: u64) -> u32 {
        let recv_addr = account.scanner.new_recv_addr().unwrap();
        send_to_address(bitcoind, &recv_addr, Amount::from_sat(amount));
        let blocks: u32 = random_range(2..15);
        generate(bitcoind, blocks);
        blocks
    }

    /// Wait for `account` to hold `count` coins the reconciler has verified. A
    /// coin only turns `CoinStatus::Confirmed` once its tx reaches
    /// `Inclusion::Verified`, so a reconciler that never comes back leaves the
    /// coins `ConfirmedUnverified` and this times out.
    #[cfg(feature = "test")]
    fn wait_coins_verified(account: &Account, count: usize, timeout: u64) {
        let verified = || {
            let coins = account.scanner().coins();
            if coins.len() != count || coins.values().any(|c| c.status() != CoinStatus::Confirmed) {
                return false;
            }
            let proved: BTreeSet<Txid> = account
                .scanner()
                .tx_history()
                .iter()
                .filter(|tx| matches!(tx.inclusion(), Inclusion::Verified { .. }))
                .map(|tx| tx.txid())
                .collect();
            coins.keys().all(|outpoint| proved.contains(&outpoint.txid))
        };
        assert!(
            wait_until(Duration::from_secs(timeout), verified),
            "expected {count} verified coins, got {:?}",
            account
                .scanner()
                .coins()
                .values()
                .map(|c| c.status())
                .collect::<Vec<_>>()
        );
    }

    #[allow(unused)]
    fn sort_payments(payments: &Vec<Payment>) -> (usize, usize) {
        let mut recv = 0;
        let mut sent = 0;
        for p in payments {
            match p.payment_type {
                bwk_electrum::coin_store::PaymentType::Receive => recv += 1,
                bwk_electrum::coin_store::PaymentType::Send => sent += 1,
                bwk_electrum::coin_store::PaymentType::ToSelf => {}
            }
        }
        (recv, sent)
    }

    #[cfg(feature = "test")]
    #[test]
    fn test_list_payments() {
        // setup_logger();
        let (url, port, _electrsd, bitcoind) = bootstrap_electrs();
        generate(&bitcoind, 100);

        let look_ahead = 20;

        let dir = TempDir::new().unwrap();
        let mut path = dir.path().to_path_buf();
        path.push(".bwk");
        maybe_create_dir(&path);
        let path = path.parent().unwrap().to_path_buf();

        let mnemonic = Mnemonic::generate(12).unwrap();
        let mut config = Config::new(
            Some(mnemonic.to_string()),
            "account_dir".to_string(),
            bitcoin::Network::Regtest,
            ScriptType::Segwit(ChildNumber::from_hardened_idx(0).unwrap()),
            path,
            ".bwk".to_string(),
            Some(PersistenceKind::Json),
        )
        .unwrap();
        config.scanner.network = Network::Regtest;
        config.scanner.look_ahead = look_ahead;
        config.set_electrum_url(url.clone());
        config.set_electrum_port(port.to_string());
        config.set_mnemonic(mnemonic.to_string());
        let mut account = Account::new(config);
        sleep(Duration::from_millis(300));
        let mut builder = account.tx_builder();

        let blocks = receive(&mut account, &bitcoind, 200_000);
        wait_until_timeout(
            || {
                let coins = account.scanner().coins();
                coins.len() == 1
            },
            block_wait(blocks),
        );
        let (_, blocks) = spend(
            &mut account,
            &mut builder,
            &bitcoind,
            100_000,
            &mnemonic.to_string(),
        );
        wait_until_timeout(
            || {
                let payments = account.scanner().payment_history();
                payments.len() == 2
            },
            block_wait(blocks),
        );

        let payments = account.scanner().payment_history();
        assert_eq!(2, payments.len());
        let sorted = sort_payments(&payments);
        assert_eq!(sorted, (1, 1));

        // Every confirmed payment gets a block timestamp from the listener.
        wait_until_timeout(
            || {
                account
                    .scanner()
                    .payment_history()
                    .iter()
                    .filter(|p| p.height.is_some())
                    .all(|p| p.timestamp.is_some_and(|t| t > 0))
            },
            block_wait(5),
        );
        let confirmed: Vec<_> = account
            .scanner()
            .payment_history()
            .into_iter()
            .filter(|p| p.height.is_some())
            .collect();
        assert!(!confirmed.is_empty(), "expected a confirmed payment");
        for p in &confirmed {
            assert!(
                p.timestamp.is_some_and(|t| t > 0),
                "confirmed payment {} should have a block timestamp",
                p.txid
            );
        }
    }

    #[cfg(feature = "test")]
    #[test]
    fn test_electrum_restart() {
        let (url, port, _electrsd, bitcoind) = bootstrap_electrs();
        generate(&bitcoind, 100);

        let dir = TempDir::new().unwrap();
        let mut path = dir.path().to_path_buf();
        path.push(".bwk");
        maybe_create_dir(&path);
        let path = path.parent().unwrap().to_path_buf();

        let mnemonic = Mnemonic::generate(12).unwrap();
        let mut config = Config::new(
            Some(mnemonic.to_string()),
            "account_dir".to_string(),
            bitcoin::Network::Regtest,
            ScriptType::Segwit(ChildNumber::from_hardened_idx(0).unwrap()),
            path,
            ".bwk".to_string(),
            Some(PersistenceKind::Json),
        )
        .unwrap();
        config.scanner.network = Network::Regtest;
        config.scanner.look_ahead = 20;
        config.set_electrum_url(url);
        config.set_electrum_port(port.to_string());
        config.set_mnemonic(mnemonic.to_string());
        let mut account = Account::new(config);
        let notif = account.receiver().expect("receiver");
        sleep(Duration::from_millis(300));

        // Blocks until a notification matching `want` arrives (drain first so
        // the match is post-restart).
        let wait_notif =
            |notif: &mpsc::Receiver<Notification>, want: fn(&Notification) -> bool| -> bool {
                let deadline = std::time::Instant::now() + Duration::from_secs(15);
                while std::time::Instant::now() < deadline {
                    if let Ok(n) = notif.recv_timeout(Duration::from_millis(200)) {
                        if want(&n) {
                            return true;
                        }
                    }
                }
                false
            };
        let is_started =
            |n: &Notification| matches!(n, Notification::Electrum(TxListenerNotif::Started));
        let is_stopped = |n: &Notification| match n {
            Notification::Electrum(TxListenerNotif::Disconnected) => {
                panic!("a requested stop was reported as a dropped connection")
            }
            n => matches!(n, Notification::Electrum(TxListenerNotif::Stopped)),
        };

        // The listener works before any restart.
        let blocks = receive(&mut account, &bitcoind, 200_000);
        wait_coins_verified(&account, 1, block_wait(blocks));

        // stop marks the account offline and the listener emits Stopped; a
        // following start restarts it in place (no panic, fresh Started) and the
        // statuses store handed back through the channel keeps the wallet tracked.
        while notif.try_recv().is_ok() {}
        account.stop_electrum();
        assert!(
            account.electrum_offline(),
            "stop_electrum did not mark offline"
        );
        assert!(
            wait_notif(&notif, is_stopped),
            "listener did not emit Stopped"
        );
        account.start_electrum();
        assert!(
            wait_notif(&notif, is_started),
            "listener did not restart on stop+start"
        );
        wait_until_timeout(|| !account.electrum_offline(), 15);
        let blocks = receive(&mut account, &bitcoind, 150_000);
        wait_coins_verified(&account, 2, block_wait(blocks));

        // restart_electrum() (the in-place path) behaves the same.
        while notif.try_recv().is_ok() {}
        account.restart_electrum();
        assert!(
            wait_notif(&notif, is_started),
            "listener did not restart on restart_electrum"
        );
        let blocks = receive(&mut account, &bitcoind, 120_000);
        wait_coins_verified(&account, 3, block_wait(blocks));
    }

    #[test]
    fn test_persist_payments() {
        use rand::random;

        // setup_logger();
        let (url, port, _electrsd, bitcoind) = bootstrap_electrs();
        generate(&bitcoind, 100);

        let look_ahead = 20;

        let dir = TempDir::new().unwrap();
        let mut path = dir.path().to_path_buf();
        path.push(".bwk");
        maybe_create_dir(&path);
        let path = path.parent().unwrap().to_path_buf();

        let mnemonic = Mnemonic::generate(12).unwrap();
        let mut config = Config::new(
            Some(mnemonic.to_string()),
            "account_dir".to_string(),
            bitcoin::Network::Regtest,
            ScriptType::Segwit(ChildNumber::from_hardened_idx(0).unwrap()),
            path,
            ".bwk".to_string(),
            Some(PersistenceKind::Json),
        )
        .unwrap();
        config.scanner.network = Network::Regtest;
        config.scanner.look_ahead = look_ahead;
        config.set_electrum_url(url.clone());
        config.set_electrum_port(port.to_string());
        config.set_mnemonic(mnemonic.to_string());
        let saved_config = config.clone();
        // Scoped so `builder` and `account` drop in reverse
        // declaration order at the closing brace, the tx_builder
        // holds Arc<Mutex<CoinStore>> clones that would otherwise
        // keep the backend (and its DirLock on the account dir)
        // alive past account's explicit drop.
        {
            let mut account = Account::new(config);
            sleep(Duration::from_millis(300));
            let mut builder = account.tx_builder();

            let mut prev_blocks = receive(&mut account, &bitcoind, 100_000_000);
            for _ in 0..15 {
                wait_until_timeout(
                    || !account.scanner().spendable_coins().coins.is_empty(),
                    block_wait(prev_blocks),
                );
                sleep(Duration::from_millis(1000));
                let coins = account.scanner().spendable_coins();
                let balance = coins
                    .coins
                    .into_iter()
                    .fold(0, |a, (_, c)| a + c.txout.value.to_sat());
                assert!(balance > 1_100_000);
                let pay: bool = random();
                if pay {
                    let blocks: u32 = random_range(1..5);
                    let addr = bitcoind
                        .client
                        .get_new_address(None, None)
                        .unwrap()
                        .assume_checked();
                    let amount = random_range(10_000..1_000_000);
                    // The wallet may not have synced a prior spend yet (electrum lag
                    // under CI load), so a freshly built tx can select an already
                    // spent coin (-25 bad-txns-inputs-missingorspent). Rebuild from
                    // the wallet's current coins and retry, letting sync catch up,
                    // until bitcoind accepts it.
                    let mut attempt = 0;
                    loop {
                        let mut psbt = builder.pay(amount, addr.clone(), 1000).unwrap();
                        sign_with_mnemonic(
                            &mut psbt,
                            account.scanner().network(),
                            &mnemonic.to_string(),
                            account.scanner().wallet_descriptor(),
                        );
                        let tx = account.finalize(&mut psbt).unwrap();
                        match bitcoind.client.send_raw_transaction(&tx) {
                            Ok(_) => break,
                            Err(_) if attempt < 30 => {
                                attempt += 1;
                                sleep(Duration::from_millis(500));
                            }
                            Err(e) => {
                                panic!("send_raw_transaction failed after {attempt} retries: {e:?}")
                            }
                        }
                    }
                    generate(&bitcoind, blocks);
                    prev_blocks = blocks;
                } else {
                    prev_blocks = receive(&mut account, &bitcoind, random_range(10_000..1_000_000));
                }
            }
            // Wait for the actual target (1 initial receive + 15 loop
            // iterations = 16 payments) rather than `len() == 15` plus a
            // 3 s grace. Use an absolute 120 s budget here: after 15
            // iterations of generate-and-index, the listener thread can
            // be queued up well past `block_wait(prev_blocks)`'s 30 s
            // floor under CI / CPU pressure.
            wait_until_timeout(|| account.scanner().payment_history().len() >= 16, 120);
            let payments = account.scanner().payment_history();
            assert_eq!(payments.len(), 16);
        }

        let account: Account = Account::new(saved_config);
        sleep(Duration::from_millis(300));
        let payments = account.scanner().payment_history();
        assert_eq!(payments.len(), 16);
    }

    #[cfg(feature = "musig")]
    const COSIGNER_PATH: &str = "m/87'/1'/0'/2";
    #[cfg(feature = "musig")]
    const MUSIG_TIMEOUT: u64 = 120;

    /// A hot signer and its `[fp/87'/1'/0'/2]tpub` cosigner text.
    #[cfg(feature = "musig")]
    struct Cosigner {
        signer: HotSigner,
        text: String,
    }

    #[cfg(feature = "musig")]
    fn musig_cosigners(n: usize) -> Vec<Cosigner> {
        (0..n)
            .map(|_| {
                let mnemonic = Mnemonic::generate(12).unwrap().to_string();
                let signer = HotSigner::new_from_mnemonics(Network::Regtest, &mnemonic).unwrap();
                let text = signer
                    .xpub(&DerivationPath::from_str(COSIGNER_PATH).unwrap())
                    .to_string();
                Cosigner { signer, text }
            })
            .collect()
    }

    /// A watch-only account of the descriptor `text`, under `dir`.
    #[cfg(feature = "musig")]
    fn musig_account(text: &str, url: &str, port: u16, dir: &TempDir) -> Account {
        maybe_create_dir(&dir.path().join(".bwk"));
        let mut config = Config::new_from_descriptor(
            None,
            "musig".to_string(),
            Network::Regtest,
            text,
            dir.path().to_path_buf(),
            ".bwk".to_string(),
            Some(PersistenceKind::Json),
        )
        .unwrap();
        config.scanner.look_ahead = 20;
        config.set_electrum_url(url.to_string());
        config.set_electrum_port(port.to_string());
        Account::new(config)
    }

    /// Pays `sats` to a new receive address, mines it and waits for the coin.
    #[cfg(feature = "musig")]
    fn fund(account: &mut Account, bitcoind: &BitcoinD, sats: u64) -> OutPoint {
        let address = account.scanner_mut().new_recv_addr().unwrap();
        let txid = send_to_address(bitcoind, &address, Amount::from_sat(sats));
        generate(bitcoind, 1);
        let confirmed = || {
            account
                .scanner()
                .coins()
                .values()
                .find(|entry| entry.coin.outpoint.txid == txid && entry.coin.height.is_some())
                .map(|entry| entry.coin.outpoint)
        };
        wait_until_timeout(|| confirmed().is_some(), MUSIG_TIMEOUT);
        confirmed().unwrap()
    }

    /// Waits until the account's header chain reaches bitcoind's tip.
    #[cfg(feature = "musig")]
    fn wait_tip(account: &Account, bitcoind: &BitcoinD) {
        let height = get_block_height(bitcoind);
        wait_until_timeout(
            || {
                account
                    .header_store()
                    .is_some_and(|store| store.tip() == Some(height))
            },
            MUSIG_TIMEOUT,
        );
    }

    /// A regtest musig account, its cosigners (each registered on the account
    /// descriptor) and its funded coins. The account drops before its directory and
    /// the daemons.
    #[cfg(feature = "musig")]
    struct MusigWallet {
        account: Account,
        cosigners: Vec<Cosigner>,
        coins: Vec<OutPoint>,
        _dir: TempDir,
        _electrsd: ElectrsD,
        bitcoind: TestBitcoinD,
    }

    #[cfg(feature = "musig")]
    impl MusigWallet {
        /// `n` cosigners, the account of `policy` over their texts, and one coin of
        /// 100_000 sats per entry of `coins`, each at its own receive index.
        fn new(n: usize, policy: fn(&[Cosigner]) -> String, coins: usize) -> Self {
            let (url, port, electrsd, bitcoind) = bootstrap_electrs();
            generate(&bitcoind, 100);
            let mut cosigners = musig_cosigners(n);
            let dir = TempDir::new().unwrap();
            let mut account = musig_account(&policy(&cosigners), &url, port, &dir);
            for cosigner in &mut cosigners {
                cosigner
                    .signer
                    .inner_register_descriptor(account.descriptor());
            }
            let coins = (0..coins)
                .map(|_| fund(&mut account, &bitcoind, 100_000))
                .collect();
            MusigWallet {
                account,
                cosigners,
                coins,
                _dir: dir,
                _electrsd: electrsd,
                bitcoind,
            }
        }

        /// Spends every coin to an external address, change back to the account.
        fn psbt(&self) -> Psbt {
            let mut builder = self.account.tx_builder();
            builder.new_template();
            builder.tx_template.inputs = scanner_coins(self);
            builder.dummy_external_output(50_000);
            builder.generate().unwrap()
        }

        /// One signing call by each of `signers`, in order.
        fn round(&self, psbt: &mut Psbt, signers: &[usize]) {
            let descriptor = self.account.descriptor();
            for signer in signers {
                self.cosigners[*signer]
                    .signer
                    .inner_sign(psbt, descriptor.as_miniscript().unwrap())
                    .unwrap();
            }
        }

        fn status(&self, psbt: &Psbt) -> MusigRound {
            self.account.musig_status(psbt).unwrap().round
        }

        fn fingerprint(&self, cosigner: usize) -> bitcoin::bip32::Fingerprint {
            self.cosigners[cosigner].signer.fingerprint()
        }

        /// Broadcasts `tx`, mines a block and checks the block holds it.
        fn mine(&self, tx: &Transaction) {
            let txid = self.bitcoind.client.send_raw_transaction(tx).unwrap();
            generate(&self.bitcoind, 1);
            let tip = self.bitcoind.client.get_best_block_hash().unwrap();
            let block = self.bitcoind.client.get_block(&tip).unwrap();
            assert!(block.txdata.iter().any(|tx| tx.compute_txid() == txid));
        }
    }

    /// `tr(musig(A,B)/<0;1>/*)`.
    #[cfg(feature = "musig")]
    fn two_of_two(c: &[Cosigner]) -> String {
        format!("tr(musig({},{})/<0;1>/*)", c[0].text, c[1].text)
    }

    /// `tr(D/<0;1>/*,{pk(musig(A,B)/<0;1>/*),{pk(musig(A,C)/<0;1>/*),pk(musig(B,C)/<0;1>/*)}})`.
    #[cfg(feature = "musig")]
    fn two_of_three(c: &[Cosigner]) -> String {
        format!(
            "tr({}/<0;1>/*,{{pk(musig({},{})/<0;1>/*),{{pk(musig({},{})/<0;1>/*),pk(musig({},{})/<0;1>/*)}}}})",
            c[3].text, c[0].text, c[1].text, c[0].text, c[2].text, c[1].text, c[2].text
        )
    }

    /// `tr(D/<0;1>/*,{pk(musig(A,B)/<0;1>/*),and_v(v:pk(C/<0;1>/*),older(10))})`.
    #[cfg(feature = "musig")]
    fn musig_or_timelocked(c: &[Cosigner]) -> String {
        format!(
            "tr({}/<0;1>/*,{{pk(musig({},{})/<0;1>/*),and_v(v:pk({}/<0;1>/*),older(10))}})",
            c[3].text, c[0].text, c[1].text, c[2].text
        )
    }

    /// An xpub whose public key is the BIP-341 NUMS point.
    #[cfg(feature = "musig")]
    fn nums_xpub() -> Xpub {
        Xpub {
            network: NetworkKind::Test,
            depth: 0,
            parent_fingerprint: Default::default(),
            child_number: ChildNumber::from_normal_idx(0).unwrap(),
            public_key: bip341_nums(),
            chain_code: ChainCode::from([7; 32]),
        }
    }

    /// bwk-bup's shape: `tr(NUMS/<2147483646;2147483647>/*,pk(A/<512;513>/*))`, the
    /// internal key an xpub whose public key is the BIP-341 NUMS point.
    #[cfg(feature = "musig")]
    fn nums_internal_key(c: &[Cosigner]) -> String {
        format!(
            "tr({}/<2147483646;2147483647>/*,pk({}/<512;513>/*))",
            nums_xpub(),
            c[0].text
        )
    }

    #[cfg(feature = "musig")]
    #[test]
    fn nums_leaf_with_a_branch_without_signature_is_spendable() {
        let nums = nums_xpub();
        let leaf = |text: String| Miniscript::<WalletKey, Tap>::from_str_insane(&text).unwrap();
        assert!(is_unspendable_leaf(&leaf(format!("pk({nums}/<0;1>/*)"))));
        assert!(!is_unspendable_leaf(&leaf(format!(
            "or_d(pk({nums}/<0;1>/*),older(10))"
        ))));
    }

    #[cfg(feature = "musig")]
    #[test]
    fn odd_y_nums_is_nums() {
        let (x_only, _) = bip341_nums().x_only_public_key();
        let odd = bitcoin::PublicKey::new(bitcoin::secp256k1::PublicKey::from_x_only_public_key(
            x_only,
            bitcoin::key::Parity::Odd,
        ));
        assert_eq!(odd.to_bytes()[0], 0x03);
        let odd_xpub = Xpub {
            public_key: odd.inner,
            ..nums_xpub()
        };
        let leaf = |text: String| Miniscript::<WalletKey, Tap>::from_str_insane(&text).unwrap();
        assert!(is_unspendable_leaf(&leaf(format!("pk({odd})"))));
        assert!(is_unspendable_leaf(&leaf(format!(
            "pk({odd_xpub}/<0;1>/*)"
        ))));
        assert!(is_unspendable_leaf(&leaf(format!("pk({odd_xpub}/0/*)"))));
    }

    /// bwk-bup's PrimaryOnly 2-of-3 over A, B, C: a NUMS internal key, the three
    /// musig pair leaves and one `pk(NUMS)` padding leaf.
    #[cfg(feature = "musig")]
    fn bup_primary_only_two_of_three(c: &[Cosigner]) -> String {
        let path = DerivationPath::from_str(COSIGNER_PATH).unwrap();
        let keys = c
            .iter()
            .map(|cosigner| {
                let xpub = cosigner.signer.xpub(&path);
                OXpub::new(Some(xpub.origin), xpub.xkey)
            })
            .collect();
        let mut policy = Policy::new_tr(
            vec![Path::new(
                Semantic::Multi { keys, threshold: 2 },
                Locktime::None,
                TapPosition::TapTree(vec![]),
            )],
            PolicyType::PrimaryOnly,
        )
        .unwrap();
        musig_descriptor_to_string(policy.compile().unwrap(), false)
    }

    /// `restricted` keeps every key origin of `before`, each with only the hash of
    /// its input's one leaf left, or none for a key outside it: the keys of `inside`
    /// all have the hash, the keys of `outside` none.
    #[cfg(feature = "musig")]
    fn assert_leaf_origins(
        before: &Psbt,
        restricted: &Psbt,
        inside: &[Fingerprint],
        outside: &[Fingerprint],
    ) {
        for (before, after) in before.inputs.iter().zip(&restricted.inputs) {
            let kept: Vec<TapLeafHash> = after
                .tap_scripts
                .values()
                .map(|(script, version)| TapLeafHash::from_script(script, *version))
                .collect();
            assert_eq!(kept.len(), 1);
            assert_eq!(
                after.tap_key_origins.keys().collect::<Vec<_>>(),
                before.tap_key_origins.keys().collect::<Vec<_>>()
            );
            for (key, (leaf_hashes, (fingerprint, path))) in &after.tap_key_origins {
                let (before_hashes, before_source) = &before.tap_key_origins[key];
                assert_eq!(&(*fingerprint, path.clone()), before_source);
                if inside.contains(fingerprint) {
                    assert_eq!(leaf_hashes, &kept);
                }
                if outside.contains(fingerprint) {
                    assert!(leaf_hashes.is_empty());
                    assert!(!before_hashes.is_empty());
                }
            }
        }
    }

    #[cfg(feature = "musig")]
    #[test]
    fn spend_leaves_lists_musig_key_path() {
        let wallet = MusigWallet::new(2, two_of_two, 1);
        let leaves = wallet.account.spend_leaves(&wallet.coins).unwrap();
        assert_eq!(leaves.len(), 1);
        assert_eq!(leaves[0].path, SpendPath::KeyPath);
        assert!(leaves[0].spendable);
        assert_eq!(
            leaves[0].signers,
            vec![wallet.fingerprint(0), wallet.fingerprint(1)]
        );
    }

    #[cfg(feature = "musig")]
    #[test]
    fn spend_variants_funded_witness_bounds() {
        for leaf in [false, true] {
            let wallet = MusigWallet::new(4, two_of_three, 1);
            let exported = wallet.account.spend_variants(&wallet.coins[0]).unwrap();
            let variant = &exported.variants[usize::from(leaf)];
            let mut psbt = wallet.psbt();
            let (_, (_, index)) = wallet.account.bip32_coin(&wallet.coins[0]).unwrap();
            bwk_descriptor::spend::restrict_variant(
                &exported.descriptor,
                0,
                index,
                &variant.id,
                &mut psbt,
                0,
            )
            .unwrap();
            if leaf {
                wallet.round(&mut psbt, &[0, 1]);
                wallet.round(&mut psbt, &[0, 1]);
            } else {
                wallet.round(&mut psbt, &[3]);
            }
            let tx = wallet.account.finalize(&mut psbt).unwrap();
            assert!(tx.input[0].witness.size() as u64 <= variant.satisfaction_wu);
            assert!(!tx.input[0].witness.is_empty());
            wallet.mine(&tx);
        }
    }

    #[cfg(feature = "musig")]
    #[test]
    fn nums_internal_key_has_no_key_path() {
        let wallet = MusigWallet::new(1, nums_internal_key, 1);
        let leaves = wallet.account.spend_leaves(&wallet.coins).unwrap();
        assert_eq!(leaves.len(), 1);
        assert!(matches!(leaves[0].path, SpendPath::Leaf(_)));
        assert_eq!(leaves[0].signers, vec![wallet.fingerprint(0)]);
        assert!(leaves[0].spendable);

        let mut psbt = wallet.psbt();
        let before = psbt.clone();
        assert!(matches!(
            wallet
                .account
                .restrict_spend_path(&mut psbt, SpendPath::KeyPath),
            Err(Error::UnspendableKeyPath)
        ));
        assert_eq!(psbt, before);

        wallet
            .account
            .restrict_spend_path(&mut psbt, leaves[0].path)
            .unwrap();
        wallet.round(&mut psbt, &[0]);
        let tx = wallet.account.finalize(&mut psbt).unwrap();
        wallet.mine(&tx);
    }

    #[cfg(feature = "musig")]
    #[test]
    fn padding_leaf_is_not_a_spend_path() {
        let wallet = MusigWallet::new(3, bup_primary_only_two_of_three, 1);
        let leaves = wallet.account.spend_leaves(&wallet.coins).unwrap();
        let signers: Vec<_> = leaves.iter().map(|leaf| leaf.signers.clone()).collect();
        let (a, b, c) = (
            wallet.fingerprint(0),
            wallet.fingerprint(1),
            wallet.fingerprint(2),
        );
        assert_eq!(signers, vec![vec![a, b], vec![a, c], vec![b, c]]);
        assert!(leaves
            .iter()
            .all(|leaf| matches!(leaf.path, SpendPath::Leaf(_)) && leaf.spendable));

        let mut psbt = wallet.psbt();
        let hashes: BTreeSet<TapLeafHash> = psbt.inputs[0]
            .tap_scripts
            .values()
            .map(|(script, version)| TapLeafHash::from_script(script, *version))
            .collect();
        assert_eq!(hashes.len(), 4);
        let listed: BTreeSet<TapLeafHash> = leaves
            .iter()
            .map(|leaf| match leaf.path {
                SpendPath::Leaf(hash) => hash,
                SpendPath::KeyPath => unreachable!(),
            })
            .collect();
        let padding: Vec<_> = hashes.difference(&listed).collect();
        assert_eq!(padding.len(), 1);

        let before = psbt.clone();
        assert!(matches!(
            wallet
                .account
                .restrict_spend_path(&mut psbt, SpendPath::Leaf(*padding[0])),
            Err(Error::UnspendableLeaf)
        ));
        assert_eq!(psbt, before);

        // Each listed leaf still resolves to itself.
        for leaf in &leaves {
            let mut restricted = before.clone();
            wallet
                .account
                .restrict_spend_path(&mut restricted, leaf.path)
                .unwrap();
            let kept: Vec<_> = restricted.inputs[0]
                .tap_scripts
                .values()
                .map(|(script, version)| {
                    SpendPath::Leaf(TapLeafHash::from_script(script, *version))
                })
                .collect();
            assert_eq!(kept, vec![leaf.path]);
        }

        wallet
            .account
            .restrict_spend_path(&mut psbt, leaves[2].path)
            .unwrap();
        assert_leaf_origins(&before, &psbt, &[b, c], &[a]);
        wallet.round(&mut psbt, &[1, 2]);
        wallet.round(&mut psbt, &[1, 2]);
        assert_eq!(wallet.status(&psbt), MusigRound::Ready);
        let tx = wallet.account.finalize(&mut psbt).unwrap();
        wallet.mine(&tx);
    }

    #[cfg(feature = "musig")]
    #[test]
    fn musig_key_path_spend_two_of_two() {
        let wallet = MusigWallet::new(2, two_of_two, 1);
        let mut psbt = wallet.psbt();
        wallet
            .account
            .restrict_spend_path(&mut psbt, SpendPath::KeyPath)
            .unwrap();
        for input in &psbt.inputs {
            let cosigners = input
                .tap_key_origins
                .values()
                .filter(|(_, (fingerprint, _))| {
                    [wallet.fingerprint(0), wallet.fingerprint(1)].contains(fingerprint)
                })
                .count();
            assert_eq!(cosigners, 2);
            assert_eq!(musig_input_participants_all(input).unwrap().len(), 1);
        }
        assert_eq!(wallet.status(&psbt), MusigRound::Nonces);

        wallet.round(&mut psbt, &[0, 1]);
        assert_eq!(wallet.status(&psbt), MusigRound::PartialSigs);
        wallet.round(&mut psbt, &[0, 1]);
        assert_eq!(wallet.status(&psbt), MusigRound::Ready);

        let tx = wallet.account.finalize(&mut psbt).unwrap();
        wallet.mine(&tx);
    }

    #[cfg(feature = "musig")]
    #[test]
    fn musig_two_of_three_leaf_spend() {
        let wallet = MusigWallet::new(4, two_of_three, 2);
        let leaves = wallet.account.spend_leaves(&wallet.coins).unwrap();
        assert_eq!(leaves.len(), 4);
        assert_eq!(leaves[0].path, SpendPath::KeyPath);
        assert_eq!(leaves[0].signers, vec![wallet.fingerprint(3)]);
        let ab = vec![wallet.fingerprint(0), wallet.fingerprint(1)];
        let ab_leaves: Vec<_> = leaves.iter().filter(|leaf| leaf.signers == ab).collect();
        assert_eq!(ab_leaves.len(), 1);
        assert!(ab_leaves[0].spendable);
        assert!(matches!(ab_leaves[0].path, SpendPath::Leaf(_)));

        let mut psbt = wallet.psbt();
        let before = psbt.clone();
        wallet
            .account
            .restrict_spend_path(&mut psbt, ab_leaves[0].path)
            .unwrap();
        for input in &psbt.inputs {
            assert_eq!(input.tap_scripts.len(), 1);
            assert_eq!(musig_input_participants_all(input).unwrap().len(), 1);
        }
        assert_leaf_origins(&before, &psbt, &ab, &[wallet.fingerprint(2)]);
        // The two inputs sit at different indexes: same leaf, different hashes.
        let hashes: BTreeSet<TapLeafHash> = psbt
            .inputs
            .iter()
            .flat_map(|input| input.tap_scripts.values())
            .map(|(script, version)| TapLeafHash::from_script(script, *version))
            .collect();
        assert_eq!(hashes.len(), 2);

        assert_eq!(wallet.status(&psbt), MusigRound::Nonces);
        wallet.round(&mut psbt, &[0, 1]);
        assert_eq!(wallet.status(&psbt), MusigRound::PartialSigs);
        wallet.round(&mut psbt, &[0, 1]);
        assert_eq!(wallet.status(&psbt), MusigRound::Ready);

        let tx = wallet.account.finalize(&mut psbt).unwrap();
        wallet.mine(&tx);
    }

    #[cfg(feature = "musig")]
    #[test]
    fn spend_relative_timelocked_leaf_after_delay() {
        let wallet = MusigWallet::new(4, musig_or_timelocked, 1);
        let leaves = || {
            wait_tip(&wallet.account, &wallet.bitcoind);
            wallet.account.spend_leaves(&wallet.coins).unwrap()
        };
        let ab = vec![wallet.fingerprint(0), wallet.fingerprint(1)];
        let check = |timelocked_spendable: bool| {
            let leaves = leaves();
            assert_eq!(leaves.len(), 3);
            assert_eq!(leaves[0].path, SpendPath::KeyPath);
            assert!(leaves[0].spendable);
            assert_eq!(leaves[1].signers, ab);
            assert_eq!(leaves[1].relative, None);
            assert!(leaves[1].spendable);
            assert_eq!(leaves[2].signers, vec![wallet.fingerprint(2)]);
            assert_eq!(leaves[2].relative, Some(10));
            assert_eq!(leaves[2].absolute, None);
            assert_eq!(leaves[2].spendable, timelocked_spendable);
        };

        // Confirmed at height h: an older(10) spend can be mined at h + 10.
        check(false);
        generate(&wallet.bitcoind, 8);
        check(false);

        let timelocked = leaves()[2].path;
        let mut psbt = wallet.psbt();
        wallet
            .account
            .restrict_spend_path(&mut psbt, timelocked)
            .unwrap();
        assert_eq!(
            psbt.unsigned_tx.input[0].sequence,
            Sequence::from_height(10)
        );
        wallet.round(&mut psbt, &[2]);
        let tx = wallet.account.finalize(&mut psbt).unwrap();
        // One block early: not BIP-68 final yet.
        let early = wallet
            .bitcoind
            .client
            .send_raw_transaction(&tx)
            .unwrap_err();
        assert!(format!("{early:?}").contains("non-BIP68-final"));

        generate(&wallet.bitcoind, 1);
        check(true);
        // No coin to measure the delay from: never spendable.
        let without_coins = wallet.account.spend_leaves(&[]).unwrap();
        assert_eq!(without_coins[2].relative, Some(10));
        assert!(!without_coins[2].spendable);
        assert!(without_coins[1].spendable);
        wallet.mine(&tx);
    }

    /// The `after()` height of [`musig_or_after`], above the funded coin's.
    #[cfg(feature = "musig")]
    const AFTER_HEIGHT: u32 = 250;

    /// `tr(D/<0;1>/*,{pk(musig(A,B)/<0;1>/*),and_v(v:pk(C/<0;1>/*),after(250))})`.
    #[cfg(feature = "musig")]
    fn musig_or_after(c: &[Cosigner]) -> String {
        format!(
            "tr({}/<0;1>/*,{{pk(musig({},{})/<0;1>/*),and_v(v:pk({}/<0;1>/*),after({AFTER_HEIGHT}))}})",
            c[3].text, c[0].text, c[1].text, c[2].text
        )
    }

    #[cfg(feature = "musig")]
    #[test]
    fn spend_absolute_timelocked_leaf_at_height() {
        let wallet = MusigWallet::new(4, musig_or_after, 1);
        let leaves = |outpoints: &[OutPoint]| {
            wait_tip(&wallet.account, &wallet.bitcoind);
            wallet.account.spend_leaves(outpoints).unwrap()
        };
        let check = |spendable: bool| {
            for outpoints in [&wallet.coins[..], &[]] {
                let leaves = leaves(outpoints);
                assert_eq!(leaves.len(), 3);
                assert_eq!(leaves[2].signers, vec![wallet.fingerprint(2)]);
                assert_eq!(leaves[2].relative, None);
                assert_eq!(leaves[2].absolute, Some(AFTER_HEIGHT));
                assert_eq!(leaves[2].spendable, spendable);
            }
        };

        let height = get_block_height(&wallet.bitcoind);
        assert!(height < AFTER_HEIGHT - 1);
        generate(&wallet.bitcoind, AFTER_HEIGHT - 1 - height);
        check(false);

        let timelocked = leaves(&wallet.coins)[2].path;
        let mut psbt = wallet.psbt();
        wallet
            .account
            .restrict_spend_path(&mut psbt, timelocked)
            .unwrap();
        assert_eq!(
            psbt.unsigned_tx.lock_time,
            absolute::LockTime::from_height(AFTER_HEIGHT).unwrap()
        );
        assert!(psbt
            .unsigned_tx
            .input
            .iter()
            .all(|txin| !txin.sequence.is_final()));
        wallet.round(&mut psbt, &[2]);
        let tx = wallet.account.finalize(&mut psbt).unwrap();
        // Tip at AFTER_HEIGHT - 1: the next block cannot hold it yet.
        let early = wallet
            .bitcoind
            .client
            .send_raw_transaction(&tx)
            .unwrap_err();
        assert!(format!("{early:?}").contains("non-final"));

        generate(&wallet.bitcoind, 1);
        check(true);
        wallet.mine(&tx);
    }

    #[cfg(feature = "musig")]
    #[test]
    fn restrict_spend_path_refuses_unknown_leaf() {
        let wallet = MusigWallet::new(4, two_of_three, 2);
        let mut psbt = wallet.psbt();
        let before = psbt.clone();
        assert!(matches!(
            wallet
                .account
                .restrict_spend_path(&mut psbt, SpendPath::Leaf(TapLeafHash::all_zeros())),
            Err(Error::UnknownSpendPath)
        ));
        assert_eq!(psbt, before);
    }

    #[cfg(feature = "musig")]
    #[test]
    fn restrict_spend_path_key_path_drops_leaves() {
        let wallet = MusigWallet::new(4, two_of_three, 2);
        let mut psbt = wallet.psbt();
        for input in &psbt.inputs {
            assert_eq!(input.tap_scripts.len(), 3);
            assert_eq!(musig_input_participants_all(input).unwrap().len(), 3);
        }
        let before = psbt.clone();
        wallet
            .account
            .restrict_spend_path(&mut psbt, SpendPath::KeyPath)
            .unwrap();
        for (input, before) in psbt.inputs.iter().zip(&before.inputs) {
            assert!(input.tap_scripts.is_empty());
            // The internal key D is plain: no aggregate is left.
            assert!(musig_input_participants_all(input).unwrap().is_empty());
            // Every origin stays (a Coldcard needs them all), none with a leaf hash.
            assert_eq!(
                input.tap_key_origins.keys().collect::<Vec<_>>(),
                before.tap_key_origins.keys().collect::<Vec<_>>()
            );
            let fingerprints: BTreeSet<Fingerprint> = input
                .tap_key_origins
                .values()
                .map(|(leaf_hashes, (fingerprint, _))| {
                    assert!(leaf_hashes.is_empty());
                    *fingerprint
                })
                .collect();
            for cosigner in 0..4 {
                assert!(fingerprints.contains(&wallet.fingerprint(cosigner)));
            }
        }
    }

    /// The scanner's coins of `wallet`.
    #[cfg(feature = "musig")]
    fn scanner_coins(wallet: &MusigWallet) -> Vec<Coin> {
        wallet
            .coins
            .iter()
            .map(|outpoint| wallet.account.scanner().get_coin(outpoint).unwrap())
            .collect()
    }

    /// `spend_leaves_for` and `restrict_spend_path_for` on the scanner's coins and tip
    /// give what `spend_leaves` and `restrict_spend_path` give, on a wallet of `policy`
    /// over `n` cosigners and two coins.
    #[cfg(feature = "musig")]
    fn assert_explicit_coins_match_the_scanner(n: usize, policy: fn(&[Cosigner]) -> String) {
        let wallet = MusigWallet::new(n, policy, 2);
        wait_tip(&wallet.account, &wallet.bitcoind);
        let tip = wallet.account.header_store().unwrap().tip();
        let coins = scanner_coins(&wallet);
        let leaves = wallet.account.spend_leaves(&wallet.coins).unwrap();
        assert_eq!(
            wallet.account.spend_leaves_for(&coins, tip).unwrap(),
            leaves
        );
        assert_eq!(
            wallet.account.spend_leaves_for(&[], tip).unwrap(),
            wallet.account.spend_leaves(&[]).unwrap()
        );
        let before = wallet.psbt();
        for leaf in &leaves {
            let mut scanner = before.clone();
            wallet
                .account
                .restrict_spend_path(&mut scanner, leaf.path)
                .unwrap();
            let mut explicit = before.clone();
            wallet
                .account
                .restrict_spend_path_for(&mut explicit, leaf.path, &coins)
                .unwrap();
            assert_eq!(explicit, scanner);
        }
    }

    #[cfg(feature = "musig")]
    #[test]
    fn explicit_coins_match_the_scanner() {
        assert_explicit_coins_match_the_scanner(2, two_of_two);
        assert_explicit_coins_match_the_scanner(4, two_of_three);
        assert_explicit_coins_match_the_scanner(4, musig_or_timelocked);
        assert_explicit_coins_match_the_scanner(3, bup_primary_only_two_of_three);
    }

    /// Index of a change address past the scanner's look-ahead of 20.
    #[cfg(feature = "musig")]
    const UNSCANNED_INDEX: u32 = 50;

    #[cfg(feature = "musig")]
    #[test]
    fn spend_a_coin_the_scanner_does_not_know() {
        let wallet = MusigWallet::new(4, musig_or_timelocked, 1);
        let descriptor = wallet.account.scanner().descriptor();
        let script = derive_descriptor(&descriptor, KeyChain::Change, UNSCANNED_INDEX)
            .unwrap()
            .script_pubkey();
        let address = Address::from_script(&script, Network::Regtest).unwrap();
        let txid = send_to_address(&wallet.bitcoind, &address, Amount::from_sat(100_000));
        let funding = get_tx(&wallet.bitcoind, txid);
        generate(&wallet.bitcoind, 1);
        let height = get_block_height(&wallet.bitcoind);
        let vout = funding
            .output
            .iter()
            .position(|txout| txout.script_pubkey == script)
            .unwrap();
        let outpoint = OutPoint::new(txid, vout as u32);
        let coin = Coin {
            txout: funding.output[vout].clone(),
            outpoint,
            height: Some(u64::from(height)),
            spend_info: CoinSpendInfo::Bip32 {
                coin_path: (KeyChain::Change, UNSCANNED_INDEX),
                descriptor: descriptor.clone(),
            },
            ..scanner_coins(&wallet).remove(0)
        };
        wait_tip(&wallet.account, &wallet.bitcoind);
        assert!(wallet.account.scanner().get_coin(&outpoint).is_none());
        assert!(matches!(
            wallet.account.spend_leaves(&[outpoint]),
            Err(Error::Musig(_))
        ));

        // Confirmed at `height`: the older(10) leaf is spendable from tip height + 9.
        let ab = vec![wallet.fingerprint(0), wallet.fingerprint(1)];
        for (tip, timelocked) in [
            (None, false),
            (Some(height + 8), false),
            (Some(height + 9), true),
        ] {
            let leaves = wallet
                .account
                .spend_leaves_for(std::slice::from_ref(&coin), tip)
                .unwrap();
            assert_eq!(leaves.len(), 3);
            assert_eq!(leaves[1].signers, ab);
            assert!(leaves[1].spendable);
            assert_eq!(leaves[2].relative, Some(10));
            assert_eq!(leaves[2].spendable, timelocked);
        }
        let leaves = wallet
            .account
            .spend_leaves_for(std::slice::from_ref(&coin), Some(height))
            .unwrap();

        let silent_payment = Coin {
            spend_info: CoinSpendInfo::Sp { tweak: [0; 32] },
            ..coin.clone()
        };
        assert!(matches!(
            wallet
                .account
                .spend_leaves_for(std::slice::from_ref(&silent_payment), Some(height)),
            Err(Error::Musig(_))
        ));

        let mut builder = wallet.account.tx_builder();
        builder.new_template();
        builder.tx_template.inputs = vec![coin.clone()];
        builder.dummy_external_output(50_000);
        let mut psbt = builder.generate().unwrap();
        let before = psbt.clone();
        assert!(matches!(
            wallet
                .account
                .restrict_spend_path(&mut psbt, leaves[1].path),
            Err(Error::UnknownSpendPath)
        ));
        assert!(matches!(
            wallet.account.restrict_spend_path_for(
                &mut psbt,
                leaves[1].path,
                std::slice::from_ref(&silent_payment)
            ),
            Err(Error::UnknownSpendPath)
        ));
        assert_eq!(psbt, before);

        wallet
            .account
            .restrict_spend_path_for(&mut psbt, leaves[1].path, std::slice::from_ref(&coin))
            .unwrap();
        assert_eq!(psbt.inputs[0].tap_scripts.len(), 1);
        wallet.round(&mut psbt, &[0, 1]);
        wallet.round(&mut psbt, &[0, 1]);
        assert_eq!(wallet.status(&psbt), MusigRound::Ready);
        let tx = wallet.account.finalize(&mut psbt).unwrap();
        wallet.mine(&tx);
    }

    #[cfg(feature = "musig")]
    #[test]
    fn finalize_without_musig_signatures_fails_cleanly() {
        let wallet = MusigWallet::new(2, two_of_two, 1);
        let mut psbt = wallet.psbt();
        wallet.round(&mut psbt, &[0, 1]);
        assert_eq!(wallet.status(&psbt), MusigRound::PartialSigs);
        assert!(matches!(
            wallet.account.finalize(&mut psbt),
            Err(Error::Finalize(_))
        ));
    }

    /// `bases` followed by every hashcover backup of each, under its locktime.
    #[cfg(feature = "hashcover")]
    fn with_backups(mut bases: Vec<Path>) -> Vec<Path> {
        let backups: Vec<Path> = bases
            .iter()
            .flat_map(|base| {
                base.semantic().backups().into_iter().map(|semantic| {
                    Path::new(
                        semantic,
                        base.locktime().clone(),
                        TapPosition::TapTree(vec![]),
                    )
                })
            })
            .collect();
        bases.extend(backups);
        bases
    }

    /// `mr()` of a 2-of-2 musig() primary of `A` and `B` and a recovery by `C` after 10
    /// blocks, with every hashcover backup.
    #[cfg(feature = "hashcover")]
    fn hashcover_policy(signers: &[&HotSigner]) -> String {
        let path = DerivationPath::from_str(COSIGNER_PATH).unwrap();
        let keys: Vec<OXpub> = signers
            .iter()
            .map(|signer| {
                let xpub = signer.xpub(&path);
                OXpub::new(Some(xpub.origin), xpub.xkey)
            })
            .collect();
        let mut policy = Policy::new(
            with_backups(vec![
                Path::new(
                    Semantic::Multi {
                        keys: keys[..2].to_vec(),
                        threshold: 2,
                    },
                    Locktime::None,
                    TapPosition::TapTree(vec![]),
                ),
                Path::new(
                    Semantic::Single(keys[2].clone()),
                    Locktime::Relative(relative::LockTime::from_height(10)),
                    TapPosition::TapTree(vec![]),
                ),
            ]),
            PolicyType::Csv,
        )
        .unwrap();
        musig_descriptor_to_string(policy.compile().unwrap(), false)
    }

    /// Issues, by the signer of `external` it names, every key `account` asks for.
    #[cfg(feature = "hashcover")]
    fn serve_shrincs_keys(account: &Account, external: &[&HotSigner]) {
        for issuance in account.shrincs_issuances() {
            let signer = external
                .iter()
                .find(|signer| signer.fingerprint() == issuance.fingerprint)
                .expect("the hot signer issues its own keys");
            let keys = signer.issue_shrincs_keys(&BdkShrincs, &issuance).unwrap();
            account.accept_shrincs_keys(&issuance, &keys).unwrap();
        }
    }

    /// An mr() account on the hashcover node, see [`mr_wallet`].
    #[cfg(feature = "hashcover")]
    struct MrWallet {
        account: Account,
        receiver: mpsc::Receiver<Notification>,
        bitcoind: TestBitcoinD,
        _electrsd: ElectrsD,
        _dir: TempDir,
    }

    /// An mr() account of [`hashcover_policy`] over `signers` on the hashcover node, its
    /// hot signer from `mnemonic`.
    #[cfg(feature = "hashcover")]
    fn mr_wallet(mnemonic: &str, signers: &[&HotSigner]) -> MrWallet {
        let descriptor = hashcover_policy(signers);
        assert!(descriptor.starts_with("mr("));
        mr_wallet_on(mnemonic, &descriptor)
    }

    /// An mr() account of `descriptor` on the hashcover node, its hot signer from
    /// `mnemonic`.
    #[cfg(feature = "hashcover")]
    fn mr_wallet_on(mnemonic: &str, descriptor: &str) -> MrWallet {
        let (url, port, electrsd, bitcoind) = regtest::bootstrap_hashcover_electrs();
        let dir = TempDir::new().unwrap();
        maybe_create_dir(&dir.path().join(".bwk"));
        let mut config = Config::new_from_descriptor(
            Some(mnemonic.to_string()),
            "hashcover".to_string(),
            Network::Regtest,
            descriptor,
            dir.path().to_path_buf(),
            ".bwk".to_string(),
            Some(PersistenceKind::Json),
        )
        .unwrap();
        config.scanner.look_ahead = 0;
        config.set_electrum_url(url);
        config.set_electrum_port(port.to_string());
        let mut account: Account = Account::new(config);
        let receiver = account.receiver().unwrap();
        MrWallet {
            account,
            receiver,
            bitcoind,
            _electrsd: electrsd,
            _dir: dir,
        }
    }

    /// A fresh receive address of `wallet`, once `serve` gave the account the keys it
    /// asks for.
    #[cfg(feature = "hashcover")]
    fn mr_address(wallet: &mut MrWallet, mut serve: impl FnMut(&Account)) -> Address {
        let mut address = None;
        wait_until_timeout(
            || {
                serve(&wallet.account);
                address = wallet.account.scanner_mut().new_recv_addr().ok();
                address.is_some()
            },
            MUSIG_TIMEOUT,
        );
        let address = address.unwrap();
        assert_eq!(
            address.script_pubkey().witness_version(),
            Some(bitcoin::WitnessVersion::V2)
        );
        address
    }

    /// The coin of 100_000 sat the node pays to `address`, confirmed `depth` blocks deep.
    #[cfg(feature = "hashcover")]
    fn mr_fund(wallet: &MrWallet, address: &Address, depth: u32) -> Coin {
        let txid = send_to_address(&wallet.bitcoind, address, Amount::from_sat(100_000));
        generate(&wallet.bitcoind, depth);
        let coin = || {
            wallet
                .account
                .scanner()
                .coins()
                .values()
                .find(|entry| entry.coin.outpoint.txid == txid && entry.coin.height.is_some())
                .map(|entry| entry.coin.clone())
        };
        wait_until_timeout(|| coin().is_some(), MUSIG_TIMEOUT);
        coin().unwrap()
    }

    /// A PSBT spending `coin` through `variant`, or its cheapest one, 50_000 sat to an
    /// external output and the change back to the account.
    #[cfg(feature = "hashcover")]
    fn mr_psbt(account: &Account, coin: &Coin, variant: Option<PathId>) -> Psbt {
        let mut builder = account.tx_builder();
        if let Some(id) = variant {
            let keys = account.shrincs_keys().unwrap();
            builder = builder.mr_inputs(MrInputs::new(keys).spend(MrSpend::Variants(vec![id])));
        }
        builder.new_template();
        builder.tx_template.inputs = vec![coin.clone()];
        builder.dummy_external_output(50_000);
        builder.generate().unwrap()
    }

    /// Checks `tx`, spending `coin`, pays the builder's 1 sat/vB and the node accepts
    /// it, then mines it and waits for the account to verify its inclusion.
    #[cfg(feature = "hashcover")]
    fn mr_confirm(wallet: &MrWallet, coin: &Coin, tx: &Transaction) {
        let spent: u64 = tx.output.iter().map(|output| output.value.to_sat()).sum();
        let fee = coin.txout.value.to_sat() - spent;
        assert!(
            fee >= tx.vsize() as u64,
            "fee {fee} below vsize {}",
            tx.vsize()
        );
        let accepted = wallet.bitcoind.client.test_mempool_accept(&[tx]).unwrap();
        assert!(accepted[0].allowed, "{:?}", accepted[0].reject_reason);
        broadcast(&wallet.bitcoind, tx.clone());
        generate(&wallet.bitcoind, 1);
        let txid = tx.compute_txid();
        wait_until_timeout(
            || {
                let mut coin_store = wallet.account.scanner().coin_store().lock().unwrap();
                coin_store
                    .tx_store_mut()
                    .get(&txid)
                    .is_some_and(|entry| matches!(entry.inclusion(), Inclusion::Verified { .. }))
            },
            MUSIG_TIMEOUT,
        );
        assert_eq!(
            wallet
                .account
                .scanner()
                .get_coin(&coin.outpoint)
                .unwrap()
                .status,
            CoinStatus::Spent
        );
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn hashcover_account_receives_and_spends() {
        let mnemonic = Mnemonic::generate(12).unwrap().to_string();
        let a = HotSigner::new_from_mnemonics(Network::Regtest, &mnemonic).unwrap();
        let b = HotSigner::new(Network::Regtest).unwrap();
        let c = HotSigner::new(Network::Regtest).unwrap();
        let mut wallet = mr_wallet(&mnemonic, &[&a, &b, &c]);

        // B and C issue their keys, A's the account issues itself.
        assert!(matches!(
            wallet.account.scanner_mut().new_recv_addr(),
            Err(bwk_electrum::address_store::Error::ShrincsKeysMissing { .. })
        ));
        let requests = wallet
            .receiver
            .iter()
            .find_map(|notification| match notification {
                Notification::ShrincsKeysNeeded { account, requests } => {
                    assert_eq!(account, "hashcover");
                    Some(requests)
                }
                _ => None,
            })
            .unwrap();
        assert!(requests
            .iter()
            .all(|issuance| [b.fingerprint(), c.fingerprint()].contains(&issuance.fingerprint)));
        let address = mr_address(&mut wallet, |account| {
            serve_shrincs_keys(account, &[&b, &c])
        });
        let coin = mr_fund(&wallet, &address, 1);
        let account = &wallet.account;
        let variants = account.spend_variants(&coin.outpoint).unwrap().variants;
        assert!(variants.len() > 1);

        let mut psbt = mr_psbt(account, &coin, None);
        let change = psbt
            .unsigned_tx
            .output
            .iter()
            .filter(|output| {
                output.script_pubkey.witness_version() == Some(bitcoin::WitnessVersion::V2)
            })
            .count();
        assert_eq!(change, 1);
        let wallet_descriptor = account.descriptor();
        let wallet_descriptor = wallet_descriptor.as_miniscript().unwrap();
        for _ in 0..2 {
            for signer in [&a, &b] {
                signer.inner_sign(&mut psbt, wallet_descriptor).unwrap();
            }
        }
        let leaves = p2mr_input_leaf_scripts(&psbt.inputs[0]).unwrap();
        let tx = account.finalize(&mut psbt).unwrap();
        let spend_leaves = account.spend_leaves(&[coin.outpoint]).unwrap();
        assert_eq!(spend_leaves.len(), leaves.len());
        assert!(spend_leaves.iter().all(|spend_leaf| {
            let SpendPath::Leaf(hash) = spend_leaf.path else {
                return false;
            };
            leaves.iter().any(|leaf| leaf.leaf_hash() == hash)
        }));
        let primary = [a.fingerprint(), b.fingerprint()];
        assert!(spend_leaves
            .iter()
            .any(|spend_leaf| spend_leaf.signers == primary && spend_leaf.spendable));

        // The musig() leaf: its signature, its script, its control block.
        let witness: Vec<&[u8]> = tx.input[0].witness.iter().collect();
        assert_eq!(witness.len(), 3);
        let (signature, script, control_block) = (witness[0], witness[1], witness[2]);
        assert_eq!(signature.len(), 64);
        let leaf = leaves
            .iter()
            .find(|leaf| {
                leaf.script.as_bytes() == script && leaf.control_block.serialize() == control_block
            })
            .unwrap();
        assert_eq!(script.len(), 34);
        assert_eq!(script[33], bitcoin::opcodes::all::OP_CHECKSIG.to_u8());
        let key = XOnlyPublicKey::from_slice(&script[1..33]).unwrap();
        let spent = [psbt.inputs[0].witness_utxo.clone().unwrap()];
        let sighash = p2mr_sighash(
            &mut SighashCache::new(&tx),
            0,
            &Prevouts::All(&spent),
            None,
            (leaf.leaf_hash(), u32::MAX),
            TapSighashType::Default,
            KeyVersion::Bip340,
        )
        .unwrap();
        let signature = bitcoin::secp256k1::schnorr::Signature::from_slice(signature).unwrap();
        Secp256k1::verification_only()
            .verify_schnorr(
                &signature,
                &Message::from_digest(sighash.to_byte_array()),
                &key,
            )
            .unwrap();

        // Once the spend confirms, the keys of the spent address go, its spk stays
        // watched.
        let spent_index = (0..10)
            .find(|index| account.scanner().recv_at(*index).as_ref() == Some(&address))
            .unwrap();
        mr_confirm(&wallet, &coin, &tx);
        wait_until_timeout(
            || account.scanner().recv_at(spent_index).is_none(),
            MUSIG_TIMEOUT,
        );
        let address_store = account
            .scanner()
            .coin_store()
            .lock()
            .unwrap()
            .address_store();
        assert!(address_store
            .lock()
            .unwrap()
            .contains_spk(&address.script_pubkey()));
    }

    /// The shortest SHRINCS signature, a stateful one, and every stateless one.
    #[cfg(feature = "hashcover")]
    const STATEFUL_SIGNATURE_SIZE_MIN: usize = 548;
    #[cfg(feature = "hashcover")]
    const STATELESS_SIGNATURE_SIZE: usize = 5777;

    /// The lengths of the SHRINCS signatures in the witness of `tx`'s first input,
    /// sorted: every item at least as long as the shortest SHRINCS signature.
    #[cfg(feature = "hashcover")]
    fn shrincs_signature_lens(tx: &Transaction) -> Vec<usize> {
        let mut lens: Vec<usize> = tx.input[0]
            .witness
            .iter()
            .map(<[u8]>::len)
            .filter(|len| *len >= STATEFUL_SIGNATURE_SIZE_MIN)
            .collect();
        lens.sort();
        lens
    }

    /// The leaves of [`hashcover_policy`] over `A`, `B` and `C`.
    #[cfg(feature = "hashcover")]
    #[derive(Debug, Clone, Copy)]
    enum MrLeaf {
        /// `multi_a(2,A,B)`.
        MultiA,
        /// `and_v(v:multi_shrincs(2,QA,QB),pk(musig(A,B)))`.
        PqMusig,
        /// `and_v(v:multi_shrincs(2,QA,QB),multi_a(2,A,B))`.
        PqMultiA,
        /// `and_v(v:shrincs(QC),and_v(v:pk(C),older(10)))`.
        PqRecovery,
    }

    #[cfg(feature = "hashcover")]
    impl MrLeaf {
        fn matches(self, requirements: &Requirements) -> bool {
            let musig = requirements
                .keys
                .iter()
                .any(|key| matches!(key, MusigKey::Musig(_)));
            let shrincs = requirements.shrincs_keys.len();
            let locked = requirements.locks.relative.is_some();
            match self {
                MrLeaf::MultiA => !musig && requirements.keys.len() == 2 && shrincs == 0,
                MrLeaf::PqMusig => musig && shrincs == 2,
                MrLeaf::PqMultiA => !musig && requirements.keys.len() == 2 && shrincs == 2,
                MrLeaf::PqRecovery => locked && shrincs == 1,
            }
        }

        /// The only variant of `coin` spending through this leaf.
        fn variant(self, account: &Account, coin: &Coin) -> PathId {
            let variants: Vec<PathId> = account
                .spend_variants(&coin.outpoint)
                .unwrap()
                .variants
                .into_iter()
                .filter(|variant| self.matches(&variant.requirements))
                .map(|variant| variant.id)
                .collect();
            assert_eq!(variants.len(), 1, "{self:?}");
            variants[0].clone()
        }

        /// The blocks the coin waits before this leaf spends it.
        fn depth(self) -> u32 {
            match self {
                MrLeaf::PqRecovery => 10,
                MrLeaf::MultiA | MrLeaf::PqMusig | MrLeaf::PqMultiA => 1,
            }
        }

        /// The signing rounds: two for a musig() key, nonces then partial signatures.
        fn rounds(self) -> usize {
            match self {
                MrLeaf::PqMusig => 2,
                MrLeaf::MultiA | MrLeaf::PqMultiA | MrLeaf::PqRecovery => 1,
            }
        }
    }

    /// A coin of an mr() account over `A`, `B` and `C`, all external signers, spent
    /// through `leaf` alone, the spend accepted and confirmed.
    #[cfg(feature = "hashcover")]
    fn spend_mr_leaf(leaf: MrLeaf) -> Transaction {
        let mnemonic = Mnemonic::generate(12).unwrap().to_string();
        let a = HotSigner::new_from_mnemonics(Network::Regtest, &mnemonic).unwrap();
        let b = HotSigner::new(Network::Regtest).unwrap();
        let c = HotSigner::new(Network::Regtest).unwrap();
        let mut wallet = mr_wallet(&mnemonic, &[&a, &b, &c]);
        let address = mr_address(&mut wallet, |account| {
            serve_shrincs_keys(account, &[&b, &c])
        });
        let coin = mr_fund(&wallet, &address, leaf.depth());
        let account = &wallet.account;

        let variant = leaf.variant(account, &coin);
        let mut psbt = mr_psbt(account, &coin, Some(variant));
        assert_eq!(p2mr_input_leaf_scripts(&psbt.inputs[0]).unwrap().len(), 1);
        let signers: &[&HotSigner] = match leaf {
            MrLeaf::PqRecovery => &[&c],
            MrLeaf::MultiA | MrLeaf::PqMusig | MrLeaf::PqMultiA => &[&a, &b],
        };
        let descriptor = account.descriptor();
        let descriptor = descriptor.as_miniscript().unwrap();
        for _ in 0..leaf.rounds() {
            for signer in signers {
                signer.inner_sign(&mut psbt, descriptor).unwrap();
            }
        }
        let tx = account.finalize(&mut psbt).unwrap();
        mr_confirm(&wallet, &coin, &tx);
        tx
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_spends_multi_a() {
        let tx = spend_mr_leaf(MrLeaf::MultiA);
        assert!(shrincs_signature_lens(&tx).is_empty());
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_spends_pq_musig() {
        let tx = spend_mr_leaf(MrLeaf::PqMusig);
        assert_eq!(shrincs_signature_lens(&tx), [STATELESS_SIGNATURE_SIZE; 2]);
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_spends_pq_multi_a() {
        let tx = spend_mr_leaf(MrLeaf::PqMultiA);
        assert_eq!(shrincs_signature_lens(&tx), [STATELESS_SIGNATURE_SIZE; 2]);
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_spends_pq_recovery() {
        let tx = spend_mr_leaf(MrLeaf::PqRecovery);
        assert_eq!(tx.input[0].sequence, Sequence::from_height(10));
        assert_eq!(shrincs_signature_lens(&tx), [STATELESS_SIGNATURE_SIZE]);
    }

    #[cfg(feature = "hashcover")]
    type QrPeer = QrMusigPeer<
        RamStore<NoopBackend, [u8; 4], QrMusigPeerRecord>,
        RamStore<NoopBackend, String, WalletDescriptor>,
    >;

    /// A QR signer over `signer`, its sessions and registry in RAM.
    #[cfg(feature = "hashcover")]
    fn qr_peer(signer: HotSigner) -> QrPeer {
        QrMusigPeer::from_store(
            signer,
            RamStore::empty(
                NoopBackend::new(),
                "qr_peer",
                |id: &[u8; 4]| format!("{id:?}"),
                |record| Ok(encode_record(record)),
            ),
            RamStore::empty(
                NoopBackend::new(),
                "qr_registry",
                String::clone,
                |descriptor| Ok(encode_registered(descriptor)),
            ),
        )
    }

    /// The keys `peer` issues for `issuance`, the request and its answer encoded as the
    /// QR codes carry them.
    #[cfg(feature = "hashcover")]
    fn qr_issue(peer: &mut QrPeer, issuance: &ShrincsIssuance) -> Vec<ShrincsPublicKey> {
        let request = issue_request(peer.capabilities(), issuance, None).unwrap();
        let bytes = encode_request(&QrRequest {
            id: QrRequestId([1, 1]),
            body: request::Body::IssueShrincsKeys(request),
        })
        .unwrap();
        let QrMessage::Request(request) = decode(&bytes).unwrap() else {
            panic!("not a request");
        };
        let bytes = encode_response(&peer.handle(request)).unwrap();
        let QrMessage::Response(QrResponse {
            body: response::Body::ShrincsKeysIssued(issued),
            ..
        }) = decode(&bytes).unwrap()
        else {
            panic!("not issued keys");
        };
        issued
            .keys
            .iter()
            .map(|key| ShrincsPublicKey::from_byte_array(key.0))
            .collect()
    }

    /// `psbt` signed by `peer` in one QR signing request, its answer merged by a host.
    #[cfg(feature = "hashcover")]
    fn qr_sign(peer: &mut QrPeer, account: &Account, psbt: &Psbt) -> Psbt {
        let descriptor = account.descriptor();
        let text = musig_descriptor_to_string(descriptor.as_miniscript().unwrap(), false);
        let mut host = QrMusigHost::from_store(RamStore::empty(
            NoopBackend::new(),
            "qr_host",
            |id: &[u8; 4]| format!("{id:?}"),
            encode_host_record,
        ));
        let signer = SignerId::new("qr");
        let bytes = host
            .two_round_request(
                signer.clone(),
                peer.capabilities(),
                QrRequestId([2, 1]),
                vec![QrDescriptor {
                    alias: "hashcover".to_string(),
                    descriptor: Some(DescriptorBody::Bip380(text)),
                    proof: None,
                }],
                psbt,
                Some(SignResponseKind::Signatures),
            )
            .unwrap();
        let outer = RequestId::new(2);
        host.bind_outer_request(outer).unwrap();
        let response = peer.handle_remote(Request::Raw {
            request: outer,
            signer,
            payload: bytes,
        });
        let QrMusigHostResponse::Signed(signed) = host.accept_response(&response).unwrap() else {
            panic!("not a signed response");
        };
        signed
    }

    /// `C` is a QR signer: its SHRINCS keys reach the account and its recovery leaf is
    /// signed over QR.
    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_qr_recovery() {
        let mnemonic = Mnemonic::generate(12).unwrap().to_string();
        let a = HotSigner::new_from_mnemonics(Network::Regtest, &mnemonic).unwrap();
        let b = HotSigner::new(Network::Regtest).unwrap();
        let c = HotSigner::new(Network::Regtest).unwrap();
        let mut peer = qr_peer(c.clone());
        let mut wallet = mr_wallet(&mnemonic, &[&a, &b, &c]);
        let address = mr_address(&mut wallet, |account| {
            for issuance in account.shrincs_issuances() {
                let keys = if issuance.fingerprint == c.fingerprint() {
                    qr_issue(&mut peer, &issuance)
                } else {
                    b.issue_shrincs_keys(&BdkShrincs, &issuance).unwrap()
                };
                account.accept_shrincs_keys(&issuance, &keys).unwrap();
            }
        });
        let coin = mr_fund(&wallet, &address, MrLeaf::PqRecovery.depth());
        let account = &wallet.account;

        let variant = MrLeaf::PqRecovery.variant(account, &coin);
        let psbt = mr_psbt(account, &coin, Some(variant));
        let mut psbt = qr_sign(&mut peer, account, &psbt);
        let tx = account.finalize(&mut psbt).unwrap();
        mr_confirm(&wallet, &coin, &tx);
        assert_eq!(shrincs_signature_lens(&tx), [STATELESS_SIGNATURE_SIZE]);
    }

    /// A QR signer verifies the receive and change addresses of a bwk-bup `mr()` policy,
    /// whose key expressions carry different tuples (`<512;513>`, `<1024;1025>`, ...):
    /// `DERIV` names the multipath position, not a step value.
    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_qr_verifies_bup_addresses() {
        let signers = [
            HotSigner::new(Network::Regtest).unwrap(),
            HotSigner::new(Network::Regtest).unwrap(),
            HotSigner::new(Network::Regtest).unwrap(),
        ];
        let text = hashcover_policy(&signers.iter().collect::<Vec<_>>());
        let descriptor = parse_musig_descriptor(&text).unwrap();
        let derivator = ShrincsSpkDerivator::new(descriptor, Network::Regtest).unwrap();
        let mut table = ShrincsKeyTable::from_store(
            &derivator,
            RamStore::empty(
                NoopBackend::new(),
                "qr_shrincs_keys",
                Fingerprint::to_string,
                shrincs_table::encode_record,
            ),
        )
        .unwrap();
        for signer in &signers {
            for position in [0, 1] {
                for issuance in table
                    .issuances(signer.fingerprint(), position, 0, 2)
                    .unwrap()
                {
                    let keys = signer.issue_shrincs_keys(&BdkShrincs, &issuance).unwrap();
                    table.accept(&issuance, &keys).unwrap();
                }
            }
        }

        let mut peer = qr_peer(signers[0].clone());
        for (position, address) in [
            (0, derivator.receive_at(2, &table).unwrap()),
            (1, derivator.change_at(2, &table).unwrap()),
        ] {
            let request = request::VerifyAddress {
                descriptor_alias: "bup".to_string(),
                derivation_path: types::DerivationPath(vec![position, 2]),
                address: Some(address.to_string()),
                descriptor: Some(DescriptorBody::Bip380(text.clone())),
                proof: None,
                shrincs_keys: Some(
                    shrincs_key_entries(peer.capabilities(), &table, position, 2).unwrap(),
                ),
            };
            let response = peer.handle(QrRequest {
                id: QrRequestId([3, 1]),
                body: request::Body::VerifyAddress(request),
            });
            assert_eq!(
                response.body,
                response::Body::AddressUri(response::AddressUri {
                    uri: format!("bitcoin:{address}")
                })
            );
        }
    }

    /// A hand-written mr() descriptor whose SHRINCS keys sit on `<2;3>` (the hot signer
    /// `A`) and `<1;0>` (the QR signer `C`): the account asks for and derives each key on
    /// its own step, and spends through `A`'s SHRINCS leaf with a P2MR change.
    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_spends_on_shrincs_steps_apart_from_positions() {
        let mnemonic = Mnemonic::generate(12).unwrap().to_string();
        let a = HotSigner::new_from_mnemonics(Network::Regtest, &mnemonic).unwrap();
        let b = HotSigner::new(Network::Regtest).unwrap();
        let c = HotSigner::new(Network::Regtest).unwrap();
        let path = DerivationPath::from_str(COSIGNER_PATH).unwrap();
        let descriptor = format!(
            "mr({{pk({}/<0;1>/*),{{and_v(v:shrincs([{}/87'/1'/0'/2]<2;3>/*),pk({}/<0;1>/*)),and_v(v:shrincs([{}/87'/1'/0'/2]<1;0>/*),pk({}/<0;1>/*))}}}})",
            a.xpub(&path),
            a.fingerprint(),
            b.xpub(&path),
            c.fingerprint(),
            c.xpub(&path),
        );
        let mut peer = qr_peer(c.clone());
        let mut wallet = mr_wallet_on(&mnemonic, &descriptor);
        let mut serve = |account: &Account| {
            for issuance in account.shrincs_issuances() {
                assert_eq!(issuance.fingerprint, c.fingerprint());
                let keys = qr_issue(&mut peer, &issuance);
                account.accept_shrincs_keys(&issuance, &keys).unwrap();
            }
        };
        let address = mr_address(&mut wallet, &mut serve);
        wait_until_timeout(
            || {
                serve(&wallet.account);
                wallet.account.scanner().change_watch_tip() >= 1
            },
            MUSIG_TIMEOUT,
        );
        let coin = mr_fund(&wallet, &address, 1);
        let account = &wallet.account;
        let keys = account.shrincs_keys().unwrap();
        for (signer, step) in [(&a, 2), (&a, 3), (&c, 1), (&c, 0)] {
            let origin = format!("m/87'/1'/0'/2/{step}/0");
            let origin = (
                signer.fingerprint(),
                DerivationPath::from_str(&origin).unwrap(),
            );
            assert!(keys.shrincs_key(&origin).is_some());
        }

        let variants: Vec<PathId> = account
            .spend_variants(&coin.outpoint)
            .unwrap()
            .variants
            .into_iter()
            .filter(|variant| {
                let shrincs_keys = &variant.requirements.shrincs_keys;
                shrincs_keys.len() == 1 && shrincs_keys[0].origin.0 == a.fingerprint()
            })
            .map(|variant| variant.id)
            .collect();
        assert_eq!(variants.len(), 1);
        let mut psbt = mr_psbt(account, &coin, Some(variants[0].clone()));
        let change = psbt
            .unsigned_tx
            .output
            .iter()
            .filter(|output| {
                output.script_pubkey.witness_version() == Some(bitcoin::WitnessVersion::V2)
            })
            .count();
        assert_eq!(change, 1);
        let wallet_descriptor = account.descriptor();
        let wallet_descriptor = wallet_descriptor.as_miniscript().unwrap();
        for signer in [&a, &b] {
            signer.inner_sign(&mut psbt, wallet_descriptor).unwrap();
        }
        let tx = account.finalize(&mut psbt).unwrap();
        mr_confirm(&wallet, &coin, &tx);
        assert_eq!(shrincs_signature_lens(&tx), [STATELESS_SIGNATURE_SIZE]);
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod sqlite_signer_exclusion {
    use super::*;
    use crate::config::{Config, CONFIG_FILENAME};
    use bip39::Mnemonic;
    use bwk_descriptor::descriptor::ScriptType;
    use bwk_persist::{config_store::FileConfigStore, PersistenceKind};
    use miniscript::bitcoin::{bip32::ChildNumber, Network};
    use temp_dir::TempDir;

    /// Recursively scan all files under `dir` and assert `needle` is not
    /// present in any of their bytes (text or binary).
    fn assert_needle_absent(dir: &std::path::Path, needle: &str) {
        let needle_bytes = needle.as_bytes();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(p) = stack.pop() {
            for entry in std::fs::read_dir(&p).expect("read_dir") {
                let entry = entry.expect("dir entry");
                let path = entry.path();
                let ft = entry.file_type().expect("file_type");
                if ft.is_dir() {
                    stack.push(path);
                } else if ft.is_file() {
                    let bytes = std::fs::read(&path).expect("read file");
                    let found = bytes.windows(needle_bytes.len()).any(|w| w == needle_bytes);
                    assert!(
                        !found,
                        "needle {needle:?} found in on-disk file {}",
                        path.display()
                    );
                }
            }
        }
    }

    #[test]
    fn sqlite_mode_keeps_mnemonic_off_disk() {
        let temp = TempDir::new().expect("tempdir");
        let unique = Mnemonic::generate(12).expect("mnemonic").to_string();

        let mut cfg = Config::new(
            Some(unique.clone()),
            "alice".to_string(),
            Network::Regtest,
            ScriptType::Segwit(ChildNumber::from_hardened_idx(0).unwrap()),
            temp.path().to_path_buf(),
            "wallet".to_string(),
            Some(PersistenceKind::Json),
        )
        .expect("config");
        cfg.scanner.set_stay_offline(true);
        cfg.scanner.persistence = Some(PersistenceKind::Sqlite);

        // Wire a FileConfigStore against the account dir's config.json,
        // build the account, drive a config save + a label write to
        // exercise multiple persist paths. SQLite mode must not write
        // the mnemonic anywhere under the account dir.
        let account_dir = cfg.scanner.account_dir();
        let config_store: Arc<dyn ConfigStore<Config>> = Arc::new(FileConfigStore::<Config>::new(
            account_dir.join(CONFIG_FILENAME),
        ));
        let account: Account = Account::with_config_store(cfg.clone(), config_store);
        account.persist_config();
        account
            .scanner
            .label_store()
            .lock()
            .expect("poisoned")
            .persist();
        drop(account);

        assert!(account_dir.exists(), "account dir created");
        assert_needle_absent(&account_dir, &unique);
    }

    #[test]
    fn json_mode_writes_mnemonic_to_config_json() {
        let temp = TempDir::new().expect("tempdir");
        let unique = Mnemonic::generate(12).expect("mnemonic").to_string();

        let cfg = Config::new(
            Some(unique.clone()),
            "alice".to_string(),
            Network::Regtest,
            ScriptType::Segwit(ChildNumber::from_hardened_idx(0).unwrap()),
            temp.path().to_path_buf(),
            "wallet".to_string(),
            Some(PersistenceKind::Json),
        )
        .expect("config")
        .with_persistence(Some(PersistenceKind::Json));

        let account_dir = cfg.scanner.account_dir();
        let config_path = account_dir.join(CONFIG_FILENAME);
        let config_store: Arc<dyn ConfigStore<Config>> =
            Arc::new(FileConfigStore::<Config>::new(config_path.clone()));
        let account: Account = Account::with_config_store(cfg.clone(), config_store);
        account.persist_config();
        drop(account);

        let on_disk = std::fs::read_to_string(&config_path).expect("config.json");
        assert!(
            on_disk.contains(&unique),
            "mnemonic must appear in config.json under JSON mode (default)"
        );
    }

    #[test]
    fn sqlite_account_opens_without_a_secrets_backend() {
        // With no signer store, the SQLite path needs no special case: opening
        // must succeed and the mnemonic must still yield a derived hot signer.
        let temp = TempDir::new().unwrap();
        let mnemonic = Mnemonic::generate(12).unwrap().to_string();

        let mut cfg = Config::new(
            Some(mnemonic.clone()),
            "alice".to_string(),
            Network::Regtest,
            ScriptType::Segwit(ChildNumber::from_hardened_idx(0).unwrap()),
            temp.path().to_path_buf(),
            "wallet".to_string(),
            Some(PersistenceKind::Sqlite),
        )
        .unwrap();
        cfg.scanner.set_stay_offline(true);

        let account: Account = Account::new(cfg);
        let expected_fingerprint =
            bwk_sign::hot_signer::HotSigner::new_from_mnemonics(Network::Regtest, &mnemonic)
                .unwrap()
                .fingerprint();
        let signers = account.signers();
        assert_eq!(signers.len(), 1);
        assert_eq!(signers[0].fingerprint, expected_fingerprint);
    }
}
