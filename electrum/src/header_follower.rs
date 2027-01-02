//! Keeping a wallet's header validator on the endpoint its scanners watch.
//!
//! A wallet pairs its scanners with one [`HeaderStore`]: either the one it
//! opened for itself, or one handed in and shared with other wallets.
//! [`HeaderFollower`] holds that store along with which of the two it is, and
//! runs the pass that keeps it pointed at the endpoint the scanners talk to:
//! reconnect when that moves, idle when nothing carries an endpoint any more,
//! and ask the [`Reconciler`]s again for the proofs the dropped merkle client
//! will never answer.
//!
//! Only the wallet that opened the store starts or idles it: a borrowed one is
//! the opener's to bring up and take down. Reconnecting is not gated that way,
//! a dead socket is visible only to the wallet that hit it, and a shared store
//! left on it stalls every wallet's promotions.
//!
//! What a wallet registers on the store goes through its follower, whose `Drop`
//! takes it back: a shared store lives on, and would otherwise hold the closed
//! wallet's notification channel open.

use std::{
    path::PathBuf,
    sync::{mpsc, Arc},
};

use bwk_persist::PersistenceKind;
use miniscript::bitcoin::Network;

use crate::{
    checkpoint::Checkpoint,
    config::{Endpoint, HEADERS_FILENAME},
    fanout::ListenerId,
    header_store::{HeaderProgressEvent, HeaderStore, StartError},
    notification::Notification,
    persistence::{BackendFactory, BackendIdentity},
    profile::{OpenScanFromBackend, ScanProfile},
    raw_client::CertificateCheck,
    reconcile::Reconciler,
};

/// A wallet's handle on the validated header chain.
pub struct HeaderFollower<P: ScanProfile> {
    store: Arc<HeaderStore<P::HeaderStore>>,
    /// Whether this wallet opened the store, and so may start and idle it.
    owned: bool,
    /// The endpoint the store follows, `None` while it is idle.
    target: Option<Endpoint>,
    notification: mpsc::Sender<Notification>,
    /// This wallet's registrations on the store.
    listener: ListenerId,
}

impl<P: ScanProfile> Drop for HeaderFollower<P> {
    fn drop(&mut self) {
        self.store.unregister(self.listener);
    }
}

impl<P: ScanProfile> HeaderFollower<P> {
    /// Borrow a store opened elsewhere. The wallet promotes against it like
    /// any other, but leaves its connection alone.
    pub fn borrowed(
        store: Arc<HeaderStore<P::HeaderStore>>,
        notification: mpsc::Sender<Notification>,
    ) -> Self {
        Self {
            store,
            owned: false,
            target: None,
            notification,
            listener: ListenerId::next(),
        }
    }

    /// The store itself, to reconcile against.
    pub fn store(&self) -> &Arc<HeaderStore<P::HeaderStore>> {
        &self.store
    }

    /// Route the store's own events to this wallet's channel. Once per wallet,
    /// however many reconcilers it runs.
    pub fn register_notifications(&self) {
        self.store
            .register_notifications_as(self.listener, self.notification.clone());
    }

    /// Hear every chain update, until the follower is dropped.
    pub fn register_chain_tick(&self) -> mpsc::Receiver<()> {
        self.store.register_chain_tick_as(self.listener)
    }

    /// Hear the header validation progress, until the follower is dropped.
    pub fn register_progress(&self) -> mpsc::Receiver<HeaderProgressEvent> {
        self.store.register_progress_as(self.listener)
    }
}

impl<P: OpenScanFromBackend> HeaderFollower<P> {
    /// Own a caller-backed header store, without opening native files.
    pub fn from_factory(
        endpoint: Option<Endpoint>,
        factory: &dyn BackendFactory,
        identity: BackendIdentity,
        checkpoint: Option<Checkpoint>,
        notification: mpsc::Sender<Notification>,
    ) -> Result<Self, StartError> {
        let backend = factory.open(&identity)?;
        let store = HeaderStore::try_from_backend(identity.network, backend, checkpoint)?;
        if let Some(endpoint) = &endpoint {
            if let Some((url, port)) = endpoint.server() {
                store.restart(url.to_string(), port, endpoint.certificate_check())?;
            }
        }
        Ok(Self {
            store,
            owned: true,
            target: endpoint,
            notification,
            listener: ListenerId::next(),
        })
    }

    /// Open this wallet's own store: online against `endpoint` when there is
    /// one, idle otherwise. Headers are always binary-backed, at
    /// [`HEADERS_FILENAME`] under `account_dir`, whenever the wallet persists
    /// at all. `checkpoint` anchors the chain at a block the consumer vouches
    /// for.
    ///
    /// A configured endpoint that cannot be reached is a [`StartError`]:
    /// header-sync progress gates `Verified` state, so a degraded store must
    /// fail loud rather than open silently worker-less.
    pub fn open(
        endpoint: Option<Endpoint>,
        network: Network,
        persistence: Option<PersistenceKind>,
        account_dir: PathBuf,
        checkpoint: Option<Checkpoint>,
        notification: mpsc::Sender<Notification>,
    ) -> Result<Self, StartError> {
        let path = persistence
            .is_some()
            .then(|| account_dir.join(HEADERS_FILENAME));
        let (url, port, certificate_check) = match &endpoint {
            Some(e) => (e.url().map(str::to_string), e.port(), e.certificate_check()),
            None => (None, None, CertificateCheck::default()),
        };
        let store =
            HeaderStore::start_or_open(url, port, network, path, checkpoint, certificate_check)?;
        Ok(Self {
            store,
            owned: true,
            target: endpoint,
            notification,
            listener: ListenerId::next(),
        })
    }

    /// Point the store at `target`, reconnecting when that moved or its worker
    /// is gone, and idling it when `target` is `None`. A no-op while it already
    /// follows `target`: reconnecting drops the merkle client along with every
    /// proof request in flight on it.
    pub fn follow<'a>(
        &mut self,
        target: Option<Endpoint>,
        reconcilers: impl IntoIterator<Item = &'a Reconciler<P>>,
    ) {
        if !self.owned {
            return;
        }
        let Some(target) = target else {
            self.stop();
            return;
        };
        if self.target.as_ref() == Some(&target) && self.store.running() {
            return;
        }
        self.reconnect(target, reconcilers);
    }

    /// Reconnect to `target` whatever the store believes it follows: the caller
    /// noticed the socket is dead, which the store cannot see by itself. A
    /// `target` naming no server idles the store instead. Not gated on
    /// ownership (see the module doc); the proofs another wallet had in flight
    /// on the dropped merkle client resolve as
    /// [`MerkleOutcome::Failed`](crate::header_store::MerkleOutcome::Failed),
    /// so its own pass asks again.
    pub fn reconnect<'a>(
        &mut self,
        target: Endpoint,
        reconcilers: impl IntoIterator<Item = &'a Reconciler<P>>,
    ) {
        let Some((url, port)) = target.server() else {
            self.stop();
            return;
        };
        let restarted = self
            .store
            .restart(url.to_string(), port, target.certificate_check());
        if let Err(e) = restarted {
            log::error!("HeaderFollower::reconnect(): header store restart failed: {e}");
            let _ = self.notification.send(Notification::HeaderStoreRestart);
            return;
        }
        self.target = Some(target);
        // The merkle client is a fresh connection: whatever was queued on the
        // dead one never gets an answer, so ask again.
        for reconciler in reconcilers {
            reconciler.requeue_confirmed_unverified();
        }
    }

    /// Idle the store. Forgets the followed endpoint, so a later
    /// [`follow`](Self::follow) reconnects even against the same server.
    pub fn stop(&mut self) {
        if !self.owned {
            return;
        }
        self.store.stop();
        self.target = None;
    }
}
