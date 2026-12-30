//! The listener thread of the service, counted by its consumers.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
};

/// The last listener started. Its stop flag is its own: a later start cannot clear it.
struct Thread {
    shutdown: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

/// Runs one listener thread as long as it has a consumer.
#[derive(Default)]
pub struct Listener {
    ref_count: usize,
    /// Kept once stopped, for the next listener to wait for its end.
    thread: Option<Thread>,
}

impl Listener {
    /// Adds a consumer, the first one starting a thread on `listen`, which must return
    /// soon after the flag it is given is set. The thread first waits for the previous
    /// one to end, and never calls `listen` when it is stopped meanwhile.
    pub fn start(&mut self, listen: impl FnOnce(Arc<AtomicBool>) + Send + 'static) {
        self.ref_count += 1;
        if self.ref_count > 1 {
            tracing::debug!("HWI listener already running, {} users", self.ref_count);
            return;
        }
        tracing::info!("Starting HWI listener service");
        let previous = self.thread.take();
        let shutdown = Arc::new(AtomicBool::new(false));
        let stopped = shutdown.clone();
        let handle = thread::spawn(move || {
            if let Some(previous) = previous {
                if previous.handle.join().is_err() {
                    tracing::error!("previous HWI listener thread panicked");
                }
            }
            if stopped.load(Ordering::SeqCst) {
                return;
            }
            tracing::debug!("HWI listener thread started");
            listen(stopped);
            tracing::debug!("HWI listener thread stopped");
        });
        self.thread = Some(Thread { shutdown, handle });
    }

    /// Removes a consumer, the last one telling the thread to stop, without waiting
    /// for its end.
    pub fn stop(&mut self) {
        match self.ref_count {
            0 => {
                tracing::warn!("stop() called on a stopped HWI listener");
                return;
            }
            1 => {
                tracing::info!("Stopping HWI listener service");
                if let Some(thread) = &self.thread {
                    thread.shutdown.store(true, Ordering::SeqCst);
                }
            }
            count => tracing::debug!("HWI listener still in use, {} users", count - 1),
        }
        self.ref_count -= 1;
    }
}
