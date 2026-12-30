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

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc, Arc,
        },
        time::Duration,
    };

    use crate::listener::Listener;

    const TIMEOUT: Duration = Duration::from_secs(10);

    #[derive(Debug, PartialEq, Eq)]
    enum Event {
        Started(u8),
        /// The listener read its stop flag.
        Read(u8, bool),
    }

    /// A listener busy with a device until `resume` is dropped, which then reads its
    /// stop flag once and ends.
    fn busy(
        id: u8,
        events: &mpsc::Sender<Event>,
    ) -> (mpsc::Sender<()>, impl FnOnce(Arc<AtomicBool>) + Send) {
        let events = events.clone();
        let (resume, busy) = mpsc::channel::<()>();
        let listen = move |shutdown: Arc<AtomicBool>| {
            events.send(Event::Started(id)).unwrap();
            let _ = busy.recv();
            events
                .send(Event::Read(id, shutdown.load(Ordering::SeqCst)))
                .unwrap();
        };
        (resume, listen)
    }

    #[test]
    fn a_restart_waits_for_the_stopped_listener_to_end() {
        let (sender, events) = mpsc::channel();
        let next = || events.recv_timeout(TIMEOUT).unwrap();
        let mut listener = Listener::default();

        let (resume_first, first) = busy(1, &sender);
        listener.start(first);
        assert_eq!(next(), Event::Started(1));

        listener.stop();
        let (resume_second, second) = busy(2, &sender);
        listener.start(second);
        drop(resume_first);
        assert_eq!(next(), Event::Read(1, true));
        assert_eq!(next(), Event::Started(2));

        drop(resume_second);
        assert_eq!(next(), Event::Read(2, false));
    }

    #[test]
    fn a_listener_stopped_while_it_waits_never_listens() {
        let (sender, events) = mpsc::channel();
        let next = || events.recv_timeout(TIMEOUT).unwrap();
        let mut listener = Listener::default();

        let (resume_first, first) = busy(1, &sender);
        listener.start(first);
        assert_eq!(next(), Event::Started(1));
        listener.stop();

        let (_resume_second, second) = busy(2, &sender);
        listener.start(second);
        listener.stop();

        let (_resume_third, third) = busy(3, &sender);
        listener.start(third);
        drop(resume_first);
        assert_eq!(next(), Event::Read(1, true));
        assert_eq!(next(), Event::Started(3));
    }

    #[test]
    fn only_the_last_consumer_stops_the_listener() {
        for (stops, stopped) in [(1, false), (2, true)] {
            let (sender, events) = mpsc::channel();
            let next = || events.recv_timeout(TIMEOUT).unwrap();
            let mut listener = Listener::default();

            let (resume, listen) = busy(1, &sender);
            listener.start(listen);
            assert_eq!(next(), Event::Started(1));
            let (_resume_second, second) = busy(2, &sender);
            listener.start(second);
            for _ in 0..stops {
                listener.stop();
            }
            drop(resume);
            assert_eq!(next(), Event::Read(1, stopped));
        }
    }
}
