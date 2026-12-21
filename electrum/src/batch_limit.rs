//! The JSON-RPC array batch limits of the Electrum server implementations
//! that have one, matched on the software name a server reports in its
//! `server.version` reply.
//!
//! An implementation missing from [`LIMITED_SERVERS`] gets every batch in one
//! array: romanz/electrs and ElectrumX have no element count cap.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, Weak},
};

/// How a server bounds the JSON-RPC array batches of a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BatchLimit {
    /// No known cap: a batch goes in one array.
    #[default]
    Unbounded,
    /// At most this many elements in one array, but any number of arrays may
    /// be in flight, so a batch goes in arrays written back to back.
    PerArray(usize),
    /// At most this many elements unanswered at once, whatever arrays and
    /// connections they came in, so every connection to the server draws its
    /// arrays from one [`InFlightBudget`].
    InFlight(usize),
    /// No arrays at all: requests go one object per line, written back to
    /// back in windows of [`UNBATCHED_WINDOW`].
    Unbatched,
}

/// How many requests a server without batch support gets at once. Electrum
/// Personal Server answers each request as soon as it reads it while bwk
/// writes a whole window before reading any answer, so a window must fit the
/// socket buffers (a few KB) for its write never to wait on the server: 50
/// requests are about 8 KB.
const UNBATCHED_WINDOW: usize = 50;

struct LimitedServer {
    /// First word of the software string in the `server.version` reply.
    name: &'static str,
    limit: BatchLimit,
}

/// Sources, at pinned revisions:
/// - Blockstream/electrs (`electrs-esplora 0.4.1`): `MAX_ARRAY_BATCH = 20`, not
///   configurable; a longer array closes the connection without a reply.
///   <https://github.com/Blockstream/electrs/blob/251e99dbc49be93ca61fbc2541d7219374a3cf80/src/electrum/response.rs#L10>
///   and
///   <https://github.com/Blockstream/electrs/blob/251e99dbc49be93ca61fbc2541d7219374a3cf80/src/electrum/response.rs#L520-L533>
/// - mempool/electrs (`mempool-electrs 3.4.0-dev`): `MAX_BATCH = 150`, not
///   configurable, answered with an error; not in a release yet, 3.3.0 has no
///   cap.
///   <https://github.com/mempool/electrs/blob/b65a03081bfc85ebca78d6a3d9cc96bcf2a92caa/src/electrum/server.rs#L43>
///   and
///   <https://github.com/mempool/electrs/blob/b65a03081bfc85ebca78d6a3d9cc96bcf2a92caa/src/electrum/server.rs#L990-L997>
/// - Fulcrum (`Fulcrum 2.1.4`): `max_batch` in its config, 345 by default,
///   counted over every unanswered array of a client IP and answered with an
///   error.
///   <https://github.com/cculianu/Fulcrum/blob/02e22da92355893d8696305f0741acb7a8bc61f4/src/Options.h#L295>
///   and
///   <https://github.com/cculianu/Fulcrum/blob/02e22da92355893d8696305f0741acb7a8bc61f4/src/Servers.cpp#L3469-L3496>
/// - Electrum Personal Server (`ElectrumPersonalServer 0.2.4`): no batch
///   support, an array, even of one request, closes the connection; reads and
///   answers the requests of a line after another in order.
///   <https://github.com/chris-belcher/electrum-personal-server/blob/c28a90f366039bc23a01a048348c0cee84b710c4/electrumpersonalserver/server/electrumprotocol.py#L182-L184>
///   and
///   <https://github.com/chris-belcher/electrum-personal-server/blob/c28a90f366039bc23a01a048348c0cee84b710c4/electrumpersonalserver/server/common.py#L184-L198>
const LIMITED_SERVERS: &[LimitedServer] = &[
    LimitedServer {
        name: "electrs-esplora",
        limit: BatchLimit::PerArray(20),
    },
    LimitedServer {
        name: "mempool-electrs",
        limit: BatchLimit::PerArray(150),
    },
    LimitedServer {
        name: "Fulcrum",
        limit: BatchLimit::InFlight(345),
    },
    LimitedServer {
        name: "ElectrumPersonalServer",
        limit: BatchLimit::Unbatched,
    },
];

impl BatchLimit {
    /// The limit of a server whose `server.version` reply names `software`.
    pub fn of(software: &str) -> Self {
        let name = software.split_whitespace().next();
        LIMITED_SERVERS
            .iter()
            .find(|server| Some(server.name) == name)
            .map_or(Self::Unbounded, |server| server.limit)
    }

    /// How many of `queued` requests may be written now, none being in
    /// flight on this connection. Under an in-flight cap the slots the other
    /// connections hold bound it further.
    pub fn window(self, queued: usize) -> usize {
        match self {
            Self::InFlight(max) => queued.min(max),
            Self::Unbatched => queued.min(UNBATCHED_WINDOW),
            Self::Unbounded | Self::PerArray(_) => queued,
        }
    }

    /// Whether the answers of a window come one per line rather than in an
    /// array.
    pub fn answers_one_per_line(self) -> bool {
        matches!(self, Self::Unbatched)
    }

    /// Whether a window left unanswered is written again: under an in-flight
    /// cap the copy counts against the cap a second time.
    pub fn resends_stalled(self) -> bool {
        !matches!(self, Self::InFlight(_))
    }

    /// The arrays to write `window` in, or `None` when it goes one request
    /// per line.
    pub fn arrays<T>(self, window: &[T]) -> Option<Vec<&[T]>> {
        match self {
            Self::Unbounded => Some(vec![window]),
            Self::PerArray(max) | Self::InFlight(max) => Some(window.chunks(max).collect()),
            Self::Unbatched => None,
        }
    }
}

/// The in-flight cap of one server endpoint, shared by every connection of
/// the process to it.
///
/// Process wide rather than per account on purpose: Fulcrum counts the
/// unanswered elements of a client IP over all its connections, and every
/// account of the process reaches the server from the same IP.
#[derive(Debug)]
pub struct InFlightBudget {
    slots: Mutex<Slots>,
}

#[derive(Debug)]
struct Slots {
    max: usize,
    used: usize,
    /// How many connections found no free slot on their last try.
    waiting: usize,
}

/// The budget of each endpoint with an in-flight cap, alive while a
/// connection to the endpoint holds it.
static BUDGETS: Mutex<BTreeMap<String, Weak<InFlightBudget>>> = Mutex::new(BTreeMap::new());

impl InFlightBudget {
    /// The budget of `endpoint`, of `max` slots if no connection to it holds
    /// one.
    pub fn of(endpoint: &str, max: usize) -> Arc<Self> {
        let mut budgets = BUDGETS.lock().expect("poisoned");
        if let Some(budget) = budgets.get(endpoint).and_then(Weak::upgrade) {
            return budget;
        }
        let budget = Arc::new(Self {
            slots: Mutex::new(Slots {
                max,
                used: 0,
                waiting: 0,
            }),
        });
        budgets.insert(endpoint.to_string(), Arc::downgrade(&budget));
        budget
    }

    /// Take up to `wanted` free slots and return how many were taken. While
    /// other connections wait, only an even share of the free slots: a
    /// connection with a long queue takes again right after giving back, before
    /// a waiting one retries, and would keep the whole budget.
    ///
    /// `waiting` tells whether the caller is counted as waiting, and is updated
    /// with the outcome.
    fn take(&self, wanted: usize, waiting: &mut bool) -> usize {
        let mut slots = self.slots.lock().expect("poisoned");
        if std::mem::take(waiting) {
            slots.waiting -= 1;
        }
        let free = slots.max.saturating_sub(slots.used);
        let taken = wanted.min(free.div_ceil(slots.waiting + 1));
        slots.used += taken;
        if taken == 0 && wanted > 0 {
            slots.waiting += 1;
            *waiting = true;
        }
        taken
    }

    fn stop_waiting(&self) {
        self.slots.lock().expect("poisoned").waiting -= 1;
    }

    fn give_back(&self, count: usize) {
        self.slots.lock().expect("poisoned").used -= count;
    }

    /// Halve the budget, down to one slot.
    fn halve(&self) {
        let mut slots = self.slots.lock().expect("poisoned");
        slots.max = (slots.max / 2).max(1);
    }
}

/// The slots of an [`InFlightBudget`] one connection holds, given back once
/// the window they were taken for is answered, or the connection dropped.
#[derive(Debug)]
pub struct InFlightSlots {
    budget: Arc<InFlightBudget>,
    held: usize,
    /// Whether the budget counts this connection as waiting.
    waiting: bool,
}

impl InFlightSlots {
    pub fn new(budget: Arc<InFlightBudget>) -> Self {
        Self {
            budget,
            held: 0,
            waiting: false,
        }
    }

    /// Take up to `wanted` slots on top of the held ones and return how many
    /// were taken. Taking none counts this connection as waiting until it takes
    /// some or is dropped.
    pub fn take(&mut self, wanted: usize) -> usize {
        let taken = self.budget.take(wanted, &mut self.waiting);
        self.held += taken;
        taken
    }

    pub fn give_back(&mut self) {
        self.budget.give_back(self.held);
        self.held = 0;
    }

    /// The server rejected the window the held slots were taken for: give
    /// them back and halve the budget, as the server's cap is lower than
    /// assumed (a `max_batch` set below the default, or other clients of the
    /// same IP holding part of it).
    pub fn rejected(&mut self) {
        self.give_back();
        self.budget.halve();
    }
}

impl Drop for InFlightSlots {
    fn drop(&mut self) {
        self.give_back();
        if self.waiting {
            self.budget.stop_waiting();
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::batch_limit::{BatchLimit, InFlightBudget, InFlightSlots};

    #[test]
    fn the_software_name_picks_the_limit() {
        assert_eq!(
            BatchLimit::of("electrs-esplora 0.4.1"),
            BatchLimit::PerArray(20)
        );
        assert_eq!(
            BatchLimit::of("mempool-electrs 3.4.0-dev-b65a030"),
            BatchLimit::PerArray(150)
        );
        assert_eq!(BatchLimit::of("Fulcrum 2.1.4"), BatchLimit::InFlight(345));
        assert_eq!(
            BatchLimit::of("ElectrumPersonalServer 0.2.4"),
            BatchLimit::Unbatched
        );
        assert_eq!(BatchLimit::of("electrs/0.12.1"), BatchLimit::Unbounded);
        assert_eq!(BatchLimit::of("ElectrumX 2.0.1"), BatchLimit::Unbounded);
        assert_eq!(BatchLimit::of(""), BatchLimit::Unbounded);
    }

    #[test]
    fn the_name_must_match_a_whole_word() {
        assert_eq!(
            BatchLimit::of("electrs-esplora-fork 1.0"),
            BatchLimit::Unbounded
        );
        assert_eq!(BatchLimit::of("fulcrum 2.1.4"), BatchLimit::Unbounded);
    }

    #[test]
    fn an_unbounded_server_gets_one_array() {
        let queued: Vec<u32> = (0..45).collect();

        let window = BatchLimit::Unbounded.window(queued.len());
        let arrays = BatchLimit::Unbounded.arrays(&queued[..window]);

        assert_eq!(window, 45);
        assert_eq!(arrays, Some(vec![&queued[..]]));
    }

    #[test]
    fn a_per_array_cap_writes_every_array_at_once() {
        let queued: Vec<u32> = (0..45).collect();
        let limit = BatchLimit::PerArray(20);

        let window = limit.window(queued.len());
        let arrays = limit.arrays(&queued[..window]);

        assert_eq!(window, 45);
        assert_eq!(
            arrays,
            Some(vec![&queued[..20], &queued[20..40], &queued[40..]])
        );
    }

    #[test]
    fn an_in_flight_cap_writes_one_array_at_a_time() {
        let queued: Vec<u32> = (0..45).collect();
        let limit = BatchLimit::InFlight(20);

        let window = limit.window(queued.len());
        let arrays = limit.arrays(&queued[..window]);

        assert_eq!(window, 20);
        assert_eq!(arrays, Some(vec![&queued[..20]]));
        assert_eq!(limit.window(5), 5);
    }

    #[test]
    fn an_unbatched_server_gets_windows_of_single_requests() {
        let queued: Vec<u32> = (0..120).collect();

        let window = BatchLimit::Unbatched.window(queued.len());
        let arrays = BatchLimit::Unbatched.arrays(&queued[..window]);

        assert_eq!(window, 50);
        assert_eq!(arrays, None);
        assert_eq!(BatchLimit::Unbatched.window(5), 5);
    }

    #[test]
    fn the_connections_to_an_endpoint_share_its_budget() {
        let mut first = InFlightSlots::new(InFlightBudget::of("shared.test:50001", 20));
        let mut second = InFlightSlots::new(InFlightBudget::of("shared.test:50001", 20));
        let mut other_endpoint = InFlightSlots::new(InFlightBudget::of("other.test:50001", 20));

        assert_eq!(first.take(15), 15);
        assert_eq!(second.take(15), 5);
        assert_eq!(second.take(1), 0);
        assert_eq!(other_endpoint.take(15), 15);

        first.give_back();
        assert_eq!(second.take(15), 15);
        drop(second);
        assert_eq!(first.take(25), 20);
    }

    #[test]
    fn a_connection_leaves_slots_to_a_waiting_one() {
        let mut busy = InFlightSlots::new(InFlightBudget::of("waiting.test:50001", 20));
        let mut waiting = InFlightSlots::new(InFlightBudget::of("waiting.test:50001", 20));
        assert_eq!(busy.take(100), 20);
        assert_eq!(waiting.take(1), 0);
        assert_eq!(waiting.take(1), 0);

        busy.give_back();
        assert_eq!(busy.take(100), 10);
        assert_eq!(waiting.take(1), 1);

        busy.give_back();
        assert_eq!(busy.take(100), 19);
    }

    #[test]
    fn several_busy_connections_leave_slots_to_a_waiting_one() {
        let mut first = InFlightSlots::new(InFlightBudget::of("busy.test:50001", 20));
        let mut second = InFlightSlots::new(InFlightBudget::of("busy.test:50001", 20));
        let mut waiting = InFlightSlots::new(InFlightBudget::of("busy.test:50001", 20));
        assert_eq!(first.take(10), 10);
        assert_eq!(second.take(10), 10);
        assert_eq!(waiting.take(1), 0);

        first.give_back();
        assert_eq!(first.take(100), 5);
        assert_eq!(waiting.take(1), 1);
    }

    #[test]
    fn a_dropped_connection_waits_no_more() {
        let mut busy = InFlightSlots::new(InFlightBudget::of("dropped.test:50001", 20));
        let mut waiting = InFlightSlots::new(InFlightBudget::of("dropped.test:50001", 20));
        assert_eq!(busy.take(20), 20);
        assert_eq!(waiting.take(1), 0);

        drop(waiting);
        busy.give_back();

        assert_eq!(busy.take(20), 20);
    }

    #[test]
    fn an_endpoint_without_connections_starts_a_fresh_budget() {
        let mut first = InFlightSlots::new(InFlightBudget::of("fresh.test:50001", 20));
        assert_eq!(first.take(20), 20);
        drop(first);

        let mut second = InFlightSlots::new(InFlightBudget::of("fresh.test:50001", 10));

        assert_eq!(second.take(20), 10);
    }

    #[test]
    fn a_rejected_window_halves_the_budget_down_to_one_slot() {
        let mut slots = InFlightSlots::new(InFlightBudget::of("rejected.test:50001", 345));
        assert_eq!(slots.take(345), 345);

        slots.rejected();
        assert_eq!(slots.take(345), 172);
        slots.rejected();
        assert_eq!(slots.take(345), 86);
        for _ in 0..10 {
            slots.rejected();
        }

        assert_eq!(slots.take(345), 1);
    }
}
