//! The JSON-RPC array batch limits of the Electrum server implementations
//! that have one, matched on the software name a server reports in its
//! `server.version` reply.
//!
//! An implementation missing from [`LIMITED_SERVERS`] gets every batch in one
//! array: romanz/electrs and ElectrumX have no element count cap.

/// How a server bounds the JSON-RPC array batches of a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BatchLimit {
    /// No known cap: a batch goes in one array.
    #[default]
    Unbounded,
    /// At most this many elements in one array, but any number of arrays may
    /// be in flight, so a batch goes in arrays written back to back.
    PerArray(usize),
    /// At most this many elements unanswered at once, whatever arrays they
    /// came in, so the next array waits for the previous one's answers.
    InFlight(usize),
}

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
    /// flight.
    pub fn window(self, queued: usize) -> usize {
        match self {
            Self::InFlight(max) => queued.min(max),
            Self::Unbounded | Self::PerArray(_) => queued,
        }
    }

    /// The arrays to write `window` in.
    pub fn arrays<T>(self, window: &[T]) -> Vec<&[T]> {
        match self {
            Self::Unbounded => vec![window],
            Self::PerArray(max) | Self::InFlight(max) => window.chunks(max).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::batch_limit::BatchLimit;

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
        assert_eq!(arrays, vec![&queued[..]]);
    }

    #[test]
    fn a_per_array_cap_writes_every_array_at_once() {
        let queued: Vec<u32> = (0..45).collect();
        let limit = BatchLimit::PerArray(20);

        let window = limit.window(queued.len());
        let arrays = limit.arrays(&queued[..window]);

        assert_eq!(window, 45);
        assert_eq!(arrays, vec![&queued[..20], &queued[20..40], &queued[40..]]);
    }

    #[test]
    fn an_in_flight_cap_writes_one_array_at_a_time() {
        let queued: Vec<u32> = (0..45).collect();
        let limit = BatchLimit::InFlight(20);

        let window = limit.window(queued.len());
        let arrays = limit.arrays(&queued[..window]);

        assert_eq!(window, 20);
        assert_eq!(arrays, vec![&queued[..20]]);
        assert_eq!(limit.window(5), 5);
    }
}
