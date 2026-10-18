use crate::{
    client::{PING_INTERVAL, PING_TIMEOUT},
    electrum::{method::Method, request::Request, response::Response},
    raw_client,
};
use bwk_backoff::Backoff;
use std::{
    collections::{BTreeSet, VecDeque},
    sync::mpsc,
    time::{Duration, Instant},
};

use super::Client;

/// Resend a pending batch the server never answered after this long.
const STALL_RESEND_AFTER: Duration = Duration::from_secs(2);
/// Longest wait before writing again a window the server rejected.
const REJECTED_RESEND_MAX_WAIT_MS: u64 = 1_000;

/// Write the head of `batch` the server takes now and queue the rest behind
/// it, retrying the write as [`Client::send_with_retry`] does.
pub fn dispatch_batch<RS>(
    client: &mut Client,
    mut batch: Vec<Request>,
    send: &mpsc::Sender<RS>,
    make_err: impl Fn(raw_client::Error) -> RS,
) -> Dispatch {
    let in_flight = client.take_window(&mut batch);
    if client.send_with_retry(&in_flight, send, make_err) {
        Dispatch::Sent {
            in_flight,
            queued: batch,
        }
    } else {
        Dispatch::Terminate
    }
}

/// Outcome of dispatching one consumer request.
pub(super) enum Dispatch {
    /// The `in_flight` head of the batch was written and the `queued` rest
    /// waits for its answers; tracked until the whole batch is answered.
    Sent {
        in_flight: Vec<Request>,
        queued: Vec<Request>,
    },
    /// Nothing to send (e.g. an empty batch); keep going.
    Empty,
    /// Stop the listener (a Stop request, or the consumer channel closed).
    Terminate,
}

/// Whether the listener should keep running after handling responses.
pub(super) enum Flow {
    Continue,
    Terminate,
}

/// How long the connection may stay silent on the window starting with `first`.
/// A ping is answered at once and is alone in its window. A busy connection is
/// not pinged, and its requests may take the server longer.
fn answer_timeout(first: &Request) -> Duration {
    match first.method {
        Method::Ping => PING_TIMEOUT,
        _ => PING_INTERVAL + PING_TIMEOUT,
    }
}

/// Shared loop for the tx and header listeners. It owns the consumer drain, the
/// pending-request gate + stall-resend, the answered-id tracking and the
/// backoff; the per-listener request dispatch and response handling are passed
/// as closures.
///
/// A transport read error terminates the listener: the connection is dead, so
/// it emits the error once and returns instead of looping and re-emitting.
/// Recovery is the consumer's responsibility (e.g. `HeaderStore::restart()`).
/// The connection is pinged every [`PING_INTERVAL`]; pongs never reach the
/// consumer. A window with no answer within its [`answer_timeout`] ends the
/// listener as a drop does, reporting [`raw_client::Error::Disconnected`].
pub(super) fn run_listener<RQ, RS, Req, S>(
    mut client: Client,
    send: mpsc::Sender<RS>,
    recv: mpsc::Receiver<RQ>,
    mut state: S,
    mut dispatch: impl FnMut(&mut Client, &mut S, Req, &mpsc::Sender<RS>) -> Dispatch,
    mut handle: impl FnMut(&mut Client, &mut S, Vec<Response>, &mpsc::Sender<RS>) -> Flow,
    transport_err: impl Fn(raw_client::Error) -> RS,
) where
    RQ: Into<Req>,
{
    // The requests of the window written and still awaiting a response, and
    // those the server takes only once they are answered. electrs streams
    // batch responses across multiple reads, so answered ids are dropped as
    // they arrive and the next consumer request is pulled only once the batch
    // is fully answered. `last_sent` drives a resend if it stalls.
    let mut in_flight: Vec<Request> = Vec::new();
    let mut queued: Vec<Request> = Vec::new();
    let mut last_sent = Instant::now();
    let mut backoff = Backoff::new_ms(50);
    let mut rejected_backoff = Backoff::new_ms(REJECTED_RESEND_MAX_WAIT_MS);
    // The answers of a window that come one per line, gathered until the
    // whole window is answered so that the consumer gets them together, as it
    // would the answer of an array.
    let mut held: Vec<Response> = Vec::new();
    let mut inbox: VecDeque<Req> = VecDeque::new();
    let mut last_ping = Instant::now();
    // When the connection ends if the window in flight gets no answer. Any
    // response clears it: it proves the connection alive.
    let mut answer_due: Option<Instant> = None;

    loop {
        let mut received = false;

        if answer_due.is_some_and(|due| Instant::now() >= due) {
            let _ = send.send(transport_err(raw_client::Error::Disconnected));
            return;
        }

        // Queued like any request so that it takes its slot of an in-flight
        // cap, and only on an idle connection.
        if in_flight.is_empty() && queued.is_empty() && last_ping.elapsed() >= PING_INTERVAL {
            let mut ping = Request::ping();
            client.register(&mut ping);
            queued.push(ping);
            last_ping = Instant::now();
        }

        // A pending batch unanswered too long means electrs likely dropped a
        // request (empty response while busy); resend so the batch can complete.
        if !in_flight.is_empty()
            && client.batch_limit.resends_stalled()
            && last_sent.elapsed() > STALL_RESEND_AFTER
        {
            let _ = client.write_window(&in_flight);
            last_sent = Instant::now();
        }

        // Drain the consumer channel every iteration so a disconnect is always
        // seen; processing stays gated on an empty pending batch below.
        loop {
            match recv.try_recv() {
                Ok(rq) => inbox.push_back(rq.into()),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return,
            }
        }

        // Only send the next request once the previous batch is fully answered.
        if in_flight.is_empty() && queued.is_empty() {
            if let Some(rq) = inbox.pop_front() {
                received = true;
                match dispatch(&mut client, &mut state, rq, &send) {
                    Dispatch::Sent {
                        in_flight: window,
                        queued: rest,
                    } => {
                        in_flight = window;
                        queued = rest;
                        last_sent = Instant::now();
                    }
                    Dispatch::Empty => {}
                    Dispatch::Terminate => return,
                }
            }
        }

        // The next window, once the previous one is answered and, under an
        // in-flight cap, the other connections leave slots for it.
        if in_flight.is_empty() && !queued.is_empty() {
            in_flight = client.take_window(&mut queued);
            if !in_flight.is_empty() {
                if let Err(e) = client.write_window(&in_flight) {
                    let _ = send.send(transport_err(e));
                    return;
                }
                last_sent = Instant::now();
                received = true;
            }
        }

        if let Some(first) = in_flight.first() {
            let timeout = answer_timeout(first);
            answer_due.get_or_insert_with(|| Instant::now() + timeout);
        }

        match client.inner.try_recv(&client.index) {
            Ok(Some(mut responses)) => {
                answer_due = None;
                let count = responses.len();
                responses.retain(|resp| !matches!(resp, Response::BatchRejected(_)));
                if responses.len() != count && !in_flight.is_empty() {
                    // Back in front of the queue, written again once the
                    // budget, shrunk, has room for it.
                    client.reject_window();
                    in_flight.append(&mut queued);
                    queued = std::mem::take(&mut in_flight);
                    rejected_backoff.snooze();
                }
                let answered: BTreeSet<usize> =
                    responses.iter().filter_map(|resp| resp.id()).collect();
                let before = in_flight.len();
                in_flight.retain(|rq| !answered.contains(&rq.id));
                if in_flight.len() != before {
                    last_sent = Instant::now();
                    rejected_backoff.reset();
                    if in_flight.is_empty() {
                        client.release_window();
                    }
                }
                received = true;
                held.append(&mut responses);
                if in_flight.is_empty() || !client.batch_limit.answers_one_per_line() {
                    let responses = std::mem::take(&mut held);
                    if let Flow::Terminate = handle(&mut client, &mut state, responses, &send) {
                        return;
                    }
                }
            }
            Ok(None) => {}
            Err(e) => {
                let _ = send.send(transport_err(e));
                return;
            }
        }

        if received {
            backoff.reset();
            continue;
        }
        backoff.snooze();
    }
}
