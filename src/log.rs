//! The per-invocation event log shell — the blocking Mutex+Condvar pump around the `taut-shape`
//! [`LogNode`] mailbox engine (decision D). Ported from the gwz `diff/log_service.rs` shell (~390 lines):
//! the engine is pure/sans-io (never locks, never blocks); this shell owns the lock, mints
//! invocation-scoped log ids, and turns the engine's park/release protocol into a blocking cursor read.
//!
//! The delivery contract falls out structurally:
//!   * `seq` authority is `LogRecord.seq` (gap-free from 1 by construction — REQ-COMMS-002).
//!   * `Accepted` is record #1; the terminal (`Result`/`Error`) is followed by `Seal`; nothing can append
//!     after (REQ-COMMS-001). A `Push` after the terminal surfaces as a log diagnostic, never an event.
//!   * consumer disconnect = `EndStream` → `ProducerStop` under `stop_when=last_reader` (REQ-COMMS-006).

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};

use taut_shape::{
    Config, Cursor, Input, Limits, LogNode, Output, Record, Response, State, StopReason, StopWhen, StreamId,
};

/// A cursor read request against an invocation's event log (the taut-shape `LogReadRequest` surface,
/// minus the log_id which selects the log).
#[derive(Clone, Debug, Default)]
pub struct LogReadRequest {
    pub stream_id: String,
    pub cursor: Option<u64>,
    pub max_records: Option<u32>,
    pub max_bytes: Option<u64>,
    /// taut-shape D14: `None` blocks until data/terminal; `Some(0)` probes; `Some(n>0)` degrades to a probe (v1).
    pub timeout_ms: Option<u64>,
}

/// One appended record: its window `seq` + the opaque taut-encoded payload (a generated `Event` blob).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogRecord {
    pub seq: u64,
    pub payload: Vec<u8>,
}

/// The delivery state of a read answer (mirrors the engine's `State` so callers do not name taut-shape).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogReadState {
    Data,
    WouldBlock,
    Eof,
    Closed,
    Failed,
    Expired,
}

/// A cursor read answer: the records delivered + the resume cursor (ALWAYS present) + the state.
#[derive(Clone, Debug)]
pub struct LogReadResponse {
    pub records: Vec<LogRecord>,
    pub next_cursor: u64,
    pub state: LogReadState,
    pub error: Option<String>,
}

struct Shared {
    node: LogNode,
    /// Set when the engine emits `ProducerStop` (last reader gone / Close). The build render loop polls this.
    stop: Option<StopReason>,
}

/// One invocation-scoped event log: the mailbox engine under a lock + a condvar for blocking reads.
/// Cloneable handle (`Arc` inside) so a producer and a reader share one log.
#[derive(Clone)]
pub struct InvocationLog {
    shared: Arc<(Mutex<Shared>, Condvar)>,
}

impl InvocationLog {
    pub fn new() -> Self {
        // stop_when=last_reader (REQ-COMMS-006): the last reader leaving stops the producer.
        let node = LogNode::new(Config { stop_when: StopWhen::LastReader });
        InvocationLog { shared: Arc::new((Mutex::new(Shared { node, stop: None }), Condvar::new())) }
    }

    // ── producer API ──────────────────────────────────────────────────────────

    /// Append one taut-encoded event payload (assigns `seq := head + 1`; first record `seq = 1`).
    pub fn push_payload(&self, payload: Vec<u8>) {
        self.feed(Input::Push { payload });
    }

    /// Seal the log: finite + complete. Drained readers now see `Eof`; a later push is a diagnostic.
    pub fn seal(&self) {
        // MUTANT `mutant_event_after_terminal`: SKIP the Seal, so a push after the terminal event reaches
        // the stream as a record — the exact REQ-COMMS-001 break. `one_terminal_event_per_invocation` reds.
        #[cfg(feature = "mutant_event_after_terminal")]
        return;
        #[cfg(not(feature = "mutant_event_after_terminal"))]
        self.feed(Input::Seal);
    }

    /// Close the log. `None` → readers see `Closed`; `Some(msg)` → `Failed` with the message. Idempotent.
    pub fn close(&self, error: Option<String>) {
        let error = error.map(|message| taut_shape::Error {
            code: taut_shape::ErrorCode::ProducerError,
            message: Some(message),
        });
        self.feed(Input::Close { error });
    }

    /// Whether the engine has told the producer to stop (last reader gone, or a Close).
    pub fn should_stop(&self) -> bool {
        let (lock, _) = &*self.shared;
        lock.lock().unwrap().stop.is_some()
    }

    // ── consumer API ──────────────────────────────────────────────────────────

    /// Blocking cursor read. `timeout_ms = None` blocks until data/terminal; `Some(0)` probes; `Some(n>0)`
    /// degrades to a probe in v1 (no core-side clock — the gwz shell policy).
    pub fn read(&self, request: &LogReadRequest) -> LogReadResponse {
        let (lock, cv) = &*self.shared;
        let stream = StreamId::new(&request.stream_id);
        let cursor = request.cursor.map(Cursor::new);
        let limits = Limits { max_records: request.max_records, max_bytes: request.max_bytes };

        let mut guard = lock.lock().unwrap();
        loop {
            let outputs = guard.node.handle(Input::Read {
                stream_id: stream.clone(),
                cursor,
                limits,
                timeout_ms: match request.timeout_ms {
                    Some(0) => Some(0),
                    Some(_) => Some(0), // bounded waits degrade to a probe (no core-side timer in v1)
                    None => None,
                },
            });
            if let Some(response) = route_response(&mut guard, outputs, &stream) {
                return to_read_response(response);
            }
            // Parked (caught-up + live, timeout None): block until a producer input notifies, then re-Read.
            guard = cv.wait(guard).unwrap();
        }
    }

    /// End a reader's stream (taut-shape D4): drop its held read and, under `stop_when=last_reader`, fire
    /// `ProducerStop` if it was the last reader. The disconnect-cleanup mechanism the transport injects.
    pub fn end_stream(&self, stream_id: &str) {
        // MUTANT `mutant_disconnect_leaks_producer`: never inject EndStream, so ProducerStop never fires and
        // the producer leaks past client disconnect. `disconnect_cancels_and_reaps` reds.
        #[cfg(feature = "mutant_disconnect_leaks_producer")]
        {
            let _ = stream_id;
            return;
        }
        #[cfg(not(feature = "mutant_disconnect_leaks_producer"))]
        self.feed(Input::EndStream { stream_id: StreamId::new(stream_id) });
    }

    // ── internals ─────────────────────────────────────────────────────────────

    fn feed(&self, input: Input) {
        let (lock, cv) = &*self.shared;
        let mut guard = lock.lock().unwrap();
        let outputs = guard.node.handle(input);
        for output in outputs {
            if let Output::ProducerStop { reason } = output {
                guard.stop.get_or_insert(reason);
            }
        }
        cv.notify_all();
    }
}

impl Default for InvocationLog {
    fn default() -> Self {
        Self::new()
    }
}

/// Route a `Read`'s outputs: the `Response` addressed to `stream` if the engine produced one, else `None`
/// (parked). `SetTimer` is answered immediately (v1 has no clock — a would_block probe).
fn route_response(shared: &mut Shared, outputs: Vec<Output>, stream: &StreamId) -> Option<Response> {
    let mut answer: Option<Response> = None;
    for output in outputs {
        match output {
            Output::Response(response) if &response.stream_id == stream => answer = Some(response),
            Output::Response(_) => {}
            Output::SetTimer { .. } => {}
            Output::CancelTimer { .. } => {}
            Output::ProducerStop { reason } => {
                shared.stop.get_or_insert(reason);
            }
            Output::Diagnostic(_) => {}
        }
    }
    answer
}

fn to_read_response(response: Response) -> LogReadResponse {
    LogReadResponse {
        records: response
            .records
            .into_iter()
            .map(|Record { seq, payload }| LogRecord { seq, payload })
            .collect(),
        next_cursor: response.next_cursor.seq,
        state: to_read_state(response.state),
        error: response.error.and_then(|e| e.message),
    }
}

fn to_read_state(state: State) -> LogReadState {
    match state {
        State::Data => LogReadState::Data,
        State::WouldBlock => LogReadState::WouldBlock,
        State::Eof => LogReadState::Eof,
        State::Closed => LogReadState::Closed,
        State::Failed => LogReadState::Failed,
        State::Expired => LogReadState::Expired,
    }
}

/// A registry of invocation event logs, keyed by invocation id (server-authoritative). The daemon mints a
/// log per submit and the `events.subscribe` reader looks it up by invocation id. Dropping the registry
/// entry (or `release` on the last reader) frees the invocation's retained state.
#[derive(Clone, Default)]
pub struct LogRegistry {
    logs: Arc<Mutex<HashMap<String, InvocationLog>>>,
    next_id: Arc<Mutex<u64>>,
}

impl LogRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint a fresh log under a new unique invocation id (server-authoritative). Returns `(invocation_id, log)`.
    pub fn create(&self) -> (String, InvocationLog) {
        let invocation_id = {
            let mut next = self.next_id.lock().unwrap();
            *next += 1;
            format!("inv-{:012}", *next)
        };
        let log = InvocationLog::new();
        self.logs.lock().unwrap().insert(invocation_id.clone(), log.clone());
        (invocation_id, log)
    }

    /// Look up a log by invocation id.
    pub fn get(&self, invocation_id: &str) -> Option<InvocationLog> {
        self.logs.lock().unwrap().get(invocation_id).cloned()
    }

    /// Release a log's state (end of invocation / last reader). Idempotent.
    pub fn release(&self, invocation_id: &str) {
        self.logs.lock().unwrap().remove(invocation_id);
    }
}
