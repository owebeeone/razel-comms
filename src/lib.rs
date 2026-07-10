//! `razel-comms` — the typed Request/Event protocol planes + the transport seam + the per-invocation event
//! log shell (ADR-0006; gate G7). Role `logic` in the wall: NO engine/impl deps — it sees only the wire IR
//! (`razel-wire-api`) and the `System` socket seam (`razel-os-api`, types + trait only). The client cannot
//! tell which transport it holds (in-memory `--batch` embedded server, or UDS socket), so there is never a
//! second build implementation (the razelV3 trap this lockdown closes).
//!
//! The T10 hand-rolled `WireValue::Map` request is GONE: `Request`/`Event` are closed enums over the
//! taut-generated messages, with fail-closed `to_wire`/`from_wire`; dispatch is boxed by exhaustive matches
//! + the IR-inventory gate. Event delivery rides the taut-shape `log` shape ([`log`]): one log per
//! invocation, `seq` from `LogRecord.seq`, terminal-then-`Seal`, disconnect = `EndStream`→`ProducerStop`.

pub mod frame;
pub mod log;
pub mod transport;
pub mod wire;

pub use log::{InvocationLog, LogReadRequest, LogReadResponse, LogReadState, LogRecord, LogRegistry};
pub use transport::{serve_connection, InMemoryTransport, UdsTransport};
pub use wire::{Event, Request};

/// Fail-closed transport/protocol errors — typed, never a silent default (no absorbing "empty reply").
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CommsError {
    /// The transport failed to carry the message (detail is diagnostic text, not protocol data).
    Transport { detail: String },
    /// The far side is gone; no further calls can succeed on this transport.
    Closed,
    /// A protocol-level fault: an unauthored frame tag, a malformed message, a version mismatch — loud.
    Protocol { detail: String },
}

/// Batch bounds for a log read (the taut-shape `Limits` surface; the log_id/invocation selects the log).
#[derive(Clone, Copy, Debug, Default)]
pub struct ReadLimits {
    pub max_records: Option<u32>,
    pub max_bytes: Option<u64>,
}

/// The delivery state of a read (mirrors the log shell's `LogReadState`, decoded to comms terms).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventState {
    Data,
    WouldBlock,
    Eof,
    Closed,
    Failed,
    Expired,
}

/// One cursor read of an invocation's event stream: the decoded events + the resume cursor + the state.
#[derive(Clone, Debug)]
pub struct EventBatch {
    pub events: Vec<Event>,
    pub next_cursor: u64,
    pub state: EventState,
    pub error: Option<String>,
}

/// The transport seam. A client sends a `Request` and receives the events it produced; a streaming verb
/// (build/run/query) drains the invocation's event log via [`Transport::read_events`] (the cursor loop),
/// an ack verb yields its single reply event. The client cannot tell in-memory from UDS.
pub trait Transport: Send + Sync {
    /// Send a request, get the resulting events. T10's `run_call` shape (parse → send → render) is unchanged.
    fn send(&self, req: Request) -> Result<Vec<Event>, CommsError>;
    /// The `events.subscribe` cursor-read loop primitive for an invocation's event stream.
    fn read_events(
        &self,
        invocation_id: &str,
        stream_id: &str,
        cursor: Option<u64>,
        limits: ReadLimits,
        timeout_ms: Option<u64>,
    ) -> Result<EventBatch, CommsError>;
}

/// The immediate outcome of a server dispatch: a unary ack event, or a submitted streaming invocation
/// whose event log is now populated + sealed (drain it by invocation id).
#[derive(Clone, Debug)]
pub enum Reply {
    Ack(Event),
    Stream { invocation_id: String },
}

/// The server-side request dispatch — implemented by razel-daemon over its `BuildSession` + `LogRegistry`,
/// and driven by BOTH transports (so the in-memory `--batch` path and the UDS path share one dispatch,
/// never a second build). `dispatch` is an exhaustive match over the typed `Request`: a new IR verb that
/// isn't wired breaks compilation (the anti-drift chain).
pub trait Server: Send + Sync {
    fn dispatch(&self, req: Request) -> Result<Reply, CommsError>;
    /// Read an invocation's event log (the cursor loop over the taut-shape shell).
    fn read_log(&self, invocation_id: &str, req: LogReadRequest) -> Result<LogReadResponse, CommsError>;
}
