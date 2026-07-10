//! The typed protocol planes — `Request` (client→server) and `Event` (server→client), each a closed
//! enum over the taut-generated messages (decision A). `to_wire`/`from_wire` are fail-closed: a message
//! is `(frame tag, taut-CBOR body)`; an unauthored tag at the frame boundary is a typed error, never
//! ignored (REQ-COMMS-012 / `unknown_request_is_loud`). Hand-written wire types for protocol messages
//! are impossible — the bytes come only from the vendored generated codec in `razel-wire-api`.

use razel_wire_api::protocol::{cbor_encode, cbor_try_decode, generated as gen, Cbor, DecodeError};

use crate::CommsError;

// ──────────────── frame tags — the method/message discriminants (stable; a rename never moves bytes) ────────────────
pub mod tag {
    // requests (client → server) — 1:1 with the IR service verbs.
    pub const HELLO: u8 = 1;
    pub const BUILD: u8 = 2;
    pub const RUN: u8 = 3;
    pub const QUERY: u8 = 4;
    pub const AFFECTED: u8 = 5;
    pub const VERSION: u8 = 6;
    pub const PING: u8 = 7;
    pub const CANCEL: u8 = 8;
    pub const SHUTDOWN: u8 = 9;

    // replies / events (server → client).
    pub const WELCOME: u8 = 20;
    pub const SUBMIT_ACK: u8 = 21;
    pub const STREAM: u8 = 22; // one `events.subscribe` log record (a generated Event)
    pub const PONG: u8 = 23;
    pub const VERSION_INFO: u8 = 24;
    pub const CANCEL_ACK: u8 = 25;
    pub const SHUTDOWN_ACK: u8 = 26;
    pub const IMPACT: u8 = 27;
    pub const PROTOCOL_ERROR: u8 = 28;

    // log-shape read surface (control frames; NOT IR messages — the shape_log cursor surface).
    pub const LOG_READ: u8 = 40;
    pub const LOG_BATCH: u8 = 41;
}

/// The request method names, in IR order — the closed request inventory (REQ-COMMS-003). The daemon's
/// served-method set is checked against the IR service inventory by `method_inventory_vs_ir`.
pub const REQUEST_METHODS: &[&str] =
    &["hello", "build", "run", "query", "affected", "version", "ping", "cancel", "shutdown"];

fn enc(c: &Cbor) -> Vec<u8> {
    cbor_encode(c)
}
fn dec_cbor(body: &[u8]) -> Result<Cbor, CommsError> {
    cbor_try_decode(body).map_err(|e| CommsError::Protocol { detail: format!("frame body is not valid CBOR: {e:?}") })
}
fn map_dec(e: DecodeError) -> CommsError {
    CommsError::Protocol { detail: format!("protocol message decode failed: {e:?}") }
}

// ──────────────── Request (client → server) ────────────────

/// The closed request inventory — one arm per IR verb (REQ-COMMS-003). No hand-rolled `WireValue::Map`:
/// every arm's bytes are the generated message's own fail-closed codec.
#[derive(Clone, Debug, PartialEq)]
pub enum Request {
    Hello(gen::Hello),
    Build(gen::BuildRequest),
    Run(gen::RunRequest),
    Query(gen::QueryRequest),
    Affected(gen::AffectedRequest),
    Version,
    Ping,
    Cancel(gen::CancelRequest),
    Shutdown(gen::ShutdownRequest),
}

impl Request {
    /// The IR method name this request dispatches to (the daemon's exhaustive match asserts this).
    pub fn method_name(&self) -> &'static str {
        match self {
            Request::Hello(_) => "hello",
            Request::Build(_) => "build",
            Request::Run(_) => "run",
            Request::Query(_) => "query",
            Request::Affected(_) => "affected",
            Request::Version => "version",
            Request::Ping => "ping",
            Request::Cancel(_) => "cancel",
            Request::Shutdown(_) => "shutdown",
        }
    }

    /// `(frame tag, taut-CBOR body)`. Paramless verbs carry an empty body.
    pub fn to_wire(&self) -> (u8, Vec<u8>) {
        match self {
            Request::Hello(m) => (tag::HELLO, enc(&m.to_cbor())),
            Request::Build(m) => (tag::BUILD, enc(&m.to_cbor())),
            Request::Run(m) => (tag::RUN, enc(&m.to_cbor())),
            Request::Query(m) => (tag::QUERY, enc(&m.to_cbor())),
            Request::Affected(m) => (tag::AFFECTED, enc(&m.to_cbor())),
            Request::Version => (tag::VERSION, Vec::new()),
            Request::Ping => (tag::PING, Vec::new()),
            Request::Cancel(m) => (tag::CANCEL, enc(&m.to_cbor())),
            Request::Shutdown(m) => (tag::SHUTDOWN, enc(&m.to_cbor())),
        }
    }

    /// Decode a framed request — fail-closed. An unauthored tag is a typed error, never a silent default.
    pub fn from_wire(frame_tag: u8, body: &[u8]) -> Result<Request, CommsError> {
        match frame_tag {
            tag::HELLO => Ok(Request::Hello(gen::Hello::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            tag::BUILD => Ok(Request::Build(gen::BuildRequest::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            tag::RUN => Ok(Request::Run(gen::RunRequest::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            tag::QUERY => Ok(Request::Query(gen::QueryRequest::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            tag::AFFECTED => Ok(Request::Affected(gen::AffectedRequest::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            tag::VERSION => Ok(Request::Version),
            tag::PING => Ok(Request::Ping),
            tag::CANCEL => Ok(Request::Cancel(gen::CancelRequest::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            tag::SHUTDOWN => Ok(Request::Shutdown(gen::ShutdownRequest::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            other => {
                // MUTANT `mutant_unknown_request_ignored`: ABSORB an unauthored verb as a no-op ping instead
                // of a loud typed error — the exact drift REQ-COMMS-012 forbids. `unknown_request_is_loud`
                // must go RED. Never enable in a real build.
                #[cfg(feature = "mutant_unknown_request_ignored")]
                {
                    let _ = other;
                    return Ok(Request::Ping);
                }
                #[cfg(not(feature = "mutant_unknown_request_ignored"))]
                Err(CommsError::Protocol {
                    detail: format!("unknown request frame tag {other} — not in the IR service inventory"),
                })
            }
        }
    }
}

// ──────────────── Event (server → client) ────────────────

/// The server→client frame vocabulary — the streaming `events.subscribe` Event plus the unary acks and
/// the typed protocol error. Each arm wraps a generated message; `render_event` (in razel-cli) matches
/// these arms exhaustively (no wildcard).
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Welcome(gen::Welcome),
    SubmitAck(gen::SubmitAck),
    /// One `events.subscribe` record: the flat generated Event (accepted/progress/diagnostic/result/error/cancelled).
    Stream(gen::Event),
    Pong(gen::Pong),
    VersionInfo(gen::VersionInfo),
    CancelAck(gen::CancelAck),
    ShutdownAck(gen::ShutdownAck),
    Impact(gen::ImpactSet),
    Error(gen::ProtocolError),
}

impl Event {
    pub fn to_wire(&self) -> (u8, Vec<u8>) {
        match self {
            Event::Welcome(m) => (tag::WELCOME, enc(&m.to_cbor())),
            Event::SubmitAck(m) => (tag::SUBMIT_ACK, enc(&m.to_cbor())),
            Event::Stream(m) => (tag::STREAM, enc(&m.to_cbor())),
            Event::Pong(m) => (tag::PONG, enc(&m.to_cbor())),
            Event::VersionInfo(m) => (tag::VERSION_INFO, enc(&m.to_cbor())),
            Event::CancelAck(m) => (tag::CANCEL_ACK, enc(&m.to_cbor())),
            Event::ShutdownAck(m) => (tag::SHUTDOWN_ACK, enc(&m.to_cbor())),
            Event::Impact(m) => (tag::IMPACT, enc(&m.to_cbor())),
            Event::Error(m) => (tag::PROTOCOL_ERROR, enc(&m.to_cbor())),
        }
    }

    pub fn from_wire(frame_tag: u8, body: &[u8]) -> Result<Event, CommsError> {
        match frame_tag {
            tag::WELCOME => Ok(Event::Welcome(gen::Welcome::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            tag::SUBMIT_ACK => Ok(Event::SubmitAck(gen::SubmitAck::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            tag::STREAM => Ok(Event::Stream(gen::Event::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            tag::PONG => Ok(Event::Pong(gen::Pong::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            tag::VERSION_INFO => Ok(Event::VersionInfo(gen::VersionInfo::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            tag::CANCEL_ACK => Ok(Event::CancelAck(gen::CancelAck::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            tag::SHUTDOWN_ACK => Ok(Event::ShutdownAck(gen::ShutdownAck::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            tag::IMPACT => Ok(Event::Impact(gen::ImpactSet::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            tag::PROTOCOL_ERROR => Ok(Event::Error(gen::ProtocolError::from_cbor(&dec_cbor(body)?).map_err(map_dec)?)),
            other => Err(CommsError::Protocol { detail: format!("unknown event frame tag {other}") }),
        }
    }

    /// The taut-encoded bytes of a streaming Event's payload — what a `LogRecord.payload` carries.
    pub fn stream_payload(ev: &gen::Event) -> Vec<u8> {
        enc(&ev.to_cbor())
    }

    /// Decode a streaming Event from a `LogRecord.payload`.
    pub fn stream_from_payload(payload: &[u8]) -> Result<gen::Event, CommsError> {
        gen::Event::from_cbor(&dec_cbor(payload)?).map_err(map_dec)
    }
}
