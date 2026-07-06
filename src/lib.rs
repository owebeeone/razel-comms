//! `razel-comms` — the Request/Event protocol surface + transport seam: the ONLY thing a client may
//! speak (ADR-0006: the CLI is a pure protocol client; gate G7). Role `logic` in the dependency-deny
//! wall — NO engine/impl deps by construction; it sees only the codec-neutral wire IR.
//!
//! SKELETON: `Request`/`Event` are thin wrappers over `WireValue` — the taut protocol *schema*
//! (Hello/Event/Progress) is authored later (DR55 C14). What is frozen NOW is the seam shape: one
//! `Transport` trait implemented both by the in-memory embedded transport (the ratified `--batch`
//! daemon-rooted multi-call shape) and, later, by socket transports — the client cannot tell which
//! it holds, so there is never a second build implementation.

use razel_core::Digest;
use razel_wire_api::{canonical_digest, Codec, WireValue};

/// A protocol request (client → server). Schema later; the codec-neutral IR now.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Request(pub WireValue);

/// A protocol event (server → client).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Event(pub WireValue);

/// Fail-closed transport errors — typed, never a silent default (no absorbing "empty reply").
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CommsError {
    /// The transport failed to carry the message (detail is diagnostic text, not protocol data).
    Transport { detail: String },
    /// The far side is gone; no further calls can succeed on this transport.
    Closed,
}

impl Request {
    /// Canonical identity of a request — digest of its canonical wire bytes (REQ-CORE-001/014):
    /// any two conformant canonical codecs agree on it.
    pub fn digest<C: Codec>(&self, codec: &C) -> Digest {
        canonical_digest(codec, &self.0)
    }
}

/// The transport seam. A client sends a `Request` and receives the ordered `Event`s it produced.
/// SKELETON: synchronous request/events; streaming/cancellation arrive with the protocol schema.
pub trait Transport: Send + Sync {
    fn send(&self, req: Request) -> Result<Vec<Event>, CommsError>;
}

/// The in-memory transport: a composition root (razel-daemon) hands the client a server-side handler
/// behind the seam. This crate knows only the closure SHAPE — the handler's engine wiring is the
/// root's business, so no engine type ever appears here (the wall holds at this library seam).
pub struct InMemoryTransport {
    handler: Box<dyn Fn(Request) -> Result<Vec<Event>, CommsError> + Send + Sync>,
}

impl InMemoryTransport {
    pub fn new(
        handler: impl Fn(Request) -> Result<Vec<Event>, CommsError> + Send + Sync + 'static,
    ) -> Self {
        Self { handler: Box::new(handler) }
    }
}

impl Transport for InMemoryTransport {
    fn send(&self, req: Request) -> Result<Vec<Event>, CommsError> {
        (self.handler)(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_transport_round_trips_through_the_seam() {
        let t = InMemoryTransport::new(|req: Request| Ok(vec![Event(req.0)]));
        let evs = t.send(Request(WireValue::Text("ping".into()))).expect("handler answers");
        assert_eq!(evs, vec![Event(WireValue::Text("ping".into()))]);
    }

    #[test]
    fn transport_error_is_typed_and_loud() {
        let t = InMemoryTransport::new(|_| Err(CommsError::Closed));
        assert_eq!(t.send(Request(WireValue::Null)), Err(CommsError::Closed));
    }

    #[test]
    fn transport_is_object_safe_multi_call() {
        // The multi-call shape: MANY sends over ONE live `&dyn Transport`.
        let t = InMemoryTransport::new(|req: Request| Ok(vec![Event(req.0)]));
        let dyn_t: &dyn Transport = &t;
        for i in 0..3i128 {
            let evs = dyn_t.send(Request(WireValue::Int(i))).expect("each call answers");
            assert_eq!(evs, vec![Event(WireValue::Int(i))]);
        }
    }
}
