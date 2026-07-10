//! The two transports over the ONE server dispatch (REQ-COMMS-014): the UDS socket (primary, day-one) and
//! the in-memory `--batch` embedded server. Both drive the same [`Server`], so there is never a second
//! build. Plus [`serve_connection`], the server-side frame loop the daemon runs per accepted socket.

use std::sync::Arc;

use razel_os_api::{HostPath, System, UdsStream};
use razel_wire_api::protocol::generated as gen;

use crate::frame::{read_frame, read_log_batch, read_log_read, write_frame, write_log_batch, write_log_read};
use crate::log::{LogReadRequest, LogReadResponse, LogReadState};
use crate::wire::{tag, Event, Request};
use crate::{CommsError, EventBatch, EventState, ReadLimits, Reply, Server, Transport};

fn state_to_comms(s: LogReadState) -> EventState {
    match s {
        LogReadState::Data => EventState::Data,
        LogReadState::WouldBlock => EventState::WouldBlock,
        LogReadState::Eof => EventState::Eof,
        LogReadState::Closed => EventState::Closed,
        LogReadState::Failed => EventState::Failed,
        LogReadState::Expired => EventState::Expired,
    }
}

/// Decode a raw log-read answer into typed events (each `LogRecord.payload` is a generated `Event`).
fn batch_from_resp(resp: LogReadResponse) -> Result<EventBatch, CommsError> {
    let mut events = Vec::with_capacity(resp.records.len());
    for rec in &resp.records {
        events.push(Event::Stream(Event::stream_from_payload(&rec.payload)?));
    }
    Ok(EventBatch { events, next_cursor: resp.next_cursor, state: state_to_comms(resp.state), error: resp.error })
}

/// Drain an invocation's whole event stream via the cursor loop (the gwz `diff_exec` read loop). Shared by
/// both transports, so an in-memory and a UDS `send` for the SAME invocation yield identical event sequences.
fn drain_stream(transport: &dyn Transport, invocation_id: &str) -> Result<Vec<Event>, CommsError> {
    let stream_id = "drain-1";
    let mut cursor: Option<u64> = None;
    let mut out = Vec::new();
    loop {
        let batch = transport.read_events(
            invocation_id,
            stream_id,
            cursor,
            ReadLimits { max_records: Some(256), max_bytes: None },
            None, // block until data/terminal (the log is sealed by submit time in v1)
        )?;
        out.extend(batch.events);
        cursor = Some(batch.next_cursor);
        match batch.state {
            EventState::Data | EventState::WouldBlock | EventState::Expired => continue,
            EventState::Eof | EventState::Closed => break,
            EventState::Failed => {
                return Err(CommsError::Protocol {
                    detail: batch.error.unwrap_or_else(|| "event stream failed".into()),
                })
            }
        }
    }
    Ok(out)
}

// ──────────────── in-memory transport (the ratified `--batch` embedded shape) ────────────────

/// The in-memory transport: the composition root hands the client a `Server` behind the seam. Same dispatch
/// as UDS — the engine wiring is the root's business, so no engine type appears here (the wall holds).
pub struct InMemoryTransport {
    server: Arc<dyn Server>,
}

impl InMemoryTransport {
    pub fn new(server: Arc<dyn Server>) -> Self {
        InMemoryTransport { server }
    }
}

impl Transport for InMemoryTransport {
    fn send(&self, req: Request) -> Result<Vec<Event>, CommsError> {
        match self.server.dispatch(req)? {
            Reply::Ack(ev) => Ok(vec![ev]),
            Reply::Stream { invocation_id } => drain_stream(self, &invocation_id),
        }
    }
    fn read_events(
        &self,
        invocation_id: &str,
        stream_id: &str,
        cursor: Option<u64>,
        limits: ReadLimits,
        timeout_ms: Option<u64>,
    ) -> Result<EventBatch, CommsError> {
        let resp = self.server.read_log(
            invocation_id,
            LogReadRequest {
                stream_id: stream_id.to_string(),
                cursor,
                max_records: limits.max_records,
                max_bytes: limits.max_bytes,
                timeout_ms,
            },
        )?;
        batch_from_resp(resp)
    }
}

// ──────────────── UDS transport (primary, day-one) ────────────────

/// The UDS transport: a connected byte stream framed `[u32-LE len][tag][CBOR body]`, driven ONLY through
/// the `System` socket seam. Constructed via [`UdsTransport::connect`], which performs the hello handshake.
pub struct UdsTransport {
    sys: Arc<dyn System>,
    stream: UdsStream,
}

impl UdsTransport {
    /// Connect + negotiate: `uds_connect`, then hello → welcome (protocol intersection is checked server
    /// side; a mismatch is a typed `Protocol` error).
    pub fn connect(sys: Arc<dyn System>, sock: &HostPath, client_version: &str) -> Result<Self, CommsError> {
        let stream = sys
            .uds_connect(sock)
            .map_err(|e| CommsError::Transport { detail: format!("uds_connect failed: {e:?}") })?;
        let transport = UdsTransport { sys, stream };
        let hello = Request::Hello(gen::Hello {
            protocol_min: 1,
            protocol_max: 1,
            client_version: client_version.to_string(),
            features: vec![gen::FeatureId::Base],
            workspace_root: None,
            cookie: None,
        });
        match transport.send(hello)?.as_slice() {
            [Event::Welcome(_)] => Ok(transport),
            [Event::Error(e)] => Err(CommsError::Protocol { detail: format!("hello rejected: {:?}", e.code) }),
            other => Err(CommsError::Protocol { detail: format!("unexpected hello reply: {other:?}") }),
        }
    }
}

impl Transport for UdsTransport {
    fn send(&self, req: Request) -> Result<Vec<Event>, CommsError> {
        let (frame_tag, body) = req.to_wire();
        write_frame(&*self.sys, &self.stream, frame_tag, &body)?;
        let (rtag, rbody) = read_frame(&*self.sys, &self.stream)?;
        if rtag == tag::SUBMIT_ACK {
            // A streaming verb: learn the invocation id, then drain its event log via the cursor loop.
            let invocation_id = match Event::from_wire(rtag, &rbody)? {
                Event::SubmitAck(ack) => ack.invocation_id,
                other => return Err(CommsError::Protocol { detail: format!("expected SubmitAck, got {other:?}") }),
            };
            drain_stream(self, &invocation_id)
        } else {
            // A unary/ack verb: the single reply frame is the whole answer.
            Ok(vec![Event::from_wire(rtag, &rbody)?])
        }
    }

    fn read_events(
        &self,
        invocation_id: &str,
        stream_id: &str,
        cursor: Option<u64>,
        limits: ReadLimits,
        timeout_ms: Option<u64>,
    ) -> Result<EventBatch, CommsError> {
        write_log_read(
            &*self.sys,
            &self.stream,
            invocation_id,
            &LogReadRequest {
                stream_id: stream_id.to_string(),
                cursor,
                max_records: limits.max_records,
                max_bytes: limits.max_bytes,
                timeout_ms,
            },
        )?;
        let (rtag, rbody) = read_frame(&*self.sys, &self.stream)?;
        if rtag != tag::LOG_BATCH {
            return Err(CommsError::Protocol { detail: format!("expected LOG_BATCH, got frame tag {rtag}") });
        }
        batch_from_resp(read_log_batch(&rbody)?)
    }
}

// ──────────────── the server-side serve loop (per accepted connection) ────────────────

/// Serve one connection: read frames, dispatch requests (exhaustive), answer log-read cursor frames. Runs
/// until the client disconnects (clean EOF → `Ok(())`) or a `shutdown` request. A malformed/unauthored
/// request frame is reported as a typed `PROTOCOL_ERROR` frame, then the connection closes (fail-closed).
pub fn serve_connection(sys: Arc<dyn System>, stream: UdsStream, server: Arc<dyn Server>) -> Result<(), CommsError> {
    loop {
        let (frame_tag, body) = match read_frame(&*sys, &stream) {
            Ok(frame) => frame,
            Err(CommsError::Closed) => return Ok(()), // client disconnected cleanly
            Err(e) => return Err(e),
        };

        if frame_tag == tag::LOG_READ {
            let (invocation_id, req) = read_log_read(&body)?;
            let resp = server.read_log(&invocation_id, req)?;
            write_log_batch(&*sys, &stream, &resp)?;
            continue;
        }

        // A request frame — decode fail-closed (unknown tag → typed error → reported + close).
        let req = match Request::from_wire(frame_tag, &body) {
            Ok(req) => req,
            Err(e) => {
                let err = Event::Error(gen::ProtocolError {
                    code: gen::ProtocolErrorCode::UnknownRequest,
                    detail: Some(format!("{e:?}")),
                });
                let (t, b) = err.to_wire();
                let _ = write_frame(&*sys, &stream, t, &b);
                return Err(e);
            }
        };
        let is_shutdown = matches!(req, Request::Shutdown(_));
        match server.dispatch(req)? {
            Reply::Ack(ev) => {
                let (t, b) = ev.to_wire();
                write_frame(&*sys, &stream, t, &b)?;
            }
            Reply::Stream { invocation_id } => {
                let (t, b) = Event::SubmitAck(gen::SubmitAck { invocation_id }).to_wire();
                write_frame(&*sys, &stream, t, &b)?;
            }
        }
        if is_shutdown {
            return Ok(());
        }
    }
}
