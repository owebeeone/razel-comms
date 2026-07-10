//! razel-comms gates (RazelV4CommsProtocolLockdown §4). Log-shell invariants + framing + transport
//! equivalence, exercised without the engine (a stub `Server` produces a fixed build log). The UDS legs
//! run over the in-memory paired-stream `FakeSystem` — the SAME transport code the daemon runs over a real
//! `DarwinSystem` socket (the socket twin lives in razel-daemon/tests/socket_e2e.rs).
//!
//! Row red-first mutants (tools/gate.sh runs each and requires RED):
//!   mutant_unknown_request_ignored   → unknown_request_is_loud
//!   mutant_event_after_terminal      → one_terminal_event_per_invocation
//!   mutant_disconnect_leaks_producer → disconnect_cancels_and_reaps
//!
//! HANG-PROOF: every test body runs under [`hang_proof`]. A mutant flipping one law must make this
//! binary FAIL, never hang — under `mutant_event_after_terminal` the skipped `Seal` leaves the log live,
//! so a blocking (`timeout_ms: None`) drain in `Transport::send` parks forever on the v1 shell's condvar
//! (no clock, no producer input, no wake). The harness turns that park into a deadline panic, so the
//! UNFILTERED per-feature gate run (`cargo test -p razel-comms --features <mutant> --test comms`)
//! terminates RED.

use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use razel_comms::{
    serve_connection, CommsError, Event, InMemoryTransport, InvocationLog, LogReadRequest, LogReadResponse,
    LogReadState, LogRecord, LogRegistry, Reply, Request, Server, Transport, UdsTransport,
};
use razel_os_api::conformance::FakeSystem;
use razel_os_api::{HostPath, System};
use razel_wire_api::protocol::generated as gen;

// ──────────────── hang-proof harness ────────────────

/// Deadline for one test body — generous (bodies finish in ms) but bounded, so a wedged blocking read
/// becomes a terminating failure instead of a >1h hang.
const HANG_DEADLINE: Duration = Duration::from_secs(10);

/// Run the test body on a worker thread and require it to finish within [`HANG_DEADLINE`]. On timeout
/// the TEST thread panics (RED, terminating); a worker that panicked (a normal assertion failure)
/// propagates as a failure too — its own message was already printed by the panic hook. The parked
/// worker thread leaks and is reaped at process exit; the harness never joins it.
fn hang_proof<T: Send + 'static>(body: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(body());
    });
    match rx.recv_timeout(HANG_DEADLINE) {
        Ok(v) => v,
        Err(RecvTimeoutError::Disconnected) => panic!("test body panicked (see the failure output above)"),
        Err(RecvTimeoutError::Timeout) => panic!(
            "hang-proof deadline exceeded ({HANG_DEADLINE:?}): a blocking read/send never completed \
             (a broken Seal/ProducerStop parks the v1 shell's condvar forever) — failing RED instead of hanging"
        ),
    }
}

// ──────────────── fixtures ────────────────

fn ev(kind: gen::EventKind, fill: impl FnOnce(&mut gen::Event)) -> gen::Event {
    let mut e = gen::Event { kind, ..Default::default() };
    fill(&mut e);
    e
}
fn accepted() -> Vec<u8> {
    Event::stream_payload(&ev(gen::EventKind::Accepted, |e| {
        e.node = Some(gen::NodeEvent { activity: gen::ActivityKind::Build, completed: None, total: None });
    }))
}
fn result() -> Vec<u8> {
    Event::stream_payload(&ev(gen::EventKind::Result, |e| {
        e.result = Some(gen::ResultPayload {
            success: true,
            outputs: vec![gen::BuiltOutput { exec_path: "x".into(), host_path: "/w/x".into() }],
        });
    }))
}
fn diagnostic() -> Vec<u8> {
    Event::stream_payload(&ev(gen::EventKind::Diagnostic, |e| {
        e.diag = Some(gen::DiagBody { code: gen::DiagCode::Note, detail: None });
    }))
}

fn build_req() -> Request {
    Request::Build(gen::BuildRequest { invocation_id: String::new(), args: vec!["//x:y".into()], cwd: String::new() })
}

/// A stub server: a fixed build log (Accepted + Result) — no engine.
struct StubServer {
    logs: LogRegistry,
}
impl StubServer {
    fn new() -> Self {
        StubServer { logs: LogRegistry::new() }
    }
}
impl Server for StubServer {
    fn dispatch(&self, req: Request) -> Result<Reply, CommsError> {
        Ok(match req {
            Request::Hello(_) => Reply::Ack(Event::Welcome(gen::Welcome {
                protocol: 1,
                server_version: "stub".into(),
                features: vec![gen::FeatureId::Base],
            })),
            Request::Ping => Reply::Ack(Event::Pong(gen::Pong { token: None })),
            Request::Build(_) => {
                let (invocation_id, log) = self.logs.create();
                log.push_payload(accepted());
                log.push_payload(result());
                log.seal();
                Reply::Stream { invocation_id }
            }
            other => Reply::Ack(Event::Error(gen::ProtocolError {
                code: gen::ProtocolErrorCode::Unsupported,
                detail: Some(other.method_name().into()),
            })),
        })
    }
    fn read_log(&self, invocation_id: &str, req: LogReadRequest) -> Result<LogReadResponse, CommsError> {
        self.logs
            .get(invocation_id)
            .map(|log| log.read(&req))
            .ok_or_else(|| CommsError::Protocol { detail: format!("unknown invocation {invocation_id}") })
    }
}

fn read_all(log: &InvocationLog) -> Vec<LogRecord> {
    let mut cursor = None;
    let mut out = Vec::new();
    loop {
        let resp = log.read(&LogReadRequest {
            stream_id: "reader".into(),
            cursor,
            max_records: Some(64),
            max_bytes: None,
            timeout_ms: Some(0), // probe — never block a test
        });
        out.extend(resp.records.iter().cloned());
        cursor = Some(resp.next_cursor);
        match resp.state {
            LogReadState::Data => continue,
            _ => break, // Eof (sealed) or WouldBlock (caught-up live) — nothing more available now
        }
    }
    out
}

// ──────────────── the gates ────────────────

/// `unknown_request_is_loud` (+ mutant_unknown_request_ignored): an unauthored frame tag at the boundary
/// is a typed error, never absorbed into a default request.
#[test]
fn unknown_request_is_loud() {
    hang_proof(|| {
        let r = Request::from_wire(99, &[]);
        assert!(
            matches!(r, Err(CommsError::Protocol { .. })),
            "an unauthored request frame tag must be a typed Protocol error, got {r:?}"
        );
    });
}

/// `one_terminal_event_per_invocation` + `seq_gapless_from_one` (+ mutant_event_after_terminal): after the
/// terminal event + Seal, a further push does NOT reach the stream; seq is gap-free from 1.
#[test]
fn one_terminal_event_per_invocation() {
    hang_proof(|| {
        let log = InvocationLog::new();
        log.push_payload(accepted()); // seq 1
        log.push_payload(result()); // seq 2 (terminal)
        log.seal();
        log.push_payload(diagnostic()); // post-terminal — MUST be a diagnostic, never an appended event

        let recs = read_all(&log);
        assert_eq!(recs.len(), 2, "exactly the pre-terminal + terminal events; nothing after Seal, got {recs:?}");
        for (i, rec) in recs.iter().enumerate() {
            assert_eq!(rec.seq, (i as u64) + 1, "seq must be gap-free from 1");
        }
        let terminal = Event::stream_from_payload(&recs[1].payload).expect("decode terminal");
        assert_eq!(terminal.kind, gen::EventKind::Result, "the last event is the terminal Result");
    });
}

/// `disconnect_cancels_and_reaps` (+ mutant_disconnect_leaks_producer): a reader disconnecting (`EndStream`)
/// fires `ProducerStop` under `stop_when=last_reader` — the reap mechanism a transport-death injects.
#[test]
fn disconnect_cancels_and_reaps() {
    hang_proof(|| {
        let log = InvocationLog::new();
        // Establish a reader stream (D4: first use of the stream id creates its session — reader count 1).
        let _ = log.read(&LogReadRequest {
            stream_id: "reader".into(),
            cursor: None,
            max_records: Some(8),
            max_bytes: None,
            timeout_ms: Some(0),
        });
        assert!(!log.should_stop(), "the producer runs while a reader is present");
        log.end_stream("reader"); // the consumer went away
        assert!(log.should_stop(), "the last reader leaving must fire ProducerStop (disconnect reap)");
    });
}

/// The UDS transport (over the Fake socket): connect + hello handshake + build submit + the read_events
/// cursor loop draining the invocation's log — the full framed path the daemon runs over a real socket.
#[test]
fn uds_transport_build_round_trips_over_fake_socket() {
    hang_proof(|| {
        let sys: Arc<dyn System> = Arc::new(FakeSystem::new());
        let server: Arc<dyn Server> = Arc::new(StubServer::new());
        let sock = HostPath::new("/sock/comms-build");

        let listener = sys.uds_bind_listen(&sock).expect("bind");
        let server_sys = sys.clone();
        let handle = thread::spawn(move || {
            let stream = server_sys.uds_accept(&listener).expect("accept");
            let _ = serve_connection(server_sys, stream, server);
        });

        let transport = UdsTransport::connect(sys.clone(), &sock, "razel-test").expect("connect + hello");
        let events = transport.send(build_req()).expect("build over UDS");
        assert_eq!(events.len(), 2, "the drained stream: Accepted + Result, got {events:?}");
        assert!(matches!(events[1], Event::Stream(ref e) if e.kind == gen::EventKind::Result));

        drop(transport); // closes the socket → serve_connection ends
        handle.join().expect("server thread joins");
    });
}

/// The SAME build over the in-memory transport and the UDS transport yields IDENTICAL decoded events
/// (modulo transport identity — the flat Event carries no invocation id). The comms-level `uds_and_batch`
/// twin (the engine-backed one is in razel-daemon/tests/socket_e2e.rs).
#[test]
fn uds_and_in_memory_yield_identical_events() {
    hang_proof(|| {
        let server: Arc<dyn Server> = Arc::new(StubServer::new());

        let mem = InMemoryTransport::new(server.clone());
        let mem_events = mem.send(build_req()).expect("in-memory build");

        let sys: Arc<dyn System> = Arc::new(FakeSystem::new());
        let sock = HostPath::new("/sock/comms-eq");
        let listener = sys.uds_bind_listen(&sock).expect("bind");
        let server_sys = sys.clone();
        let srv = server.clone();
        let handle = thread::spawn(move || {
            let stream = server_sys.uds_accept(&listener).expect("accept");
            let _ = serve_connection(server_sys, stream, srv);
        });
        let uds = UdsTransport::connect(sys.clone(), &sock, "razel-test").expect("connect + hello");
        let uds_events = uds.send(build_req()).expect("uds build");
        drop(uds);
        handle.join().expect("server thread joins");

        assert_eq!(mem_events, uds_events, "identical build over both transports must decode to identical events");
    });
}
