//! Byte-stream framing over the `System` socket capability: `[u32-LE len][tag byte][CBOR body]` (the
//! taut-shape-tool reference framing), fail-closed at the frame boundary (length guard, truncation → typed
//! error). The socket bytes come ONLY through `razel-os-api::System` (the raw-OS wall) — this layer never
//! names `std::net`. Plus the log-shape read surface (`LOG_READ`/`LOG_BATCH`) as fixed-binary CONTROL
//! frames — deliberately NOT CBOR protocol messages (they are the shape_log cursor surface, not IR).

use razel_os_api::{OsError, System, UdsStream};

use crate::log::{LogReadRequest, LogReadResponse, LogReadState, LogRecord};
use crate::wire::tag;
use crate::CommsError;

/// A sanity cap so a corrupt/hostile length prefix cannot force a huge allocation (fail-closed).
const MAX_FRAME: usize = 64 * 1024 * 1024;

fn os_write_err(_e: OsError) -> CommsError {
    // A write failure means the peer is gone (broken pipe / reset) — treat as a closed transport.
    CommsError::Closed
}
fn os_read_err(e: OsError) -> CommsError {
    CommsError::Transport { detail: format!("socket read failed: {e:?}") }
}

fn write_all(sys: &dyn System, stream: &UdsStream, bytes: &[u8]) -> Result<(), CommsError> {
    let mut off = 0;
    while off < bytes.len() {
        match sys.stream_write(stream, &bytes[off..]).map_err(os_write_err)? {
            0 => return Err(CommsError::Closed),
            n => off += n,
        }
    }
    Ok(())
}

/// Fill `buf` exactly. `Ok(false)` == a clean EOF BEFORE any byte (peer closed at the frame boundary);
/// `Ok(true)` == filled; a mid-fill EOF is a typed truncation error.
fn read_fill(sys: &dyn System, stream: &UdsStream, buf: &mut [u8]) -> Result<bool, CommsError> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = sys.stream_read(stream, &mut buf[filled..]).map_err(os_read_err)?;
        if n == 0 {
            if filled == 0 {
                return Ok(false); // clean EOF at the boundary
            }
            return Err(CommsError::Protocol { detail: "truncated frame (EOF mid-frame)".into() });
        }
        filled += n;
    }
    Ok(true)
}

/// Write one frame: `[u32-LE (1+body.len())][tag][body]`.
pub fn write_frame(sys: &dyn System, stream: &UdsStream, frame_tag: u8, body: &[u8]) -> Result<(), CommsError> {
    let total = 1 + body.len();
    if total > MAX_FRAME {
        return Err(CommsError::Protocol { detail: format!("outbound frame too large: {total} bytes") });
    }
    let mut buf = Vec::with_capacity(4 + total);
    buf.extend_from_slice(&(total as u32).to_le_bytes());
    buf.push(frame_tag);
    buf.extend_from_slice(body);
    write_all(sys, stream, &buf)
}

/// Read one frame → `(tag, body)`. A clean EOF at the boundary is `CommsError::Closed`; a bad length or a
/// mid-frame EOF is a typed error (fail-closed — never a silent short read).
pub fn read_frame(sys: &dyn System, stream: &UdsStream) -> Result<(u8, Vec<u8>), CommsError> {
    let mut lenbuf = [0u8; 4];
    if !read_fill(sys, stream, &mut lenbuf)? {
        return Err(CommsError::Closed);
    }
    let total = u32::from_le_bytes(lenbuf) as usize;
    if total == 0 || total > MAX_FRAME {
        return Err(CommsError::Protocol { detail: format!("bad frame length {total}") });
    }
    let mut frame = vec![0u8; total];
    if !read_fill(sys, stream, &mut frame)? {
        return Err(CommsError::Protocol { detail: "truncated frame after length prefix".into() });
    }
    Ok((frame[0], frame[1..].to_vec()))
}

// ──────────────── the log-shape read surface — fixed-binary CONTROL frames (NOT IR messages) ────────────────

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], CommsError> {
        let end = self.pos.checked_add(n).filter(|e| *e <= self.buf.len())
            .ok_or_else(|| CommsError::Protocol { detail: "truncated control frame".into() })?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32, CommsError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, CommsError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn u8(&mut self) -> Result<u8, CommsError> {
        Ok(self.take(1)?[0])
    }
    fn bytes(&mut self) -> Result<Vec<u8>, CommsError> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    fn string(&mut self) -> Result<String, CommsError> {
        String::from_utf8(self.bytes()?).map_err(|_| CommsError::Protocol { detail: "non-utf8 control string".into() })
    }
}

fn state_code(s: LogReadState) -> u8 {
    match s {
        LogReadState::Data => 0,
        LogReadState::WouldBlock => 1,
        LogReadState::Eof => 2,
        LogReadState::Closed => 3,
        LogReadState::Failed => 4,
        LogReadState::Expired => 5,
    }
}
fn state_from_code(c: u8) -> Result<LogReadState, CommsError> {
    Ok(match c {
        0 => LogReadState::Data,
        1 => LogReadState::WouldBlock,
        2 => LogReadState::Eof,
        3 => LogReadState::Closed,
        4 => LogReadState::Failed,
        5 => LogReadState::Expired,
        other => return Err(CommsError::Protocol { detail: format!("bad log state code {other}") }),
    })
}

/// Write a `LOG_READ` control frame: the cursor request for an invocation's event log.
pub fn write_log_read(
    sys: &dyn System,
    stream: &UdsStream,
    invocation_id: &str,
    req: &LogReadRequest,
) -> Result<(), CommsError> {
    let mut body = Vec::new();
    put_bytes(&mut body, invocation_id.as_bytes());
    put_bytes(&mut body, req.stream_id.as_bytes());
    match req.cursor {
        Some(c) => {
            body.push(1);
            put_u64(&mut body, c);
        }
        None => body.push(0),
    }
    match req.max_records {
        Some(m) => {
            body.push(1);
            put_u32(&mut body, m);
        }
        None => body.push(0),
    }
    // timeout: 0 = None (block), 1 = Some(0) probe (v1 has no bounded wait).
    body.push(if req.timeout_ms.is_some() { 1 } else { 0 });
    write_frame(sys, stream, tag::LOG_READ, &body)
}

/// Decode a `LOG_READ` control frame body → `(invocation_id, LogReadRequest)`.
pub fn read_log_read(body: &[u8]) -> Result<(String, LogReadRequest), CommsError> {
    let mut r = Reader::new(body);
    let invocation_id = r.string()?;
    let stream_id = r.string()?;
    let cursor = if r.u8()? == 1 { Some(r.u64()?) } else { None };
    let max_records = if r.u8()? == 1 { Some(r.u32()?) } else { None };
    let timeout_ms = if r.u8()? == 1 { Some(0) } else { None };
    Ok((invocation_id, LogReadRequest { stream_id, cursor, max_records, max_bytes: None, timeout_ms }))
}

/// Write a `LOG_BATCH` control frame: a cursor read answer (records + next_cursor + state).
pub fn write_log_batch(sys: &dyn System, stream: &UdsStream, resp: &LogReadResponse) -> Result<(), CommsError> {
    let mut body = Vec::new();
    put_u64(&mut body, resp.next_cursor);
    body.push(state_code(resp.state));
    put_u32(&mut body, resp.records.len() as u32);
    for rec in &resp.records {
        put_u64(&mut body, rec.seq);
        put_bytes(&mut body, &rec.payload);
    }
    write_frame(sys, stream, tag::LOG_BATCH, &body)
}

/// Decode a `LOG_BATCH` control frame body → `LogReadResponse`.
pub fn read_log_batch(body: &[u8]) -> Result<LogReadResponse, CommsError> {
    let mut r = Reader::new(body);
    let next_cursor = r.u64()?;
    let state = state_from_code(r.u8()?)?;
    let count = r.u32()? as usize;
    let mut records = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let seq = r.u64()?;
        let payload = r.bytes()?;
        records.push(LogRecord { seq, payload });
    }
    Ok(LogReadResponse { records, next_cursor, state, error: None })
}
