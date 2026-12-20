namespace http3;

import src.http3.session.connection;
import src.http3.session.streams;
import src.http3.wire.frames;
import src.http3.wire.varints;

const H3_ERR_REQUEST_REJECTED: u64 = 0x010b;

struct H3DrainState {
    draining: bool = false,
    goaway_sent: bool = false,
    goaway_cutoff_id: i64 = -1,
    drain_started_ms: i64 = -1,
    graceful_timeout_ms: i64 = 5000,
    closed: bool = false,
    close_error_code: u64 = H3_ERR_NO_ERROR,
}

fn h3_drain_next_cutoff(session: H3ConnectionSession&) -> i64 {
    if session.conn.highest_bidi_id < 0 {
        return 0;
    }
    return session.conn.highest_bidi_id + 4;
}

/// Begin graceful drain on a connection, setting goaway_sent and computing the cutoff stream ID.
fn h3_drain_begin_with_conn(drain: H3DrainState&, conn: H3StreamConnection&, now_ms: i64,
    graceful_timeout_ms: i64) -> i64 {
        let candidate = if conn.highest_bidi_id < 0 {
            0
        } else {
            conn.highest_bidi_id + 4
        };
        if !drain.goaway_sent {
            drain.goaway_sent = true;
            drain.goaway_cutoff_id = candidate;
            drain.draining = true;
            drain.drain_started_ms = now_ms;
            drain.graceful_timeout_ms = if graceful_timeout_ms >= 0 {
                graceful_timeout_ms
            } else {
                5000
            };
        } else if candidate < drain.goaway_cutoff_id {
            drain.goaway_cutoff_id = candidate;
        }
        conn.peer_goaway = true;
        conn.goaway_cutoff = drain.goaway_cutoff_id;
        return drain.goaway_cutoff_id;
    }

fn h3_drain_begin(drain: H3DrainState&, session: H3ConnectionSession&, now_ms: i64,
    graceful_timeout_ms: i64) -> i64 {
        return h3_drain_begin_with_conn(drain, session.conn, now_ms, graceful_timeout_ms);
    }

fn h3_drain_should_reject(drain: H3DrainState&, stream_id: i64) -> bool {
    return drain.goaway_sent && stream_id >= drain.goaway_cutoff_id;
}

fn h3_drain_accept_or_reject(drain: H3DrainState&, stream_id: i64) -> H3FrameResult {
    if h3_drain_should_reject(drain, stream_id) {
        return H3FrameResult {
            ok: false,
            error_code: H3_ERR_REQUEST_REJECTED,
        };
    }
    return H3FrameResult {
        ok: true,
        error_code: H3_ERR_NO_ERROR,
    };
}

fn h3_drain_tick(drain: H3DrainState&, session: H3ConnectionSession&, now_ms: i64) -> bool {
    if !drain.draining {
        return false;
    }
    if drain.closed {
        return true;
    }
    let timed_out = drain.graceful_timeout_ms > 0
        && drain.drain_started_ms >= 0
        && (now_ms - drain.drain_started_ms) >= drain.graceful_timeout_ms;
    if session.streams.active == 0 || timed_out {
        drain.closed = true;
        drain.close_error_code = H3_ERR_NO_ERROR;
        return true;
    }
    return false;
}

/// Returns true when drain has closed or timed out, factoring in `pending_count == 0`.
fn h3_drain_has_pending_expired(drain: H3DrainState&, session: H3ConnectionSession&,
    pending_count: i64, now_ms: i64) -> bool {
        if !drain.draining {
            return false;
        }
        if drain.closed {
            return true;
        }
        let timed_out = drain.graceful_timeout_ms > 0
            && drain.drain_started_ms >= 0
            && (now_ms - drain.drain_started_ms) >= drain.graceful_timeout_ms;
        if (session.streams.active == 0 && pending_count == 0) || timed_out {
            drain.closed = true;
            drain.close_error_code = H3_ERR_NO_ERROR;
            return true;
        }
        return false;
    }

/// Encodes an RFC 9114 `FRAME_GOAWAY` (`0x07`) frame for `cutoff_id` into `out`.
fn h3_drain_encode_goaway(cutoff_id: i64, out: u8[>..]&) {
    let payload = http3_wire::encode_varint_bytes(cutoff_id as u64);
    let type_bytes = http3_wire::encode_varint_bytes(http3_wire::FRAME_GOAWAY);
    let len_bytes = http3_wire::encode_varint_bytes(payload.len as u64);
    for b in type_bytes {
        out.push(b);
    }
    for b in len_bytes {
        out.push(b);
    }
    for b in payload {
        out.push(b);
    }
}
