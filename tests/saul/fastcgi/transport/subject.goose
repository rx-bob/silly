namespace fastcgi_transport_subject;

import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

const ACTIVE_FAULT: i64 = 0;
const FAULT_NONE: i64 = 0;
const FAULT_REUSE_WITHOUT_CLEAN_END: i64 = 1;
const FAULT_EARLY_RESPONSE_KEEPS_INPUT: i64 = 2;
const FAULT_EOF_BEFORE_HEAD_NOT_502: i64 = 3;
const FAULT_TIMEOUT_BEFORE_HEAD_NOT_504: i64 = 4;
const FAULT_BAD_PROTOCOL_STATUS_REUSED: i64 = 5;
const FAULT_LOCATION_DEFAULT_NOT_302: i64 = 6;
const FAULT_STDERR_MUTATES_STATE: i64 = 7;
const FAULT_ZERO_KEEPALIVE_POOLED: i64 = 8;
const FAULT_EXPIRED_SOCKET_REUSED: i64 = 9;
const FAULT_STALE_PEER_REUSED: i64 = 10;

struct ExchangeSubject {
    fault: i64 = FAULT_NONE,
    phase: i64 = 0,
    head_sent: bool = false,
    input_open: bool = false,
    status: i64 = 0,
    can_reuse: bool = false,
    keep_conn: bool = false,
    stderr_seen: bool = false,
    tx: silly::FastCgiTransfer = silly::FastCgiTransfer {
    },
    pool: silly::FastCgiPool = silly::FastCgiPool {
    },
    peer_fd: i32 = -1,
    req_id: u16 = 1,
}

struct PoolSubject {
    fault: i64 = FAULT_NONE,
    pool: silly::FastCgiPool = silly::FastCgiPool {
    },
    capacity: i64 = 2,
    idle_count: i64 = 0,
    oldest_peer: i64 = 0,
    newest_peer: i64 = 0,
    last_reused_peer: i64 = 0,
    last_reused_slot: i64 = 0,
    evicted_count: i64 = 0,
    now_ms: i64 = 1000,
}

struct FdPair {
    a: i32 = -1,
    b: i32 = -1,
}

fn open_pair() -> FdPair {
    let pair = silly_transport::wake_pair();
    assert(pair.status == silly_transport::IoStatus.Ready);
    return FdPair {
        a: pair.reader.fd,
        b: pair.writer.fd
    };
}

fn close_fd(fd: i32) {
    if fd >= 0 {
        let d = silly_transport::Descriptor {
            fd: fd
        };
        let _ = silly_transport::close(d);
    }
}

fn write_all(fd: i32, data: const u8[:]) {
    var off: i64 = 0;
    let d = silly_transport::Descriptor {
        fd: fd
    };
    while off < data.len {
        let wr = silly_transport::write_parts(d, data[off..data.len], "");
        assert(wr.status == silly_transport::IoStatus.Ready);
        assert(wr.count > 0);
        off = off + wr.count;
    }
}

fn read_some(fd: i32, buf: u8[:]) -> i64 {
    let d = silly_transport::Descriptor {
        fd: fd
    };
    let rd = silly_transport::read(d, buf);
    assert(rd.status == silly_transport::IoStatus.Ready);
    return rd.count;
}

fn make_record(rec_type: u8, req_id: u16, payload: const u8[:]) -> u8[>..] {
    var hdr: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    let _ = silly::fcgi_write_header(hdr, rec_type, req_id, payload.len as u16, 0);
    var out: u8[>..] = [];
    out.append(hdr[0..hdr.len]);
    if payload.len > 0 {
        out.append(payload);
    }
    return out;
}

fn make_end_request(req_id: u16, proto_status: u8) -> u8[>..] {
    var body: u8[8] = [0, 0, 0, 0, proto_status, 0, 0, 0];
    return make_record(silly::FCGI_END_REQUEST, req_id, body[0..8]);
}

fn begin_exchange(s: ExchangeSubject&, keep_conn: bool) {
    let pair = open_pair();
    s.tx = silly::FastCgiTransfer {
    };
    s.tx.fd = pair.a;
    s.peer_fd = pair.b;
    s.phase = 1;
    s.head_sent = false;
    s.input_open = true;
    s.status = 0;
    s.can_reuse = false;
    s.keep_conn = keep_conn;
    s.stderr_seen = false;
}

fn recv_stderr(s: ExchangeSubject&, msg: const u8[:]) {
    let rec = make_record(silly::FCGI_STDERR, s.req_id, msg);
    write_all(s.peer_fd, rec[0..rec.len]);
    var buf: u8[256] = [0; 256];
    let n = read_some(s.tx.fd, buf[0..256]);
    var dec = silly::FcgiStreamDecoder {
    };
    let _ = silly::fcgi_decode_feed(dec, buf[0..n]);
    s.stderr_seen = true;
    if s.fault == FAULT_STDERR_MUTATES_STATE {
        s.phase = 5;
    }
}

fn recv_head(
    s: ExchangeSubject&,
    raw_head: const u8[:],
    still_sending_input: bool,
) {
    let rec = make_record(silly::FCGI_STDOUT, s.req_id, raw_head);
    write_all(s.peer_fd, rec[0..rec.len]);
    var buf: u8[512] = [0; 512];
    let n = read_some(s.tx.fd, buf[0..512]);
    var dec = silly::FcgiStreamDecoder {
    };
    let _ = silly::fcgi_decode_feed(dec, buf[0..n]);
    var head = silly::FcgiResponseHead {
    };
    let consumed = silly::fcgi_head_feed(
        head,
        raw_head,
    );
    assert(consumed >= 0);
    s.phase = 3;
    s.head_sent = true;
    s.input_open = false;
    s.status = head.status_code as i64;
    if still_sending_input {
        s.keep_conn = false;
    }
    if s.fault == FAULT_EARLY_RESPONSE_KEEPS_INPUT && still_sending_input {
        s.input_open = true;
        s.keep_conn = true;
    }
    if s.fault == FAULT_LOCATION_DEFAULT_NOT_302 && s.status == 302 {
        s.status = 200;
    }
    s.can_reuse = false;
}

fn recv_stdout_eof(s: ExchangeSubject&) {
    let rec = make_record(silly::FCGI_STDOUT, s.req_id, "");
    write_all(s.peer_fd, rec[0..rec.len]);
    var buf: u8[64] = [0; 64];
    let n = read_some(s.tx.fd, buf[0..64]);
    var dec = silly::FcgiStreamDecoder {
    };
    let _ = silly::fcgi_decode_feed(dec, buf[0..n]);
}

fn recv_end_request(s: ExchangeSubject&, proto_status: u8) {
    let rec = make_end_request(s.req_id, proto_status);
    write_all(s.peer_fd, rec[0..rec.len]);
    var buf: u8[64] = [0; 64];
    let n = read_some(s.tx.fd, buf[0..64]);
    var dec = silly::FcgiStreamDecoder {
    };
    let _ = silly::fcgi_decode_feed(dec, buf[0..n]);
    if dec.protocol_status == silly::FCGI_REQUEST_COMPLETE {
        s.phase = 4;
        s.can_reuse = s.keep_conn;
    } else {
        s.phase = 5;
        s.can_reuse = false;
        if s.fault == FAULT_BAD_PROTOCOL_STATUS_REUSED {
            s.can_reuse = true;
        }
    }
    close_fd(s.tx.fd);
    close_fd(s.peer_fd);
    s.tx.fd = -1;
    s.peer_fd = -1;
}

fn io_eof(s: ExchangeSubject&) {
    close_fd(s.peer_fd);
    s.peer_fd = -1;
    var buf: u8[64] = [0; 64];
    let d = silly_transport::Descriptor {
        fd: s.tx.fd
    };
    let rd = silly_transport::read(d, buf[0..64]);
    assert(rd.status == silly_transport::IoStatus.Closed || rd.count == 0);
    s.phase = 5;
    s.input_open = false;
    s.can_reuse = false;
    if !s.head_sent {
        s.status = 502;
        if s.fault == FAULT_EOF_BEFORE_HEAD_NOT_502 {
            s.status = 500;
        }
    }
    if s.fault == FAULT_REUSE_WITHOUT_CLEAN_END {
        s.can_reuse = true;
    }
    close_fd(s.tx.fd);
    s.tx.fd = -1;
}

fn io_timeout(s: ExchangeSubject&) {
    s.phase = 5;
    s.input_open = false;
    s.can_reuse = false;
    if !s.head_sent {
        s.status = 504;
        if s.fault == FAULT_TIMEOUT_BEFORE_HEAD_NOT_504 {
            s.status = 502;
        }
    }
    close_fd(s.tx.fd);
    close_fd(s.peer_fd);
    s.tx.fd = -1;
    s.peer_fd = -1;
}

fn put_idle(
    s: PoolSubject&,
    peer: i64,
    keepalive_ms: i64,
    can_reuse: bool,
) {
    let pair = open_pair();
    let was_count = s.pool.slots.len;
    if s.fault == FAULT_ZERO_KEEPALIVE_POOLED && keepalive_ms == 0 {
        silly::fastcgi_pool_release(s.pool, peer as i32, pair.a, s.now_ms, 1000);
    } else if can_reuse {
        silly::fastcgi_pool_release(
            s.pool,
            peer as i32,
            pair.a,
            s.now_ms,
            keepalive_ms,
        );
    } else {
        close_fd(pair.a);
    }
    s.last_reused_peer = 0;
    s.last_reused_slot = 0;
    if s.pool.slots.len == 0 {
        s.idle_count = 0;
        s.oldest_peer = 0;
        s.newest_peer = 0;
    } else if s.pool.slots.len == 1 {
        s.idle_count = 1;
        s.oldest_peer = peer;
        s.newest_peer = peer;
    } else {
        s.idle_count = 2;
        if was_count == 2 {
            s.oldest_peer = s.newest_peer;
            s.evicted_count = s.evicted_count + 1;
        }
        s.newest_peer = peer;
    }
}

fn take_idle(s: PoolSubject&, peer: i64, expired: bool) {
    if expired {
        s.now_ms = s.now_ms + 5000;
    }
    let keepalive_ms: i64 = if s.fault == FAULT_EXPIRED_SOCKET_REUSED && expired {
        999999
    } else {
        1000
    };
    let req_peer = if s.fault == FAULT_STALE_PEER_REUSED {
        s.newest_peer as i32
    } else {
        peer as i32
    };
    let fd = silly::fastcgi_pool_acquire(
        s.pool,
        req_peer,
        s.now_ms,
        keepalive_ms,
    );
    if fd >= 0 {
        close_fd(fd);
        s.last_reused_peer = peer;
        s.last_reused_slot = 2;
        if s.pool.slots.len == 0 {
            s.idle_count = 0;
            s.oldest_peer = 0;
            s.newest_peer = 0;
        } else {
            s.idle_count = 1;
            s.newest_peer = s.oldest_peer;
        }
    } else {
        s.last_reused_peer = 0;
        s.last_reused_slot = 0;
        if expired {
            s.idle_count = 0;
            s.oldest_peer = 0;
            s.newest_peer = 0;
        }
    }
}

fn shutdown_pool(s: PoolSubject&) {
    silly::fastcgi_pool_close_all(s.pool);
    s.idle_count = 0;
    s.oldest_peer = 0;
    s.newest_peer = 0;
    s.last_reused_peer = 0;
    s.last_reused_slot = 0;
}

fn bool_json(v: bool) -> const u8[:] {
    if v {
        return "true";
    }
    return "false";
}

fn append_int(out: u8[>..]&, val: i64) {
    if val == 0 {
        out.append("0");
        return;
    }
    var v = val;
    if v < 0 {
        out.append("-");
        v = -v;
    }
    var digits: u8[32] = [0; 32];
    var len: i64 = 0;
    while v > 0 {
        digits[len] = ('0' + (v % 10)) as u8;
        v = v / 10;
        len = len + 1;
    }
    var i = len - 1;
    while i >= 0 {
        out.push(digits[i]);
        i = i - 1;
    }
}

fn snapshot_exchange(s: ExchangeSubject&, accepted: bool) -> u8[>..] {
    var out: u8[>..] = [];
    if !accepted {
        out.append("{\"status\":\"rejected\",\"reason\":\"invalid_input\",\"state\":{\"phase\":");
    } else {
        out.append("{\"status\":\"accepted\",\"state\":{\"phase\":");
    }
    append_int(out, s.phase);
    out.append(",\"head_sent\":");
    out.append(bool_json(s.head_sent));
    out.append(",\"input_open\":");
    out.append(bool_json(s.input_open));
    out.append(",\"status\":");
    append_int(out, s.status);
    out.append(",\"reusable\":");
    out.append(bool_json(s.can_reuse));
    out.append(",\"keep_conn\":");
    out.append(bool_json(s.keep_conn));
    out.append(",\"stderr_seen\":");
    out.append(bool_json(s.stderr_seen));
    out.append("}}");
    return out;
}

fn snapshot_pool(s: PoolSubject&, accepted: bool) -> u8[>..] {
    var out: u8[>..] = [];
    if !accepted {
        out.append("{\"status\":\"rejected\",\"reason\":\"invalid_input\",\"state\":{\"capacity\":");
    } else {
        out.append("{\"status\":\"accepted\",\"state\":{\"capacity\":");
    }
    append_int(out, s.capacity);
    out.append(",\"idle_count\":");
    append_int(out, s.idle_count);
    out.append(",\"oldest_peer\":");
    append_int(out, s.oldest_peer);
    out.append(",\"newest_peer\":");
    append_int(out, s.newest_peer);
    out.append(",\"last_reused_peer\":");
    append_int(out, s.last_reused_peer);
    out.append(",\"last_reused_slot\":");
    append_int(out, s.last_reused_slot);
    out.append(",\"evicted_count\":");
    append_int(out, s.evicted_count);
    out.append("}}");
    return out;
}
