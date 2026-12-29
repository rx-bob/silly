namespace fastcgi_cgi_subject;

import saul from "../../../../../saul.goose";
import silly from "../../../..";
import silly_cgi from "../../../../cmd/silly-cgi";

import std;

const ACTIVE_FAULT: i64 = 0;
const FAULT_NONE: i64 = 0;
const FAULT_CAP_OVERFLOW: i64 = 1;
const FAULT_HEADER_OVERFLOW_NOT_502: i64 = 2;
const FAULT_DRAIN_ACCEPTS: i64 = 3;
const FAULT_FINISH_LEAKS_WORKER: i64 = 4;

struct GatewaySubject {
    fault: i64 = FAULT_NONE,
    phase: i64 = 0,
    active_workers: i64 = 0,
    max_workers: i64 = 1,
    waiters: i64 = 0,
    draining: bool = false,
    accept_paused: bool = false,
    headers_complete: bool = false,
    status_code: i64 = 0,
    pool: standalone::CgiPool = standalone::CgiPool {
    },
    det: standalone::CgiHeaderDetector = standalone::CgiHeaderDetector {
    },
}

fn configure(s: GatewaySubject&, max_workers: i64) {
    standalone::cgi_pool_init(s.pool, max_workers, false);
    s.phase = 1;
    s.max_workers = max_workers;
    s.active_workers = s.pool.active_workers;
    s.accept_paused = standalone::cgi_pool_accept_paused(s.pool);
}

fn enqueue_request(s: GatewaySubject&, has_worker_slot: bool) {
    if has_worker_slot && s.active_workers < s.max_workers {
        s.pool.active_workers += 1;
        s.active_workers = s.pool.active_workers;
        s.phase = 3;
        s.accept_paused = standalone::cgi_pool_accept_paused(s.pool);
    } else {
        s.waiters += 1;
        s.phase = 2;
        s.accept_paused = standalone::cgi_pool_accept_paused(s.pool);
        if s.fault == FAULT_CAP_OVERFLOW {
            s.active_workers += 1;
            s.phase = 3;
        }
    }
}

fn promote_waiter(s: GatewaySubject&) {
    if s.waiters > 0 && s.active_workers < s.max_workers {
        s.waiters -= 1;
        s.pool.active_workers += 1;
        s.active_workers = s.pool.active_workers;
        s.phase = 3;
        s.accept_paused = standalone::cgi_pool_accept_paused(s.pool);
    }
}

fn feed_headers(s: GatewaySubject&, complete: bool, overflow: bool) {
    if overflow {
        var big: u8[..16400] = [];
        var i: i64 = 0;
        while i < 16385 {
            big.push(65);
            i += 1;
        }
        let ok = standalone::cgi_head_feed(s.det, big[..]);
        if !ok {
            s.phase = 5;
            s.pool.active_workers = 0;
            s.active_workers = 0;
            s.waiters = 0;
            s.headers_complete = false;
            s.status_code = 502;
            s.accept_paused = standalone::cgi_pool_accept_paused(s.pool);
            if s.fault == FAULT_HEADER_OVERFLOW_NOT_502 {
                s.status_code = 200;
            }
        }
    } else {
        let chunk: const u8[:] = if complete {
            "Content-Type: text/plain\r\n\r\n"
        } else {
            "Content-Type: text/plain\r\n"
        };
        let _ = standalone::cgi_head_feed(s.det, chunk);
        s.headers_complete = s.det.headers_complete;
        s.phase = 3;
    }
}

fn finish_request(s: GatewaySubject&, status_code: i64) {
    var out: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    if status_code >= 400 {
        let _ = standalone::cgi_write_error_response(out, 1, status_code as i32);
    }
    s.phase = 4;
    s.pool.active_workers = 0;
    s.active_workers = 0;
    s.waiters = 0;
    s.status_code = status_code;
    s.accept_paused = standalone::cgi_pool_accept_paused(s.pool);
    if s.fault == FAULT_FINISH_LEAKS_WORKER {
        s.active_workers = 1;
    }
}

fn drain(s: GatewaySubject&) {
    s.pool.draining = true;
    s.draining = true;
    s.accept_paused = standalone::cgi_pool_accept_paused(s.pool);
    if s.fault == FAULT_DRAIN_ACCEPTS {
        s.accept_paused = false;
    }
}

fn append_bool_json(out: u8[>..]&, v: bool) {
    if v {
        out.append("true");
    } else {
        out.append("false");
    }
}

fn append_i64_json(out: u8[>..]&, v: i64) {
    if v == 0 {
        out.append("0");
        return;
    }
    var n = v;
    if n < 0 {
        out.append("-");
        n = -n;
    }
    var rev: u8[..24] = [];
    while n > 0 {
        rev.append([(('0' + (n % 10)) as u8)]);
        n = n / 10;
    }
    var i = rev.len;
    while i > 0 {
        i = i - 1;
        out.append([rev[i]]);
    }
}

fn snapshot_gateway(s: GatewaySubject&, accepted: bool) -> u8[>..] {
    var out: u8[>..] = [];
    if !accepted {
        out.append("{\"status\":\"rejected\",\"reason\":\"invalid_input\",\"state\":{\"phase\":");
    } else {
        out.append("{\"status\":\"accepted\",\"state\":{\"phase\":");
    }
    append_i64_json(out, s.phase);
    out.append(",\"active_workers\":");
    append_i64_json(out, s.active_workers);
    out.append(",\"max_workers\":");
    append_i64_json(out, s.max_workers);
    out.append(",\"waiters\":");
    append_i64_json(out, s.waiters);
    out.append(",\"draining\":");
    append_bool_json(out, s.draining);
    out.append(",\"accept_paused\":");
    append_bool_json(out, s.accept_paused);
    out.append(",\"headers_complete\":");
    append_bool_json(out, s.headers_complete);
    out.append(",\"status_code\":");
    append_i64_json(out, s.status_code);
    out.append("}}");
    return out;
}
