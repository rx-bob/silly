namespace access_log_telemetry_subject;

import silly from "../../../..";

import std;

const FAULT_NONE: i64 = 0;
const FAULT_CAPTURE_UNUSED_CLOCK: i64 = 1;
const FAULT_CAPTURE_UNUSED_TLS: i64 = 2;
const FAULT_LEAK_H2_ON_H1: i64 = 3;
const FAULT_LEAK_H3_ON_H2: i64 = 4;
const FAULT_MUTATE_ORIG_STATUS: i64 = 5;
const FAULT_NEGATIVE_PHASE_DURATION: i64 = 6;
const FAULT_PROXY_BYTES_SUM_MISMATCH: i64 = 7;
const FAULT_STALE_TELEMETRY_ACROSS_RESET: i64 = 8;
const ACTIVE_FAULT: i64 = 0;

struct TelemetrySubject {
    generation: i64 = 1,
    active: bool = false,
    proto: i64 = 0,
    capture_mask: i64 = 0,
    captured_bits: i64 = 0,
    orig_frozen: bool = false,
    orig_status: i64 = 0,
    final_status: i64 = 0,
    orig_hdr: i64 = 0,
    final_hdr: i64 = 0,
    t_req: i64 = 0,
    t_head: i64 = 0,
    t_body: i64 = 0,
    t_final: i64 = 0,
    t_term: i64 = 0,
    d_req_hdr: i64 = 0,
    d_req_body: i64 = 0,
    d_req_total: i64 = 0,
    d_process: i64 = 0,
    d_resp: i64 = 0,
    d_total: i64 = 0,
    proxy_req_hdr: i64 = 0,
    proxy_req_body: i64 = 0,
    proxy_req_total: i64 = 0,
    proxy_resp_hdr: i64 = 0,
    proxy_resp_body: i64 = 0,
    proxy_resp_total: i64 = 0,
    h3_req_stream: i64 = 0,
    h3_resp_stream: i64 = 0,
    h1_emitted: bool = false,
    h2_emitted: bool = false,
    h3_emitted: bool = false,
    telem: silly::AccessTelemetry = silly::AccessTelemetry {
    },
    compiled: silly::AccessLogFormat = silly::AccessLogFormat {
    },
    fault: i64 = 0,
    format_text: u8[>..] = [],
}

fn start(s: TelemetrySubject&, proto: i64, format: const u8[:]) {
    s.active = true;
    s.proto = proto;
    s.format_text.clear();
    s.format_text.append(format);
    s.compiled = silly::access_log_compile(format, silly::AccessLogEscape.Apache);
    s.capture_mask = s.compiled.required_fields & silly::ACCESS_CAP_ANY_TELEMETRY;
    s.telem.capture_mask = s.capture_mask;
    s.captured_bits = 0;
}

fn capture(s: TelemetrySubject&, bit: i64) -> bool {
    if !s.active {
        return false;
    }
    if s.fault == FAULT_CAPTURE_UNUSED_CLOCK && bit == silly::ACCESS_CAP_TIMING {
        s.captured_bits = s.captured_bits | bit;
        return true;
    }
    if s.fault == FAULT_CAPTURE_UNUSED_TLS && bit == silly::ACCESS_CAP_TLS {
        s.captured_bits = s.captured_bits | bit;
        return true;
    }
    if (s.capture_mask & bit) != 0 {
        s.captured_bits = s.captured_bits | bit;
    }
    return true;
}

fn freeze_original(s: TelemetrySubject&, status: i64, hdr: i64) {
    if !s.active || s.orig_frozen {
        return;
    }
    s.orig_frozen = true;
    s.orig_status = status;
    s.final_status = status;
    s.orig_hdr = hdr;
    s.final_hdr = hdr;
    s.telem.orig_status = status;
    s.telem.orig_frozen = true;
}

fn rewrite_response(s: TelemetrySubject&, status: i64, hdr: i64) -> bool {
    if !s.active || !s.orig_frozen {
        return false;
    }
    if s.fault == FAULT_MUTATE_ORIG_STATUS {
        s.orig_status = status;
    }
    s.final_status = status;
    s.final_hdr = hdr;
    return true;
}

fn record_timings(s: TelemetrySubject&, t_req: i64, t_head: i64, t_body: i64, t_final: i64, t_term: i64) -> bool {
    if !s.active {
        return false;
    }
    if t_req > t_head || t_head > t_body || t_body > t_final || t_final > t_term {
        return false;
    }
    s.t_req = t_req;
    s.t_head = t_head;
    s.t_body = t_body;
    s.t_final = t_final;
    s.t_term = t_term;
    s.d_req_hdr = t_head - t_req;
    s.d_req_body = t_body - t_head;
    s.d_req_total = s.d_req_hdr + s.d_req_body;
    s.d_process = t_final - t_body;
    s.d_resp = t_term - t_final;
    s.d_total = s.d_req_total + s.d_process + s.d_resp;
    if s.fault == FAULT_NEGATIVE_PHASE_DURATION {
        s.d_process = s.d_process + 1;
    }
    s.telem.timing.request_us = t_req;
    s.telem.timing.head_us = t_head;
    s.telem.timing.body_us = t_body;
    s.telem.timing.final_us = t_final;
    s.telem.timing.terminal_us = t_term;
    return true;
}

fn record_proxy_bytes(s: TelemetrySubject&, req_hdr: i64, req_body: i64, resp_hdr: i64, resp_body: i64) -> bool {
    if !s.active {
        return false;
    }
    s.proxy_req_hdr = req_hdr;
    s.proxy_req_body = req_body;
    s.proxy_req_total = req_hdr + req_body;
    s.proxy_resp_hdr = resp_hdr;
    s.proxy_resp_body = resp_body;
    s.proxy_resp_total = resp_hdr + resp_body;
    if s.fault == FAULT_PROXY_BYTES_SUM_MISMATCH {
        s.proxy_resp_total = s.proxy_resp_total + 1;
    }
    s.telem.proxy.req_header_bytes = req_hdr;
    s.telem.proxy.req_body_bytes = req_body;
    s.telem.proxy.resp_header_bytes = resp_hdr;
    s.telem.proxy.resp_body_bytes = resp_body;
    return true;
}

fn emit_proto(s: TelemetrySubject&, h3_req_stream: i64, h3_resp_stream: i64) {
    if !s.active {
        return;
    }
    if s.proto == 1 {
        s.h1_emitted = true;
        if s.fault == FAULT_LEAK_H2_ON_H1 {
            s.h2_emitted = true;
        }
    } else if s.proto == 2 {
        s.h2_emitted = true;
        if s.fault == FAULT_LEAK_H3_ON_H2 {
            s.h3_emitted = true;
        }
    } else if s.proto == 3 {
        s.h3_emitted = true;
        s.h3_req_stream = h3_req_stream;
        s.h3_resp_stream = h3_resp_stream;
        s.telem.h3.request_stream_bytes = h3_req_stream;
        s.telem.h3.response_stream_bytes = h3_resp_stream;
    }
    var storage: u8[silly::ACCESS_LOG_RECORD_MAX] = [0; silly::ACCESS_LOG_RECORD_MAX];
    let log_data = silly::AccessLogData {
        method: "GET",
        status: s.final_status,
        telemetry: s.telem,
        ..
    };
    let rendered = silly::render_access_log_into(storage, s.format_text, s.compiled, log_data);
    if rendered <= 0 {
        print("render failed: ", rendered, " valid=", s.compiled.valid, "\n");
        assert(false);
    }
}

fn reset(s: TelemetrySubject&) {
    s.generation = s.generation + 1;
    s.active = false;
    s.proto = 0;
    s.capture_mask = 0;
    s.captured_bits = 0;
    s.orig_frozen = false;
    s.orig_status = 0;
    s.final_status = 0;
    s.orig_hdr = 0;
    s.final_hdr = 0;
    s.t_req = 0;
    s.t_head = 0;
    s.t_body = 0;
    s.t_final = 0;
    s.t_term = 0;
    s.d_req_hdr = 0;
    s.d_req_body = 0;
    s.d_req_total = 0;
    s.d_process = 0;
    s.d_resp = 0;
    s.d_total = 0;
    s.proxy_req_hdr = 0;
    s.proxy_req_body = 0;
    s.proxy_req_total = 0;
    s.proxy_resp_hdr = 0;
    s.proxy_resp_body = 0;
    s.proxy_resp_total = 0;
    s.h3_req_stream = 0;
    s.h3_resp_stream = 0;
    s.h1_emitted = false;
    s.h2_emitted = false;
    s.h3_emitted = false;
    silly::reset_access_telemetry(s.telem);
    if s.fault == FAULT_STALE_TELEMETRY_ACROSS_RESET {
        s.orig_status = 200;
    }
}

fn snapshot(s: TelemetrySubject&, accepted: bool) -> u8[>..] {
    let status = if accepted {
        "accepted"
    } else {
        "rejected"
    };
    let reason_json = if accepted {
        ""
    } else {
        ",\"reason\":\"non_monotonic_timings\""
    };
    return str(
        "{\"status\":\"", status, "\"", reason_json, ",\"state\":{\"generation\":", s.generation,
        ",\"active\":", s.active,
        ",\"proto\":", s.proto,
        ",\"capture_mask\":", s.capture_mask,
        ",\"captured_bits\":", s.captured_bits,
        ",\"orig_frozen\":", s.orig_frozen,
        ",\"orig_status\":", s.orig_status,
        ",\"final_status\":", s.final_status,
        ",\"orig_hdr\":", s.orig_hdr,
        ",\"final_hdr\":", s.final_hdr,
        ",\"t_req\":", s.t_req,
        ",\"t_head\":", s.t_head,
        ",\"t_body\":", s.t_body,
        ",\"t_final\":", s.t_final,
        ",\"t_term\":", s.t_term,
        ",\"d_req_hdr\":", s.d_req_hdr,
        ",\"d_req_body\":", s.d_req_body,
        ",\"d_req_total\":", s.d_req_total,
        ",\"d_process\":", s.d_process,
        ",\"d_resp\":", s.d_resp,
        ",\"d_total\":", s.d_total,
        ",\"proxy_req_hdr\":", s.proxy_req_hdr,
        ",\"proxy_req_body\":", s.proxy_req_body,
        ",\"proxy_req_total\":", s.proxy_req_total,
        ",\"proxy_resp_hdr\":", s.proxy_resp_hdr,
        ",\"proxy_resp_body\":", s.proxy_resp_body,
        ",\"proxy_resp_total\":", s.proxy_resp_total,
        ",\"h3_req_stream\":", s.h3_req_stream,
        ",\"h3_resp_stream\":", s.h3_resp_stream,
        ",\"h1_emitted\":", s.h1_emitted,
        ",\"h2_emitted\":", s.h2_emitted,
        ",\"h3_emitted\":", s.h3_emitted,
        "}}"
    );
}
