namespace standalone;

import quic from "../../../packages/quic";
import quill from "../../../vendors/quill";
import silly from "../../..";

import access_log.h3_access;
import access_log.h3_access_telemetry;
import silly.src.http3.wire.priority;
import silly.src.observability.access_log.telemetry;

fn test_h3_access_stream_telemetry_and_sticky_qpack() {
    var state = H3AccessState {
        enabled: true,
    };
    h3_access_reset_slot(state, 0, 1000);
    h3_access_add_req_stream_bytes(state, 0, 128);
    h3_access_add_resp_stream_bytes(state, 0, 256);
    h3_access_mark_qpack_blocked(state, 0);

    var t = silly::AccessTelemetry {
    };
    var conn_i64: i64[16] = [0; 16];
    conn_i64[0] = 1;
    conn_i64[1] = 10;
    conn_i64[2] = 20;
    conn_i64[3] = 1;
    conn_i64[4] = 1024;
    conn_i64[5] = 2048;
    conn_i64[6] = 500;
    conn_i64[7] = 1000;
    conn_i64[8] = 100;
    conn_i64[9] = 900;
    conn_i64[10] = 14720;
    conn_i64[11] = 1200;
    conn_i64[12] = 2;
    conn_i64[14] = 256;
    conn_i64[15] = 1;

    var conn_text: u8[64] = [0; 64];
    conn_text[0] = 'c';
    conn_text[1] = 'u';
    conn_text[2] = 'b';
    conn_text[3] = 'i';
    conn_text[4] = 'c';
    conn_text[5] = 0;
    conn_text[6] = 'T';
    conn_text[7] = 'L';
    conn_text[8] = 'S';
    conn_text[9] = 'v';
    conn_text[10] = '1';
    conn_text[11] = '.';
    conn_text[12] = '3';
    conn_text[13] = 0;

    h3_access_populate_telemetry(t, 4, state.slots[0], conn_i64, conn_text);
    assert(t.h3.active);
    assert(t.h3.stream_id == 4);
    assert(t.h3.qpack_blocked == 1);
    assert(t.h3.request_stream_bytes == 128);
    assert(t.h3.response_stream_bytes == 256);
    assert(t.h3.quic_version == 1);
    assert(t.delivery_rate == 14720000);
    assert(t.cc_name_bytes == 5);
    assert(t.tls.active);
    assert(t.tls.protocol_version_bytes == 7);
    assert(t.tls.cipher_bits == 256);
    assert(t.tls.session_reused == 1);

    var stats_buf: u8[256] = [0; 256];
    let stats_len = h3_access_format_quic_stats(t.h3, stats_buf);
    assert(stats_len > 0);
}

fn test_h3_access_decode_addr20_and_priority() {
    var addr4: u8[20] = [0; 20];
    addr4[0] = 4;
    addr4[1] = 0x01;
    addr4[2] = 0xbb;
    addr4[4] = 127;
    addr4[5] = 0;
    addr4[6] = 0;
    addr4[7] = 1;
    var ip_buf: u8[64] = [0; 64];
    var port: i64 = 0;
    let ip_len = h3_access_decode_addr20(addr4, ip_buf, port);
    assert(ip_len == 9);
    assert(port == 443);

    var prio_buf: u8[16] = [0; 16];
    let p = http3_wire::H3Priority {
        urgency: 3,
        incremental: true,
    };
    let plen = h3_access_format_priority(p, prio_buf);
    assert(plen == 6);
}

fn::main() {
    standalone::test_h3_access_stream_telemetry_and_sticky_qpack();
    standalone::test_h3_access_decode_addr20_and_priority();
}

fn test_contains(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 {
        return true;
    }
    if hay.len < needle.len {
        return false;
    }
    for i in(hay.len - needle.len + 1) {
        var ok = true;
        for j in needle.len {
            if hay[i + j] != needle[j] {
                ok = false;
                break;
            }
        }
        if ok {
            return true;
        }
    }
    return false;
}

fn setup_h3_test_slot(state: H3AccessState&) {
    h3_access_reset_slot(state, 0, 1000);
    state.slots[0].authority.push('e');
    state.slots[0].authority.push('x');
    state.slots[0].path.push('/');
    state.slots[0].method[0] = 'G';
    state.slots[0].method[1] = 'E';
    state.slots[0].method[2] = 'T';
    state.slots[0].method_len = 3;
}

fn verify_h3_access_json_render(
    fmt_str: const u8[:],
    compiled: silly::AccessLogFormat,
    meta: const H3AccessStreamMeta&,
) {
    var t = silly::AccessTelemetry {
    };
    var conn_i64: i64[16] = [0; 16];
    conn_i64[0] = 1;
    let ctext = "cubic\0TLSv1.3\0TLS_AES_128_GCM_SHA256\0example.com\0h3\0\0";
    h3_access_populate_telemetry(t, 4, meta, conn_i64[..], ctext);
    t.protocol_bytes = h3_access_copy_slice(t.protocol, "HTTP/3.0");
    let data = silly::AccessLogData {
        peer: "127.0.0.1",
        authority: "ex",
        method: "GET",
        request_line: "/",
        status: 200,
        payload_bytes: 0,
        duration_us: 10,
        telemetry: t,
    };
    var scratch: u8[4096] = [0; 4096];
    let n = silly::render_access_log_into(scratch[..], fmt_str, compiled, data);
    assert(n > 0);
    let rendered = scratch[..n];
    assert(test_contains(rendered, "\"proto\":\"HTTP/3.0\""));
    assert(test_contains(rendered, "\"sid\":4"));
    assert(test_contains(rendered, "\"qv\":\"0x00000001\""));
    assert(test_contains(rendered, "\"alpn\":\"h3\""));
    assert(test_contains(rendered, "\"h1\":null"));
    assert(test_contains(rendered, "\"h2\":null"));
}

fn test_h3_access_emit_stream_json() {
    let reg = silly_transport::access_log_registry_create();
    assert(reg != 0);
    let sink = silly_transport::access_log_sink_open(reg, "/tmp/h3_access_test_sink.log");
    assert(sink >= 0);
    var sink_ids: i64[256] = [0; 256];
    sink_ids[0] = sink;

    let fmt_str = "{\"proto\":\"%H\",\"sid\":%{http3.stream-id}x,\"qv\":\"%{http3.quic-version}x\",\"qs\":\"%{http3.quic-stats}x\",\"alpn\":\"%{ssl.negotiated-protocol}x\",\"h1\":%{http1.request-index}x,\"h2\":%{http2.stream-id}x}";
    let compiled = silly::access_log_compile(fmt_str, silly::AccessLogEscape.JSON);

    var decls: silly::AccessLogDeclaration[1] = [silly::AccessLogDeclaration {
        path_scope_id: 0,
        path_start: 0,
        path_bytes: 0,
        format_start: 0,
        format_bytes: fmt_str.len,
        format_id: 0,
        escape: silly::AccessLogEscape.JSON,
    }];
    var fmts: silly::AccessLogFormat[1] = [compiled];
    var sel = silly::AccessLogSelection {
    };
    sel.ids.push(0);
    let plan = silly::AccessLogPlan {
        declarations: decls[..],
        bytes: fmt_str,
        formats: fmts[..],
        global_selection: sel,
    };

    var state = H3AccessState {
    };
    h3_access_init_plan(state, reg, sink_ids, plan, 0);
    assert(state.enabled);
    setup_h3_test_slot(state);

    var peer: u8[20] = [0; 20];
    var local: u8[20] = [0; 20];
    var ci64: i64[16] = [0; 16];
    let conn = H3AccessEmitConn {
        conn_i64: ci64[..],
        conn_text: "",
        peer20: peer[..],
        local20: local[..],
    };
    let stream = H3AccessEmitStream {
        slot_idx: 0,
        stream_id: 4,
        req_path: "/",
        status: 200,
        err: "",
    };
    h3_access_emit_stream(state, conn, stream);
    silly_transport::access_log_registry_close(reg);

    verify_h3_access_json_render(fmt_str, compiled, state.slots[0]);
}
