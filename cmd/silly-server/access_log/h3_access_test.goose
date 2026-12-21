namespace standalone;

import quill from "../../../vendors/quill";
import silly from "../../..";

import h3_access;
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

    var t = silly::AccessTelemetry {};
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
