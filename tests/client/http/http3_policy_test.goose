import client from "../../../packages/client";
import h3 from "../../../packages/client/h3";
import quill from "../../../vendors/quill";
import silly from "../../../";

fn test_default_resolution() {
    let res = silly_client::resolve_client_http3_options(silly_client::UpstreamHttp3Options {
        ..
    });
    assert(res.ok);
    assert(res.error == silly_client::ClientError.None);
    assert(res.policy.ratio == 0);
    assert(!res.policy.ecn);
    assert(res.policy.max_concurrent_streams == 100);
}

fn test_invalid_bounds() {
    let bad_ratio_low = silly_client::resolve_client_http3_options(silly_client::UpstreamHttp3Options {
        ratio: -2,
        ..
    });
    assert(!bad_ratio_low.ok);
    assert(bad_ratio_low.error == silly_client::ClientError.Invalid);

    let bad_ratio_high = silly_client::resolve_client_http3_options(silly_client::UpstreamHttp3Options {
        ratio: 101,
        ..
    });
    assert(!bad_ratio_high.ok);
    assert(bad_ratio_high.error == silly_client::ClientError.Invalid);

    let bad_streams_low = silly_client::resolve_client_http3_options(silly_client::UpstreamHttp3Options {
        max_concurrent_streams: -1,
        ..
    });
    assert(!bad_streams_low.ok);
    assert(bad_streams_low.error == silly_client::ClientError.Invalid);

    let bad_streams_high = silly_client::resolve_client_http3_options(silly_client::UpstreamHttp3Options {
        max_concurrent_streams: 2147483648,
        ..
    });
    assert(!bad_streams_high.ok);
    assert(bad_streams_high.error == silly_client::ClientError.Invalid);

    let bad_override = silly_client::resolve_override_http3_options(silly_client::UpstreamHttp3Options {
        ratio: 101,
        ..
    });
    assert(!bad_override.ok);
    assert(bad_override.error == silly_client::ClientError.Invalid);
}

fn test_override_merging() {
    let root = silly_client::ResolvedUpstreamHttp3 {
        ratio: 25,
        ecn: true,
        max_concurrent_streams: 64,
    };
    let empty_ov = silly_client::UpstreamHttp3Options {
        ..
    };
    assert(!silly_client::has_http3_override(empty_ov));
    let merged_empty = silly_client::merge_http3_options(root, empty_ov);
    assert(merged_empty.ratio == 25);
    assert(merged_empty.ecn);
    assert(merged_empty.max_concurrent_streams == 64);

    let ov = silly_client::UpstreamHttp3Options {
        ratio: 50,
        ecn: silly_client::UpstreamHttp3Ecn.Off,
        max_concurrent_streams: 200,
    };
    assert(silly_client::has_http3_override(ov));
    let merged = silly_client::merge_http3_options(root, ov);
    assert(merged.ratio == 50);
    assert(!merged.ecn);
    assert(merged.max_concurrent_streams == 200);
}

fn test_weighted_selection() {
    var acc: i64 = 0;

    // 0% ratio: never selected, acc untouched
    for i in 10 {
        assert(!silly_client::select_upstream_http3(true, false, false, 0, acc));
        assert(acc == 0);
    }

    // Bypass cases: cleartext, unix, proxy_protocol
    assert(!silly_client::select_upstream_http3(false, false, false, 100, acc));
    assert(acc == 0);
    assert(!silly_client::select_upstream_http3(true, true, false, 100, acc));
    assert(acc == 0);
    assert(!silly_client::select_upstream_http3(true, false, true, 100, acc));
    assert(acc == 0);

    // 100% ratio on eligible HTTPS
    for i in 10 {
        assert(silly_client::select_upstream_http3(true, false, false, 100, acc));
    }

    // 25%, 50%, 75% over 100 calls
    let ratios = [25, 50, 75];
    for r in ratios {
        acc = 0;
        var hits: i64 = 0;
        for i in 100 {
            if silly_client::select_upstream_http3(true, false, false, r, acc) {
                hits += 1;
            }
            assert(acc >= 0 && acc <= 99);
        }
        assert(hits == r);
    }
}

fn test_http3_status_and_version() {
    assert(silly_client::client_http_version_from_code(4) == silly_client::ClientHttpVersion.Http3);
    assert(silly_client::parse_status_line_code("HTTP/3 200") == 200);
    assert(silly_client::parse_status_line_code("HTTP/3 103 Early Hints") == 103);
    assert(silly_client::parse_status_line_code("HTTP/3 200OK") == -1);
    assert(silly_client::parse_status_line_code("HTTP/3 99") == -1);
}

fn test_h3_session_multiplexing_and_overflow() {
    var table = h3_session_pool::h3_session_table_new();
    let key = h3_session_pool::h3_partition_key_new(1, 0, "example.com:443", true, 12345, false);

    let r1 = h3_session_pool::h3_session_acquire(table, key, 2, false, 100);
    table = r1.table;
    assert(r1.ok && !r1.reused && !r1.overflowed);
    assert(table.sessions_created == 1);
    assert(table.streams_multiplexed == 0);

    let r2 = h3_session_pool::h3_session_acquire(table, key, 2, false, 101);
    table = r2.table;
    assert(r2.ok && r2.reused && r2.slot_id == r1.slot_id && !r2.overflowed);
    assert(table.sessions_created == 1);
    assert(table.streams_multiplexed == 1);

    // 3rd concurrent stream overflows cap=2 into a new session
    let r3 = h3_session_pool::h3_session_acquire(table, key, 2, false, 102);
    table = r3.table;
    assert(r3.ok && !r3.reused && r3.slot_id != r1.slot_id && r3.overflowed);
    assert(table.sessions_created == 2);
    assert(table.session_overflows == 1);
}

fn test_h3_peer_cap_clamping() {
    assert(h3_session_pool::h3_effective_stream_cap(100, 64, 16) == 16);
    assert(h3_session_pool::h3_effective_stream_cap(10, 64, 16) == 10);
    assert(h3_session_pool::h3_effective_stream_cap(100, 8, 16) == 8);
    assert(h3_session_pool::h3_effective_stream_cap(0, 8, 16) == 1);
    assert(h3_session_pool::h3_effective_stream_cap(10, 8, 0) == 0);
}

fn test_h3_partition_isolation() {
    var table = h3_session_pool::h3_session_table_new();
    let k_base = h3_session_pool::h3_partition_key_new(1, 0, "api.example.com:443", true, 111, false);
    let k_tls = h3_session_pool::h3_partition_key_new(1, 0, "api.example.com:443", false, 111, false);
    let k_ca = h3_session_pool::h3_partition_key_new(1, 0, "api.example.com:443", true, 222, false);
    let k_ecn = h3_session_pool::h3_partition_key_new(1, 0, "api.example.com:443", true, 111, true);
    let k_orig = h3_session_pool::h3_partition_key_new(1, 0, "other.example.com:443", true, 111, false);
    let k_mem = h3_session_pool::h3_partition_key_new(1, 1, "api.example.com:443", true, 111, false);

    let r0 = h3_session_pool::h3_session_acquire(table, k_base, 10, false, 100);
    table = r0.table;
    let r1 = h3_session_pool::h3_session_acquire(table, k_tls, 10, false, 100);
    table = r1.table;
    let r2 = h3_session_pool::h3_session_acquire(table, k_ca, 10, false, 100);
    table = r2.table;
    let r3 = h3_session_pool::h3_session_acquire(table, k_ecn, 10, false, 100);
    table = r3.table;
    let r4 = h3_session_pool::h3_session_acquire(table, k_orig, 10, false, 100);
    table = r4.table;
    let r5 = h3_session_pool::h3_session_acquire(table, k_mem, 10, false, 100);
    table = r5.table;

    assert(r0.ok && r1.ok && r2.ok && r3.ok && r4.ok && r5.ok);
    assert(!r1.reused && !r2.reused && !r3.reused && !r4.reused && !r5.reused);
    assert(table.sessions_created == 6);
}

fn test_h3_goaway_draining() {
    var table = h3_session_pool::h3_session_table_new();
    let key = h3_session_pool::h3_partition_key_new(1, 0, "goaway.example:443", true, 1, false);

    let r1 = h3_session_pool::h3_session_acquire(table, key, 10, false, 100);
    table = r1.table;
    assert(r1.ok);
    let g1 = h3_session_pool::h3_session_on_goaway(table, r1.slot_id, 4);
    table = g1.table;
    assert(g1.ok);
    assert(table.slots[r1.slot_id].state == h3_session_pool::H3SessionState.Draining);
    assert(table.slots[r1.slot_id].goaway_stream_id == 4);

    // New acquire must not reuse draining slot
    let r2 = h3_session_pool::h3_session_acquire(table, key, 10, false, 101);
    table = r2.table;
    assert(r2.ok && !r2.reused && r2.slot_id != r1.slot_id && r2.overflowed);

    // Releasing in-flight stream on draining slot retires it immediately
    table = h3_session_pool::h3_session_release(table, r1.slot_id, true, 5000, 102);
    assert(table.slots[r1.slot_id].state == h3_session_pool::H3SessionState.Free);
}

fn test_h3_idle_expiry_and_eviction() {
    var table = h3_session_pool::h3_session_table_new();
    let key = h3_session_pool::h3_partition_key_new(1, 0, "idle.example:443", true, 1, false);

    let r1 = h3_session_pool::h3_session_acquire(table, key, 10, false, 1000);
    table = h3_session_pool::h3_session_release(r1.table, r1.slot_id, true, 500, 1000);
    assert(table.slots[r1.slot_id].idle_expires_ms == 1500);

    // now_ms == idle_expires_ms - 1 reuses
    let r2 = h3_session_pool::h3_session_acquire(table, key, 10, false, 1499);
    assert(r2.ok && r2.reused && r2.slot_id == r1.slot_id);
    table = h3_session_pool::h3_session_release(r2.table, r2.slot_id, true, 500, 1499);

    // now_ms == idle_expires_ms expires
    let r3 = h3_session_pool::h3_session_acquire(table, key, 10, false, 1999);
    assert(r3.ok && !r3.reused);
    table = h3_session_pool::h3_session_release(r3.table, r3.slot_id, true, 500, 1999);
    let exp = h3_session_pool::h3_session_expire_idle(table, 2499);
    table = exp.table;
    assert(exp.expired == 1);

    // Fill all 64 slots as idle with increasing release timestamps; slot 0 is oldest
    for i in 64 {
        let ki = h3_session_pool::h3_partition_key_new(1, i, "evict.example:443", true, 1, false);
        let ri = h3_session_pool::h3_session_acquire(table, ki, 10, false, 3000 + i);
        assert(ri.ok);
        table = h3_session_pool::h3_session_release(ri.table, ri.slot_id, true, 10000, 3000 + i);
    }
    let k_extra = h3_session_pool::h3_partition_key_new(1, 999, "evict.example:443", true, 1, false);
    let r_ev = h3_session_pool::h3_session_acquire(table, k_extra, 10, false, 3100);
    table = r_ev.table;
    assert(r_ev.ok && !r_ev.reused);
    assert(table.sessions_evicted == 1);
}

fn test_h3_fallback_gating() {
    assert(h3_session_pool::h3_fallback_allowed(true, 0, h3_session_pool::H3FallbackReason.HandshakeFailure));
    assert(h3_session_pool::h3_fallback_allowed(true, 0, h3_session_pool::H3FallbackReason.Timeout));
    assert(h3_session_pool::h3_fallback_allowed(true, 0, h3_session_pool::H3FallbackReason.UdpUnreachable));
    assert(h3_session_pool::h3_fallback_allowed(true, 0, h3_session_pool::H3FallbackReason.AlpnMismatch));
    assert(h3_session_pool::h3_fallback_allowed(true, 0, h3_session_pool::H3FallbackReason.VersionFallback));
    assert(h3_session_pool::h3_fallback_allowed(true, 0, h3_session_pool::H3FallbackReason.PreHeaderReset));

    // Post-commit or non-zero body bytes sent or PostCommitError must deny fallback
    assert(!h3_session_pool::h3_fallback_allowed(false, 0, h3_session_pool::H3FallbackReason.HandshakeFailure));
    assert(!h3_session_pool::h3_fallback_allowed(true, 1, h3_session_pool::H3FallbackReason.Timeout));
    assert(!h3_session_pool::h3_fallback_allowed(true, 0, h3_session_pool::H3FallbackReason.PostCommitError));
}

fn bytes_eq(a: u8[:], b: u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in a.len {
        if a[i] != b[i] {
            return false;
        }
    }
    return true;
}

fn append_h3_frame(kind: u64, payload: u8[:], out: u8[>..]&) {
    let kt = http3_wire::encode_varint_bytes(kind);
    for i in kt.len {
        out.push(kt[i]);
    }
    let kl = http3_wire::encode_varint_bytes(payload.len as u64);
    for i in kl.len {
        out.push(kl[i]);
    }
    for b in payload {
        out.push(b);
    }
}

fn test_h3_client_control_and_request_encoding() {
    var ctrl_out: u8[>..] = [];
    let settings = http3_wire::Http3Settings {
        qpack_max_table_capacity: 4096,
        max_field_section_size: 16384,
        qpack_blocked_streams: 16,
    };
    h3_session_pool::h3_encode_client_control_stream(settings, ctrl_out);
    assert(ctrl_out.len > 2);
    assert(ctrl_out[0] == 0x00);
    assert(ctrl_out[1] == 0x04);

    var qenc: u8[>..] = [];
    h3_session_pool::h3_encode_qpack_stream_header(http3_wire::STREAM_QPACK_ENCODER, qenc);
    assert(qenc.len == 1 && qenc[0] == 0x02);

    var req_wire: u8[>..] = [];
    let raw_hdrs = "Host: ignored.example\r\nConnection: keep-alive\r\nTE: trailers\r\nX-Custom-Hdr: Val1\r\nUpgrade: h2c\r\n";
    assert(h3_session_pool::h3_encode_request_headers("POST", "api.example:443", "/submit", raw_hdrs, req_wire));
    assert(h3_session_pool::h3_encode_data_frame("hello", req_wire));

    var fdec = http3_wire::frame_decoder_new(16384);
    let s1 = http3_wire::frame_decoder_step(fdec, req_wire[..]);
    assert(s1.status == http3_wire::FrameDecodeStatus.Frame);
    assert(s1.header.kind == http3_wire::FRAME_HEADERS);

    var sec = http3_qpack::qpack_field_section_init(16384);
    let qst = http3_qpack::decode_qpack_field_section(s1.payload[..], 16384, sec);
    assert(qst == http3_qpack::QpackStatus.Ok);
    assert(sec.fields.len == 6);
    var saw_te = false;
    var saw_custom = false;
    for i in sec.fields.len {
        let f = sec.fields[i];
        let n = sec.buf[f.name_off..f.name_off + f.name_len];
        let v = sec.buf[f.value_off..f.value_off + f.value_len];
        assert(!bytes_eq(n, "host") && !bytes_eq(n, "connection") && !bytes_eq(n, "upgrade"));
        if bytes_eq(n, "te") {
            assert(bytes_eq(v, "trailers"));
            saw_te = true;
        }
        if bytes_eq(n, "x-custom-hdr") {
            assert(bytes_eq(v, "Val1"));
            saw_custom = true;
        }
    }
    assert(saw_te && saw_custom);

    let s2 = http3_wire::frame_decoder_step(fdec, req_wire[s1.consumed..]);
    assert(s2.status == http3_wire::FrameDecodeStatus.Frame);
    assert(s2.header.kind == http3_wire::FRAME_DATA);
    assert(bytes_eq(s2.payload[..], "hello"));
}

fn test_h3_response_decoding_103_200_data_trailers() {
    var wire_resp: u8[>..] = [];

    var q103: u8[..16384] = [];
    http3_qpack::encode_qpack_prefix(q103);
    http3_qpack::encode_qpack_literal(":status", "103", q103);
    http3_qpack::encode_qpack_literal("link", "</style.css>; rel=preload", q103);
    append_h3_frame(http3_wire::FRAME_HEADERS, q103[..], wire_resp);

    var q200: u8[..16384] = [];
    http3_qpack::encode_qpack_prefix(q200);
    http3_qpack::encode_qpack_literal(":status", "200", q200);
    http3_qpack::encode_qpack_literal("content-type", "text/plain", q200);
    append_h3_frame(http3_wire::FRAME_HEADERS, q200[..], wire_resp);

    append_h3_frame(http3_wire::FRAME_DATA, "body-chunk", wire_resp);

    var qtr: u8[..16384] = [];
    http3_qpack::encode_qpack_prefix(qtr);
    http3_qpack::encode_qpack_literal("x-checksum", "abc123", qtr);
    append_h3_frame(http3_wire::FRAME_HEADERS, qtr[..], wire_resp);

    var qdec = http3_qpack::QpackDecoder {
        ..
    };
    http3_qpack::qpack_decoder_init(qdec, 0);
    var qtbl = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_table_init(qtbl, 0);
    var dec = h3_session_pool::h3_resp_decoder_new(0, 16384);
    var out = h3_session_pool::H3ResponseOutput {
        ..
    };
    assert(h3_session_pool::h3_resp_decoder_feed(dec, qdec, qtbl, wire_resp[..], out));
    assert(dec.info_count == 1);
    assert(out.has_final_headers);
    assert(out.has_trailers);
    assert(bytes_eq(out.info_headers[..], "HTTP/3 103\r\nlink: </style.css>; rel=preload\r\n\r\n"));
    assert(bytes_eq(out.final_headers[..], "HTTP/3 200\r\ncontent-type: text/plain\r\n\r\n"));
    assert(bytes_eq(out.body[..], "body-chunk"));
    assert(bytes_eq(out.trailers[..], "x-checksum: abc123\r\n"));
}

fn test_h3_dynamic_qpack_and_peer_uni_streams() {
    var ctrl = http3_wire::Http3ControlState {
        ..
    };
    var qdec = http3_qpack::QpackDecoder {
        ..
    };
    http3_qpack::qpack_decoder_init(qdec, 4);
    var qtbl = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_table_init(qtbl, 4096);
    var dec = h3_session_pool::h3_resp_decoder_new(0, 16384);

    // Server QPACK encoder stream (type 0x02): Set Capacity 4096 + Insert Literal ("x-dyn", "ok")
    var enc_stream: u8[>..] = [];
    enc_stream.push(0x02);
    // Set Dynamic Table Capacity = 4096: prefix 5-bit (0x20), 4096 - 31 = 4065 -> 0x3f, 0xe1, 0x1f
    enc_stream.push(0x3f);
    enc_stream.push(0xe1);
    enc_stream.push(0x1f);
    // Insert With Literal Name (0x40, 5-bit name len = 5 -> 0x45), "x-dyn", val len = 2 -> 0x02, "ok"
    enc_stream.push(0x45);
    for b in "x-dyn" {
        enc_stream.push(b);
    }
    enc_stream.push(0x02);
    for b in "ok" {
        enc_stream.push(b);
    }

    var uni_q = h3_session_pool::h3_peer_uni_stream_new(7, 16384);
    assert(h3_session_pool::h3_peer_uni_stream_feed(uni_q, ctrl, qdec, qtbl, enc_stream[..]));

    // Response using dynamic table index 0 (RIC=1 -> enc_ric=2, delta_base=0, indexed dynamic rel=0 -> 0x80)
    var qdyn: u8[>..] = [];
    qdyn.push(0x02); // enc_ric = 2 (RIC = 1)
    qdyn.push(0x00); // delta_base = 0 (sign=0)
    qdyn.push(0xd9); // static index 25 (:status: 200) -> 0xc0 | 25 = 0xd9
    qdyn.push(0x80); // dynamic indexed T=0 rel=0

    var resp_wire: u8[>..] = [];
    append_h3_frame(http3_wire::FRAME_HEADERS, qdyn[..], resp_wire);
    var out = h3_session_pool::H3ResponseOutput {
        ..
    };
    assert(h3_session_pool::h3_resp_decoder_feed(dec, qdec, qtbl, resp_wire[..], out));
    assert(out.has_final_headers);
    assert(bytes_eq(out.final_headers[..], "HTTP/3 200\r\nx-dyn: ok\r\n\r\n"));

    // Server control stream (type 0x00): SETTINGS then GOAWAY(4)
    var ctrl_stream: u8[>..] = [];
    ctrl_stream.push(0x00);
    let sf = http3_wire::encode_local_settings(8192);
    for i in sf.len {
        ctrl_stream.push(sf[i]);
    }
    var goaway_payload: u8[>..] = [];
    goaway_payload.push(0x04);
    append_h3_frame(http3_wire::FRAME_GOAWAY, goaway_payload[..], ctrl_stream);

    var uni_c = h3_session_pool::h3_peer_uni_stream_new(3, 16384);
    assert(h3_session_pool::h3_peer_uni_stream_feed(uni_c, ctrl, qdec, qtbl, ctrl_stream[..]));
    assert(ctrl.settings_received);
    assert(ctrl.has_goaway && ctrl.last_goaway_id == 4);

    // Duplicate control stream must fail with H3_STREAM_CREATION_ERROR
    var uni_dup = h3_session_pool::h3_peer_uni_stream_new(11, 16384);
    var dup_bytes: u8[1] = [0x00];
    assert(!h3_session_pool::h3_peer_uni_stream_feed(uni_dup, ctrl, qdec, qtbl, dup_bytes[..]));
    assert(uni_dup.error_code == http3_wire::H3_STREAM_CREATION_ERROR);
}

fn test_h3_negative_malformed_frames() {
    var qdec = http3_qpack::QpackDecoder {
        ..
    };
    http3_qpack::qpack_decoder_init(qdec, 0);
    var qtbl = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_table_init(qtbl, 0);
    // DATA before final HEADERS
    var dec1 = h3_session_pool::h3_resp_decoder_new(0, 16384);
    var out1 = h3_session_pool::H3ResponseOutput {
        ..
    };
    var bad_data: u8[>..] = [];
    append_h3_frame(http3_wire::FRAME_DATA, "early", bad_data);
    assert(!h3_session_pool::h3_resp_decoder_feed(dec1, qdec, qtbl, bad_data[..], out1));
    assert(dec1.error_code == http3_wire::H3_FRAME_UNEXPECTED);

    // Uppercase response header name
    var dec2 = h3_session_pool::h3_resp_decoder_new(0, 16384);
    var out2 = h3_session_pool::H3ResponseOutput {
        ..
    };
    var qbad: u8[..16384] = [];
    http3_qpack::encode_qpack_prefix(qbad);
    http3_qpack::encode_qpack_literal(":status", "200", qbad);
    http3_qpack::encode_qpack_literal("X-Bad", "1", qbad);
    var bad_hdr: u8[>..] = [];
    append_h3_frame(http3_wire::FRAME_HEADERS, qbad[..], bad_hdr);
    assert(!h3_session_pool::h3_resp_decoder_feed(dec2, qdec, qtbl, bad_hdr[..], out2));
    assert(dec2.error_code == http3_wire::H3_MESSAGE_ERROR);
}

fn main() {
    test_default_resolution();
    test_invalid_bounds();
    test_override_merging();
    test_weighted_selection();
    test_http3_status_and_version();
    test_h3_session_multiplexing_and_overflow();
    test_h3_peer_cap_clamping();
    test_h3_partition_isolation();
    test_h3_goaway_draining();
    test_h3_idle_expiry_and_eviction();
    test_h3_fallback_gating();
    test_h3_client_control_and_request_encoding();
    test_h3_response_decoding_103_200_data_trailers();
    test_h3_dynamic_qpack_and_peer_uni_streams();
    test_h3_negative_malformed_frames();
}
