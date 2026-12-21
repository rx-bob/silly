import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import session_pool from "../../../packages/client/h3";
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
}
