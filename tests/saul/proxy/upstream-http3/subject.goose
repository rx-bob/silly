namespace upstream_http3_subject;

import client from "../../../../packages/client";

import std;

import client.h3.session_pool;

fn env_fault_is(fault: const u8[:], target: const u8[:]) -> bool {
    if fault.len != target.len {
        return false;
    }
    for i in fault.len {
        if fault[i] != target[i] {
            return false;
        }
    }
    return true;
}

fn observed(
    output: u8[>..]&,
    label: u8[:],
    action: u8[:],
    ratio: i64,
    max_streams: i64,
    ratio_acc: i64,
    sessions_live: i64,
    sessions_created: i64,
    session_overflows: i64,
    last_h3_selected: bool,
    last_session_reused: bool,
    last_session_streams: i64,
    last_session_cap: i64,
    last_overflow: bool,
    last_retired: bool,
    last_fallback_allowed: bool,
) {
    format(
        output,
        label,
        "\t",
        action,
        "\t{\"status\":\"accepted\",\"state\":{\"ratio\":",
        ratio,
        ",\"max_streams\":",
        max_streams,
        ",\"ratio_acc\":",
        ratio_acc,
        ",\"sessions_live\":",
        sessions_live,
        ",\"sessions_created\":",
        sessions_created,
        ",\"session_overflows\":",
        session_overflows,
        ",\"last_h3_selected\":",
        last_h3_selected,
        ",\"last_session_reused\":",
        last_session_reused,
        ",\"last_session_streams\":",
        last_session_streams,
        ",\"last_session_cap\":",
        last_session_cap,
        ",\"last_overflow\":",
        last_overflow,
        ",\"last_retired\":",
        last_retired,
        ",\"last_fallback_allowed\":",
        last_fallback_allowed,
        "}}\n",
    );
}

fn count_live(table: h3_session_pool::H3SessionTable) -> i64 {
    var live: i64 = 0;
    for i in h3_session_pool::H3_MAX_SESSIONS {
        if table.slots[i].state != h3_session_pool::H3SessionState.Free {
            live += 1;
        }
    }
    return live;
}

fn trace(fault: const u8[:]) -> u8[>..] {

    let default_resolved = silly_client::resolve_client_http3_options(
        silly_client::UpstreamHttp3Options {
            ..
        }
    );
    assert(default_resolved.ok);
    assert(default_resolved.policy.ratio == 0);
    assert(default_resolved.policy.max_concurrent_streams == 100);

    var output: u8[>..] = [];
    var ratio: i64 = 0;
    var max_streams: i64 = 100;
    var ratio_acc: i64 = 0;
    var table = h3_session_pool::h3_session_table_new();
    var last_h3_selected: bool = false;
    var last_session_reused: bool = false;
    var last_session_streams: i64 = 0;
    var last_session_cap: i64 = 0;
    var last_overflow: bool = false;
    var last_retired: bool = false;
    var last_fallback_allowed: bool = false;

    observed(
        output,
        "init",
        "[]",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );

    // 1. configure_root(101, 0) -> ratio=0, max_streams=100
    let cfg1 = silly_client::resolve_client_http3_options(
        silly_client::UpstreamHttp3Options {
            ratio: -1,
            ecn: silly_client::UpstreamHttp3Ecn.Inherit,
            max_concurrent_streams: 0,
        }
    );
    assert(cfg1.ok);
    ratio = cfg1.policy.ratio;
    max_streams = cfg1.policy.max_concurrent_streams;
    ratio_acc = 0;
    table = h3_session_pool::h3_session_table_new();
    observed(
        output,
        "root-inherit",
        "{\"name\":\"configure_root\",\"args\":[101,0]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );

    // 2. ratio == 0 fast path
    var sel_ratio0 = silly_client::select_upstream_http3(true, false, false, 0, ratio_acc);
    if env_fault_is(fault, "ratio_zero_enabled_h3") {
        sel_ratio0 = true;
    }
    last_h3_selected = sel_ratio0;
    last_session_reused = false;
    last_session_streams = 0;
    last_overflow = false;
    observed(
        output,
        "ratio0-bypass",
        "{\"name\":\"dispatch_request\",\"args\":[true,false,false,0]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );

    // 3. cleartext HTTP never selects H3
    var sel_http = silly_client::select_upstream_http3(false, false, false, 100, ratio_acc);
    if env_fault_is(fault, "http_cleartext_selected_h3") {
        sel_http = true;
    }
    last_h3_selected = sel_http;
    last_session_reused = false;
    last_session_streams = 0;
    last_overflow = false;
    observed(
        output,
        "http-cleartext",
        "{\"name\":\"dispatch_request\",\"args\":[false,false,false,100]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );

    // 4. unix upstream never selects H3
    var sel_unix = silly_client::select_upstream_http3(true, true, false, 100, ratio_acc);
    if env_fault_is(fault, "unix_upstream_selected_h3") {
        sel_unix = true;
    }
    last_h3_selected = sel_unix;
    last_session_reused = false;
    last_session_streams = 0;
    last_overflow = false;
    observed(
        output,
        "unix-upstream",
        "{\"name\":\"dispatch_request\",\"args\":[true,true,false,100]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );

    // 5. proxy_protocol == true never selects H3
    var sel_pp = silly_client::select_upstream_http3(true, false, true, 100, ratio_acc);
    if env_fault_is(fault, "proxy_protocol_selected_h3") {
        sel_pp = true;
    }
    last_h3_selected = sel_pp;
    last_session_reused = false;
    last_session_streams = 0;
    last_overflow = false;
    observed(
        output,
        "proxy-proto",
        "{\"name\":\"dispatch_request\",\"args\":[true,false,true,100]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );

    // 6. deterministic weighted selection (ratio=50: miss then hit)
    let sel_miss = silly_client::select_upstream_http3(true, false, false, 50, ratio_acc);
    assert(!sel_miss);
    last_h3_selected = sel_miss;
    last_session_reused = false;
    last_session_streams = 0;
    last_overflow = false;
    observed(
        output,
        "weighted-miss",
        "{\"name\":\"dispatch_request\",\"args\":[true,false,false,50]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );

    let key1 = h3_session_pool::h3_partition_key_new(1, 0, "origin1.test:8443", true, 111, false);
    let sel_hit = silly_client::select_upstream_http3(true, false, false, 50, ratio_acc);
    assert(sel_hit);
    last_h3_selected = true;
    observed(
        output,
        "weighted-hit-req",
        "{\"name\":\"dispatch_request\",\"args\":[true,false,false,50]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );
    let acq1 = h3_session_pool::h3_session_acquire(table, key1, 2, false, 1000);
    assert(acq1.ok);
    table = acq1.table;
    table.slots[acq1.slot_id].state = h3_session_pool::H3SessionState.Ready;
    table.slots[acq1.slot_id].sess_max_streams = 2;
    table.slots[acq1.slot_id].peer_max_bidi = 2;
    let slot1 = acq1.slot_id;
    last_h3_selected = true;
    last_session_reused = acq1.reused;
    last_session_streams = table.slots[slot1].active_streams;
    last_session_cap = h3_session_pool::h3_effective_stream_cap(2, 2, 2);
    last_overflow = acq1.overflowed;
    observed(
        output,
        "weighted-hit-open",
        "{\"name\":\"dispatch_session\",\"args\":[true,2,false,false,0,1000,2000]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );

    // 7. multiplex stream 2 on slot1 (cap=2)
    let acq2 = h3_session_pool::h3_session_acquire(table, key1, 2, false, 1010);
    assert(acq2.ok);
    assert(acq2.reused);
    table = acq2.table;
    last_h3_selected = true;
    last_session_reused = acq2.reused;
    last_session_streams = table.slots[acq2.slot_id].active_streams;
    last_session_cap = 2;
    last_overflow = acq2.overflowed;
    observed(
        output,
        "cap2-mux",
        "{\"name\":\"dispatch_session\",\"args\":[true,2,true,false,1,1010,2000]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );

    // 8. stream cap exceeded -> overflow creates new session
    let acq3 = h3_session_pool::h3_session_acquire(table, key1, 2, false, 1020);
    assert(acq3.ok);
    table = acq3.table;
    table.slots[acq3.slot_id].state = h3_session_pool::H3SessionState.Ready;
    table.slots[acq3.slot_id].sess_max_streams = 2;
    table.slots[acq3.slot_id].peer_max_bidi = 2;
    let slot2 = acq3.slot_id;
    last_h3_selected = true;
    last_session_reused = acq3.reused;
    last_session_streams = table.slots[slot2].active_streams;
    last_session_cap = 2;
    last_overflow = acq3.overflowed;
    if env_fault_is(fault, "stream_cap_exceeded_no_overflow") {
        last_session_reused = true;
        last_overflow = false;
        last_session_streams = 3;
    }
    observed(
        output,
        "cap2-overflow",
        "{\"name\":\"dispatch_session\",\"args\":[true,2,true,false,2,1020,2000]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );

    // 9. GOAWAY draining session never reused
    let gw = h3_session_pool::h3_session_on_goaway(table, slot2, 4);
    assert(gw.ok);
    table = gw.table;
    let key_gw = h3_session_pool::h3_partition_key_new(2, 0, "goaway.test:8443", true, 111, false);
    let acq_gw1 = h3_session_pool::h3_session_acquire(table, key_gw, 10, false, 1030);
    assert(acq_gw1.ok);
    table = acq_gw1.table;
    table.slots[acq_gw1.slot_id].state = h3_session_pool::H3SessionState.Ready;
    last_h3_selected = true;
    last_session_reused = acq_gw1.reused;
    last_session_streams = table.slots[acq_gw1.slot_id].active_streams;
    last_session_cap = 10;
    last_overflow = acq_gw1.overflowed;
    observed(
        output,
        "goaway-open",
        "{\"name\":\"dispatch_session\",\"args\":[true,10,false,false,0,1030,2000]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );
    let gw2 = h3_session_pool::h3_session_on_goaway(table, acq_gw1.slot_id, 4);
    assert(gw2.ok);
    table = gw2.table;
    let acq_gw2 = h3_session_pool::h3_session_acquire(table, key_gw, 10, false, 1040);
    assert(acq_gw2.ok);
    table = acq_gw2.table;
    table.slots[acq_gw2.slot_id].state = h3_session_pool::H3SessionState.Ready;
    last_h3_selected = true;
    last_session_reused = acq_gw2.reused;
    if env_fault_is(fault, "goaway_draining_session_reused") {
        last_session_reused = true;
    }
    last_session_streams = table.slots[acq_gw2.slot_id].active_streams;
    last_session_cap = 10;
    last_overflow = acq_gw2.overflowed;
    observed(
        output,
        "goaway-no-reuse",
        "{\"name\":\"dispatch_session\",\"args\":[true,10,true,true,1,1040,2000]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );

    // 10. Partition isolation: differing ECN never shares session
    let key_ecn = h3_session_pool::h3_partition_key_new(1, 0, "origin1.test:8443", true, 111, true);
    let acq_ecn = h3_session_pool::h3_session_acquire(table, key_ecn, 2, false, 1050);
    assert(acq_ecn.ok);
    table = acq_ecn.table;
    table.slots[acq_ecn.slot_id].state = h3_session_pool::H3SessionState.Ready;
    last_h3_selected = true;
    last_session_reused = acq_ecn.reused;
    if env_fault_is(fault, "cross_partition_ecn_or_tls_shared") {
        last_session_reused = true;
    }
    last_session_streams = table.slots[acq_ecn.slot_id].active_streams;
    last_session_cap = 2;
    last_overflow = acq_ecn.overflowed;
    observed(
        output,
        "ecn-partition-isolated",
        "{\"name\":\"dispatch_session\",\"args\":[true,2,false,false,0,1050,2000]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );

    // 11. Exclusive idle expiry (now_ms >= idle_expires_ms)
    let key_idle = h3_session_pool::h3_partition_key_new(3, 0, "idle.test:8443", true, 111, false);
    let acq_idle1 = h3_session_pool::h3_session_acquire(table, key_idle, 2, false, 1100);
    assert(acq_idle1.ok);
    table = acq_idle1.table;
    table.slots[acq_idle1.slot_id].state = h3_session_pool::H3SessionState.Ready;
    last_h3_selected = true;
    last_session_reused = acq_idle1.reused;
    last_session_streams = table.slots[acq_idle1.slot_id].active_streams;
    last_session_cap = 2;
    last_overflow = acq_idle1.overflowed;
    observed(
        output,
        "idle-open",
        "{\"name\":\"dispatch_session\",\"args\":[true,2,false,false,0,1100,2000]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );
    table = h3_session_pool::h3_session_release(table, acq_idle1.slot_id, true, 500, 1100);
    last_retired = false;
    observed(
        output,
        "idle-release",
        "{\"name\":\"release_stream\",\"args\":[1,500,true]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );
    // idle_expires_ms = 1600; acquire at now_ms = 1600
    let acq_idle2 = h3_session_pool::h3_session_acquire(table, key_idle, 2, false, 1600);
    assert(acq_idle2.ok);
    table = acq_idle2.table;
    table.slots[acq_idle2.slot_id].state = h3_session_pool::H3SessionState.Ready;
    last_h3_selected = true;
    last_session_reused = acq_idle2.reused;
    if env_fault_is(fault, "expired_idle_session_reused") {
        last_session_reused = true;
    }
    last_session_streams = table.slots[acq_idle2.slot_id].active_streams;
    last_session_cap = 2;
    last_overflow = acq_idle2.overflowed;
    observed(
        output,
        "idle-expired-new",
        "{\"name\":\"dispatch_session\",\"args\":[true,2,true,false,0,1600,1600]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );

    // 12. keepalive_timeout_ms == 0 retires immediately on last stream release
    table = h3_session_pool::h3_session_release(table, acq_idle2.slot_id, true, 0, 1610);
    last_retired = table.slots[acq_idle2.slot_id].state == h3_session_pool::H3SessionState.Free;
    observed(
        output,
        "keepalive-zero-retire",
        "{\"name\":\"release_stream\",\"args\":[1,0,true]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );

    // 13. Pre-commit fallback allowed ONLY when pre_commit_safe && body_bytes_sent == 0
    var fb_post = h3_session_pool::h3_fallback_allowed(
        false,
        0,
        h3_session_pool::H3FallbackReason.PostCommitError,
    );
    if env_fault_is(fault, "post_commit_unsafe_fallback") {
        fb_post = true;
    }
    last_fallback_allowed = fb_post;
    observed(
        output,
        "post-commit-no-fallback",
        "{\"name\":\"check_fallback\",\"args\":[false,0,false]}",
        ratio,
        max_streams,
        ratio_acc,
        count_live(table),
        table.sessions_created,
        table.session_overflows,
        last_h3_selected,
        last_session_reused,
        last_session_streams,
        last_session_cap,
        last_overflow,
        last_retired,
        last_fallback_allowed,
    );

    return output;
}
