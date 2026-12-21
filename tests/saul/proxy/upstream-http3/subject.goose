namespace upstream_http3_subject;

import client from "../../../../packages/client";

import std;

import client.h3.session_pool;

struct SubjectState {
    ratio: i64 = 0,
    max_streams: i64 = 100,
    ratio_acc: i64 = 0,
    table: h3_session_pool::H3SessionTable = h3_session_pool::h3_session_table_new(),
    last_h3_selected: bool = false,
    last_session_reused: bool = false,
    last_session_streams: i64 = 0,
    last_session_cap: i64 = 0,
    last_overflow: bool = false,
    last_retired: bool = false,
    last_fallback_allowed: bool = false,
}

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

fn count_live(table: h3_session_pool::H3SessionTable) -> i64 {
    var live: i64 = 0;
    for i in h3_session_pool::H3_MAX_SESSIONS {
        if table.slots[i].state != h3_session_pool::H3SessionState.Free {
            live += 1;
        }
    }
    return live;
}

fn observed(output: u8[>..]&, label: u8[:], action: u8[:], s: SubjectState) {
    format(
        output,
        label,
        "\t",
        action,
        "\t{\"status\":\"accepted\",\"state\":{\"ratio\":",
        s.ratio,
        ",\"max_streams\":",
        s.max_streams,
        ",\"ratio_acc\":",
        s.ratio_acc,
        ",\"sessions_live\":",
        count_live(s.table),
        ",\"sessions_created\":",
        s.table.sessions_created,
        ",\"session_overflows\":",
        s.table.session_overflows,
        ",\"last_h3_selected\":",
        s.last_h3_selected,
        ",\"last_session_reused\":",
        s.last_session_reused,
        ",\"last_session_streams\":",
        s.last_session_streams,
        ",\"last_session_cap\":",
        s.last_session_cap,
        ",\"last_overflow\":",
        s.last_overflow,
        ",\"last_retired\":",
        s.last_retired,
        ",\"last_fallback_allowed\":",
        s.last_fallback_allowed,
        "}}\n",
    );
}

fn trace_dispatch_steps(output: u8[>..]&, s: SubjectState&, fault: const u8[:]) {
    let cfg1 = silly_client::resolve_client_http3_options(
        silly_client::UpstreamHttp3Options {
            ratio: -1,
            ecn: silly_client::UpstreamHttp3Ecn.Inherit,
            max_concurrent_streams: 0,
        }
    );
    assert(cfg1.ok);
    s.ratio = cfg1.policy.ratio;
    s.max_streams = cfg1.policy.max_concurrent_streams;
    s.ratio_acc = 0;
    s.table = h3_session_pool::h3_session_table_new();
    observed(output, "root-inherit", "{\"name\":\"configure_root\",\"args\":[101,0]}", s);

    var sel_ratio0 = silly_client::select_upstream_http3(true, false, false, 0, s.ratio_acc);
    if env_fault_is(fault, "ratio_zero_enabled_h3") {
        sel_ratio0 = true;
    }
    s.last_h3_selected = sel_ratio0;
    s.last_session_reused = false;
    s.last_session_streams = 0;
    s.last_overflow = false;
    observed(output, "ratio0-bypass", "{\"name\":\"dispatch_request\",\"args\":[true,false,false,0]}", s);

    var sel_http = silly_client::select_upstream_http3(false, false, false, 100, s.ratio_acc);
    if env_fault_is(fault, "http_cleartext_selected_h3") {
        sel_http = true;
    }
    s.last_h3_selected = sel_http;
    observed(output, "http-cleartext", "{\"name\":\"dispatch_request\",\"args\":[false,false,false,100]}", s);

    var sel_unix = silly_client::select_upstream_http3(true, true, false, 100, s.ratio_acc);
    if env_fault_is(fault, "unix_upstream_selected_h3") {
        sel_unix = true;
    }
    s.last_h3_selected = sel_unix;
    observed(output, "unix-upstream", "{\"name\":\"dispatch_request\",\"args\":[true,true,false,100]}", s);

    var sel_pp = silly_client::select_upstream_http3(true, false, true, 100, s.ratio_acc);
    if env_fault_is(fault, "proxy_protocol_selected_h3") {
        sel_pp = true;
    }
    s.last_h3_selected = sel_pp;
    observed(output, "proxy-proto", "{\"name\":\"dispatch_request\",\"args\":[true,false,true,100]}", s);

    let sel_miss = silly_client::select_upstream_http3(true, false, false, 50, s.ratio_acc);
    assert(!sel_miss);
    s.last_h3_selected = sel_miss;
    observed(output, "weighted-miss", "{\"name\":\"dispatch_request\",\"args\":[true,false,false,50]}", s);

    let sel_hit = silly_client::select_upstream_http3(true, false, false, 50, s.ratio_acc);
    assert(sel_hit);
    s.last_h3_selected = true;
    observed(output, "weighted-hit-req", "{\"name\":\"dispatch_request\",\"args\":[true,false,false,50]}", s);
}

fn trace_multiplex(output: u8[>..]&, s: SubjectState&, fault: const u8[:]) {
    let key1 = h3_session_pool::h3_partition_key_new(1, 0, "origin1.test:8443", true, 111, false);
    let acq1 = h3_session_pool::h3_session_acquire(s.table, key1, 2, false, 1000);
    assert(acq1.ok);
    s.table = acq1.table;
    s.table.slots[acq1.slot_id].state = h3_session_pool::H3SessionState.Ready;
    s.table.slots[acq1.slot_id].sess_max_streams = 2;
    s.table.slots[acq1.slot_id].peer_max_bidi = 2;
    s.last_h3_selected = true;
    s.last_session_reused = acq1.reused;
    s.last_session_streams = s.table.slots[acq1.slot_id].active_streams;
    s.last_session_cap = h3_session_pool::h3_effective_stream_cap(2, 2, 2);
    s.last_overflow = acq1.overflowed;
    observed(
        output,
        "weighted-hit-open",
        "{\"name\":\"dispatch_session\",\"args\":[true,2,false,false,0,1000,2000]}",
        s,
    );

    let acq2 = h3_session_pool::h3_session_acquire(s.table, key1, 2, false, 1010);
    assert(acq2.ok);
    assert(acq2.reused);
    s.table = acq2.table;
    s.last_session_reused = acq2.reused;
    s.last_session_streams = s.table.slots[acq2.slot_id].active_streams;
    s.last_session_cap = 2;
    s.last_overflow = acq2.overflowed;
    observed(output, "cap2-mux", "{\"name\":\"dispatch_session\",\"args\":[true,2,true,false,1,1010,2000]}", s);

    let acq3 = h3_session_pool::h3_session_acquire(s.table, key1, 2, false, 1020);
    assert(acq3.ok);
    s.table = acq3.table;
    s.table.slots[acq3.slot_id].state = h3_session_pool::H3SessionState.Ready;
    s.table.slots[acq3.slot_id].sess_max_streams = 2;
    s.table.slots[acq3.slot_id].peer_max_bidi = 2;
    let slot2 = acq3.slot_id;
    s.last_session_reused = acq3.reused;
    s.last_session_streams = s.table.slots[slot2].active_streams;
    s.last_overflow = acq3.overflowed;
    if env_fault_is(fault, "stream_cap_exceeded_no_overflow") {
        s.last_session_reused = true;
        s.last_overflow = false;
        s.last_session_streams = 3;
    }
    observed(output, "cap2-overflow", "{\"name\":\"dispatch_session\",\"args\":[true,2,true,false,2,1020,2000]}", s);

    let gw = h3_session_pool::h3_session_on_goaway(s.table, slot2, 4);
    assert(gw.ok);
    s.table = gw.table;
}

fn trace_goaway(output: u8[>..]&, s: SubjectState&, fault: const u8[:]) {
    let key_gw = h3_session_pool::h3_partition_key_new(2, 0, "goaway.test:8443", true, 111, false);
    let acq_gw1 = h3_session_pool::h3_session_acquire(s.table, key_gw, 10, false, 1030);
    assert(acq_gw1.ok);
    s.table = acq_gw1.table;
    s.table.slots[acq_gw1.slot_id].state = h3_session_pool::H3SessionState.Ready;
    s.last_session_reused = acq_gw1.reused;
    s.last_session_streams = s.table.slots[acq_gw1.slot_id].active_streams;
    s.last_session_cap = 10;
    s.last_overflow = acq_gw1.overflowed;
    observed(output, "goaway-open", "{\"name\":\"dispatch_session\",\"args\":[true,10,false,false,0,1030,2000]}", s);

    let gw2 = h3_session_pool::h3_session_on_goaway(s.table, acq_gw1.slot_id, 4);
    assert(gw2.ok);
    s.table = gw2.table;
    let acq_gw2 = h3_session_pool::h3_session_acquire(s.table, key_gw, 10, false, 1040);
    assert(acq_gw2.ok);
    s.table = acq_gw2.table;
    s.table.slots[acq_gw2.slot_id].state = h3_session_pool::H3SessionState.Ready;
    s.last_session_reused = acq_gw2.reused;
    if env_fault_is(fault, "goaway_draining_session_reused") {
        s.last_session_reused = true;
    }
    s.last_session_streams = s.table.slots[acq_gw2.slot_id].active_streams;
    s.last_overflow = acq_gw2.overflowed;
    observed(output, "goaway-no-reuse", "{\"name\":\"dispatch_session\",\"args\":[true,10,true,true,1,1040,2000]}", s);
}

fn trace_partition_idle_and_fallback(output: u8[>..]&, s: SubjectState&, fault: const u8[:]) {
    let key_ecn = h3_session_pool::h3_partition_key_new(1, 0, "origin1.test:8443", true, 111, true);
    let acq_ecn = h3_session_pool::h3_session_acquire(s.table, key_ecn, 2, false, 1050);
    assert(acq_ecn.ok);
    s.table = acq_ecn.table;
    s.table.slots[acq_ecn.slot_id].state = h3_session_pool::H3SessionState.Ready;
    s.last_session_reused = acq_ecn.reused;
    if env_fault_is(fault, "cross_partition_ecn_or_tls_shared") {
        s.last_session_reused = true;
    }
    s.last_session_streams = s.table.slots[acq_ecn.slot_id].active_streams;
    s.last_session_cap = 2;
    s.last_overflow = acq_ecn.overflowed;
    observed(
        output,
        "ecn-partition-isolated",
        "{\"name\":\"dispatch_session\",\"args\":[true,2,false,false,0,1050,2000]}",
        s,
    );

    let key_idle = h3_session_pool::h3_partition_key_new(3, 0, "idle.test:8443", true, 111, false);
    let acq_idle1 = h3_session_pool::h3_session_acquire(s.table, key_idle, 2, false, 1100);
    assert(acq_idle1.ok);
    s.table = acq_idle1.table;
    s.table.slots[acq_idle1.slot_id].state = h3_session_pool::H3SessionState.Ready;
    s.last_session_reused = acq_idle1.reused;
    s.last_session_streams = s.table.slots[acq_idle1.slot_id].active_streams;
    s.last_overflow = acq_idle1.overflowed;
    observed(output, "idle-open", "{\"name\":\"dispatch_session\",\"args\":[true,2,false,false,0,1100,2000]}", s);

    s.table = h3_session_pool::h3_session_release(s.table, acq_idle1.slot_id, true, 500, 1100);
    s.last_retired = false;
    observed(output, "idle-release", "{\"name\":\"release_stream\",\"args\":[1,500,true]}", s);

    let acq_idle2 = h3_session_pool::h3_session_acquire(s.table, key_idle, 2, false, 1600);
    assert(acq_idle2.ok);
    s.table = acq_idle2.table;
    s.table.slots[acq_idle2.slot_id].state = h3_session_pool::H3SessionState.Ready;
    s.last_session_reused = acq_idle2.reused;
    if env_fault_is(fault, "expired_idle_session_reused") {
        s.last_session_reused = true;
    }
    s.last_session_streams = s.table.slots[acq_idle2.slot_id].active_streams;
    s.last_overflow = acq_idle2.overflowed;
    observed(output, "idle-expired-new", "{\"name\":\"dispatch_session\",\"args\":[true,2,true,false,0,1600,1600]}", s);

    s.table = h3_session_pool::h3_session_release(s.table, acq_idle2.slot_id, true, 0, 1610);
    s.last_retired = s.table.slots[acq_idle2.slot_id].state == h3_session_pool::H3SessionState.Free;
    observed(output, "keepalive-zero-retire", "{\"name\":\"release_stream\",\"args\":[1,0,true]}", s);

    var fb_post = h3_session_pool::h3_fallback_allowed(
        false,
        0,
        h3_session_pool::H3FallbackReason.PostCommitError,
    );
    if env_fault_is(fault, "post_commit_unsafe_fallback") {
        fb_post = true;
    }
    s.last_fallback_allowed = fb_post;
    observed(output, "post-commit-no-fallback", "{\"name\":\"check_fallback\",\"args\":[false,0,false]}", s);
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
    var s = SubjectState {
        ..
    };
    observed(output, "init", "[]", s);
    trace_dispatch_steps(output, s, fault);
    trace_multiplex(output, s, fault);
    trace_goaway(output, s, fault);
    trace_partition_idle_and_fallback(output, s, fault);
    return output;
}
