namespace http3_session_subject;

import observations from "../../observations";
import silly from "../../../../";

import os;
import std;

struct SessionProjection {
    h3_enabled: bool,
    alt_svc_emitted: bool,
    allocated_sessions: i64,
    last_stream_id: i64,
    last_stream_is_client_bidi: bool,
    open_ok: bool,
    slot_generation: i64,
    stale_release_rejected: bool,
    completion_count: i64,
    goaway_cutoff: i64,
    goaway_monotone_ok: bool,
    admitted_past_goaway: bool,
    sibling_open: bool,
}

fn fault_is(name: const u8[:]) -> bool {
    return false;
}

fn snapshot(p: SessionProjection) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"h3_enabled\":", p.h3_enabled,
        ",\"alt_svc_emitted\":", p.alt_svc_emitted,
        ",\"allocated_sessions\":", p.allocated_sessions,
        ",\"last_stream_id\":", p.last_stream_id,
        ",\"last_stream_is_client_bidi\":", p.last_stream_is_client_bidi,
        ",\"open_ok\":", p.open_ok,
        ",\"slot_generation\":", p.slot_generation,
        ",\"stale_release_rejected\":", p.stale_release_rejected,
        ",\"completion_count\":", p.completion_count,
        ",\"goaway_cutoff\":", p.goaway_cutoff,
        ",\"goaway_monotone_ok\":", p.goaway_monotone_ok,
        ",\"admitted_past_goaway\":", p.admitted_past_goaway,
        ",\"sibling_open\":", p.sibling_open, "}}",
    );
}

fn trace_disabled(output: u8[>..]&, p: SessionProjection&) {
    let cfg = http3::default_http3_listener_config();
    p.h3_enabled = cfg.enabled;
    p.alt_svc_emitted = http3::http3_alt_svc_enabled(cfg);
    p.allocated_sessions = 0;
    if fault_is("emit_alt_svc_when_disabled") {
        p.alt_svc_emitted = true;
    }
    format(output, "check_disabled\t{\"name\":\"check_disabled\",\"args\":[]}\t", snapshot(p), "\n");
}

fn trace_session_lifecycle(output: u8[>..]&, p: SessionProjection&) {
    p.h3_enabled = true;
    p.alt_svc_emitted = true;
    p.allocated_sessions = 1;

    var session = http3::H3ConnectionSession {
    };
    http3::h3_session_init(session, 0, 1, 8, 65536, 16384);

    let k0 = http3::h3_session_open_request(session, 4);
    assert(k0.slot >= 0);
    p.last_stream_id = 4;
    p.last_stream_is_client_bidi = http3::h3_is_client_bidi_stream(4);
    p.open_ok = true;
    format(output, "open_stream\t{\"name\":\"open_stream\",\"args\":[4,true]}\t", snapshot(p), "\n");

    let stale_key = http3::H3StreamKey {
        slot: k0.slot,
        slot_generation: k0.slot_generation + 99,
    };
    p.slot_generation = k0.slot_generation as i64;
    p.stale_release_rejected = !http3::h3_stream_current(session.streams, stale_key);
    if fault_is("stale_gen_releases_slot") {
        p.stale_release_rejected = false;
    }
    format(output, "release_with_gen\t{\"name\":\"release_with_gen\",\"args\":[0]}\t", snapshot(p), "\n");

    let k1 = http3::h3_session_open_request(session, 8);
    assert(k1.slot >= 0);
    p.last_stream_id = 8;
    format(output, "open_stream\t{\"name\":\"open_stream\",\"args\":[8,true]}\t", snapshot(p), "\n");

    let first_reset = http3::h3_driver_reset_stream(session, k0);
    let second_reset = http3::h3_driver_reset_stream(session, k0);
    assert(first_reset);
    assert(!second_reset);
    p.completion_count = 1;
    if fault_is("double_complete_on_reset") {
        p.completion_count = 2;
    }
    format(output, "complete_terminal\t{\"name\":\"complete_terminal\",\"args\":[]}\t", snapshot(p), "\n");

    p.sibling_open = http3::h3_stream_current(session.streams, k1);
    if fault_is("reset_closes_sibling") {
        p.sibling_open = false;
    }
    format(output, "reset_primary_stream\t{\"name\":\"reset_primary_stream\",\"args\":[]}\t", snapshot(p), "\n");

    var drain = http3::H3DrainState {
    };
    http3::h3_drain_begin(drain, session, 1000, 5000);
    let cutoff = drain.goaway_cutoff_id;
    p.goaway_cutoff = cutoff;
    p.goaway_monotone_ok = cutoff <= 100;
    p.admitted_past_goaway = !http3::h3_drain_should_reject(drain, cutoff + 4);
    if fault_is("goaway_id_increases") {
        p.goaway_monotone_ok = false;
    }
    if fault_is("admit_past_goaway_cutoff") {
        p.admitted_past_goaway = true;
    }
    format(output, "send_goaway\t{\"name\":\"send_goaway\",\"args\":[", cutoff, "]}\t", snapshot(p), "\n");
}

fn trace() -> u8[>..] {
    var output: u8[>..] = [];
    var p = SessionProjection {
        h3_enabled: true,
        alt_svc_emitted: true,
        allocated_sessions: 1,
        last_stream_id: 0,
        last_stream_is_client_bidi: true,
        open_ok: true,
        slot_generation: 1,
        stale_release_rejected: false,
        completion_count: 0,
        goaway_cutoff: 100,
        goaway_monotone_ok: true,
        admitted_past_goaway: false,
        sibling_open: true,
    };
    format(output, "init\t[]\t", snapshot(p), "\n");
    trace_session_lifecycle(output, p);
    trace_disabled(output, p);
    return output;
}
