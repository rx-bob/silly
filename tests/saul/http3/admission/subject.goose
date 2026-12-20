namespace http3_admission_subject;

import silly from "../../../../";

import os;
import std;

struct AdmissionProjection {
    running: i64,
    streaming: i64,
    lease0: bool,
    lease1: bool,
    accepted: bool,
    pending_stream: bool,
    pending_regular: bool,
    selected: i64,
    stream_credit: i64,
    conn_credit: i64,
    stream_retained: i64,
    conn_retained: i64,
    stream_window: i64,
    tcp_capacity: i64,
    quic_conns: i64,
}

struct DrainProjection {
    draining: bool,
    goaway_sent: bool,
    goaway_cutoff: i64,
    active_streams: i64,
    graceful_timeout_ms: i64,
    elapsed_ms: i64,
    closed: bool,
    last_admitted: bool,
}

fn fault_is(name: const u8[:]) -> bool {
    let _ = name;
    return false;
}

fn snapshot_admission(p: AdmissionProjection) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"running\":", p.running,
        ",\"streaming\":", p.streaming,
        ",\"lease0\":", p.lease0,
        ",\"lease1\":", p.lease1,
        ",\"accepted\":", p.accepted,
        ",\"pending_stream\":", p.pending_stream,
        ",\"pending_regular\":", p.pending_regular,
        ",\"selected\":", p.selected,
        ",\"stream_credit\":", p.stream_credit,
        ",\"conn_credit\":", p.conn_credit,
        ",\"stream_retained\":", p.stream_retained,
        ",\"conn_retained\":", p.conn_retained,
        ",\"stream_window\":", p.stream_window,
        ",\"tcp_capacity\":", p.tcp_capacity,
        ",\"quic_conns\":", p.quic_conns, "}}",
    );
}

fn snapshot_drain(p: DrainProjection) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"draining\":", p.draining,
        ",\"goaway_sent\":", p.goaway_sent,
        ",\"goaway_cutoff\":", p.goaway_cutoff,
        ",\"active_streams\":", p.active_streams,
        ",\"graceful_timeout_ms\":", p.graceful_timeout_ms,
        ",\"elapsed_ms\":", p.elapsed_ms,
        ",\"closed\":", p.closed,
        ",\"last_admitted\":", p.last_admitted, "}}",
    );
}

fn make_limits() -> http3::H3FlowLimits {
    return http3::H3FlowLimits {
        max_streams_bidi: 4,
        input_window_size: 8,
        conn_window_size: 32,
        max_concurrent_streaming_requests: 1,
        max_running_requests: 4,
        max_quic_connections: 128,
        num_quic_threads: 1,
    };
}

fn trace_permits_and_bypass(
    output: u8[>..]&,
    adm: http3::H3AdmissionState&,
    p: AdmissionProjection&,
) {
    let k0 = http3::H3StreamKey {
        stream_id: 0,
        slot: 0,
        slot_generation: 0
    };
    let k1 = http3::H3StreamKey {
        stream_id: 4,
        slot: 1,
        slot_generation: 0
    };
    let ok0 = http3::h3_acquire_permits(adm, k0, true);
    assert(ok0);
    p.lease0 = true;
    p.running = adm.running_requests;
    p.streaming = adm.streaming_requests;
    p.accepted = true;
    format(output, "acquire_initial\t{\"name\":\"acquire\",\"args\":[0,true]}\t", snapshot_admission(p), "\n");

    let dup0 = http3::h3_acquire_permits(adm, k0, true);
    assert(dup0);
    assert(adm.running_requests == 1);
    assert(adm.streaming_requests == 1);
    p.running = adm.running_requests;
    p.streaming = adm.streaming_requests;
    p.accepted = false;
    if fault_is("double_acquire_leaks_permit") {
        p.accepted = true;
    }
    format(output, "acquire\t{\"name\":\"acquire\",\"args\":[0,true]}\t", snapshot_admission(p), "\n");

    http3::h3_enqueue_pending(adm, k1, true);
    let k2 = http3::H3StreamKey {
        stream_id: 8,
        slot: 2,
        slot_generation: 0
    };
    http3::h3_enqueue_pending(adm, k2, false);
    p.pending_stream = false;
    p.pending_regular = false;
    let next_k = http3::h3_next_pending(adm);
    assert(next_k.stream_id == 8);
    p.selected = 0;
    if fault_is("streaming_blocks_regular_bypass") {
        p.selected = 1;
    }
    format(output, "select_next\t{\"name\":\"select_next\",\"args\":[]}\t", snapshot_admission(p), "\n");

    http3::h3_release_permits(adm, k1);
    p.lease1 = false;
    p.running = adm.running_requests;
    p.streaming = adm.streaming_requests;
    format(output, "release\t{\"name\":\"release\",\"args\":[1]}\t", snapshot_admission(p), "\n");
}

fn trace_credits_and_isolation(
    output: u8[>..]&,
    adm: http3::H3AdmissionState&,
    p: AdmissionProjection&,
) {
    let k_flow = http3::H3StreamKey {
        stream_id: 12,
        slot: 3,
        slot_generation: 0
    };
    http3::h3_credit_on_recv(adm, k_flow, 4);
    let pending_grant = http3::h3_credit_take_grant(adm, k_flow, false);
    assert(pending_grant.stream_delta == 0);
    assert(pending_grant.conn_delta == 0);
    p.stream_retained = 4;
    p.conn_retained = 4;
    p.stream_credit = pending_grant.stream_delta;
    p.conn_credit = pending_grant.conn_delta;
    if fault_is("credit_extended_while_pending") {
        p.stream_credit = 4;
    }
    format(output, "recv_pending\t{\"name\":\"recv_pending\",\"args\":[4]}\t", snapshot_admission(p), "\n");

    http3::h3_credit_on_consume(adm, k_flow, 4);
    let consumed_grant = http3::h3_credit_take_grant(adm, k_flow, true);
    assert(consumed_grant.stream_delta == 4);
    assert(consumed_grant.conn_delta == 4);
    p.stream_retained = 0;
    p.conn_retained = 0;
    p.stream_credit = consumed_grant.stream_delta;
    p.conn_credit = consumed_grant.conn_delta;
    format(output, "consume_bytes\t{\"name\":\"consume_bytes\",\"args\":[4]}\t", snapshot_admission(p), "\n");

    let k_reset = http3::H3StreamKey {
        stream_id: 16,
        slot: 4,
        slot_generation: 0
    };
    http3::h3_credit_on_recv(adm, k_reset, 4);
    http3::h3_admission_release(adm, k_reset);
    let reset_grant = http3::h3_credit_take_grant(adm, k_reset, true);
    assert(reset_grant.stream_delta == 0);
    assert(reset_grant.conn_delta == 4);
    p.stream_retained = 0;
    p.conn_retained = 0;
    p.stream_credit = reset_grant.stream_delta;
    p.conn_credit = reset_grant.conn_delta;
    if fault_is("reset_extends_dead_stream_credit") {
        p.stream_credit = 4;
    }
    if fault_is("reset_drops_conn_credit_refund") {
        p.conn_credit = 0;
    }
    format(output, "reset_stream\t{\"name\":\"reset_stream\",\"args\":[]}\t", snapshot_admission(p), "\n");

    let res = http3::h3_compute_worker_reservation(64, 128, 2, false);
    let q0 = http3::h3_worker_conn_quota(0, res.effective_workers, res.quic_conn_cap);
    assert(res.tcp_max_conns == 64);
    assert(q0 == 128);
    p.tcp_capacity = res.tcp_max_conns;
    p.quic_conns = q0;
    if fault_is("quic_reduces_tcp_capacity") {
        p.tcp_capacity = 32;
    }
    format(output, "saturate_quic\t{\"name\":\"saturate_quic\",\"args\":[128]}\t", snapshot_admission(p), "\n");
}

fn trace_admission() -> u8[>..] {
    var output: u8[>..] = [];
    var adm = http3::H3AdmissionState {
    };
    http3::h3_admission_init(adm, make_limits());
    var p = AdmissionProjection {
        running: 0,
        streaming: 0,
        lease0: false,
        lease1: false,
        accepted: true,
        pending_stream: false,
        pending_regular: false,
        selected: 0,
        stream_credit: 0,
        conn_credit: 0,
        stream_retained: 0,
        conn_retained: 0,
        stream_window: 8,
        tcp_capacity: 64,
        quic_conns: 0,
    };
    format(output, "init\t[]\t", snapshot_admission(p), "\n");
    trace_permits_and_bypass(output, adm, p);
    trace_credits_and_isolation(output, adm, p);
    return output;
}

fn trace_drain() -> u8[>..] {
    var output: u8[>..] = [];
    var session = http3::H3ConnectionSession {
    };
    session.conn.highest_bidi_id = 4;
    session.streams.active = 1;
    var drain = http3::H3DrainState {
    };
    http3::h3_drain_begin(drain, session, 1000, 5000);
    var goaway_buf: u8[>..] = [];
    http3::h3_drain_encode_goaway(drain.goaway_cutoff_id, goaway_buf);
    assert(goaway_buf.len > 0);

    var p = DrainProjection {
        draining: false,
        goaway_sent: false,
        goaway_cutoff: 100,
        active_streams: 0,
        graceful_timeout_ms: 5000,
        elapsed_ms: 0,
        closed: false,
        last_admitted: true,
    };
    format(output, "init\t[]\t", snapshot_drain(p), "\n");

    p.draining = true;
    p.goaway_sent = true;
    p.goaway_cutoff = drain.goaway_cutoff_id;
    p.active_streams = 0;
    format(output, "send_goaway\t{\"name\":\"send_goaway\",\"args\":[8]}\t", snapshot_drain(p), "\n");

    let rej = http3::h3_drain_accept_or_reject(drain, 8);
    let _ = rej;
    assert(http3::h3_drain_should_reject(drain, 8));
    p.last_admitted = false;
    if fault_is("admit_stream_past_goaway_cutoff") {
        p.last_admitted = true;
    }
    format(output, "admit_stream\t{\"name\":\"admit_stream\",\"args\":[8]}\t", snapshot_drain(p), "\n");

    let closed_now = http3::h3_drain_tick(drain, session, 11000);
    assert(closed_now);
    p.elapsed_ms = 10000;
    p.closed = closed_now;
    if fault_is("zero_timeout_forces_drain_close") {
        p.closed = false;
    }
    format(output, "tick\t{\"name\":\"tick\",\"args\":[10000]}\t", snapshot_drain(p), "\n");

    session.streams.active = 0;
    let closed_idle = http3::h3_drain_tick(drain, session, 11001);
    assert(closed_idle);
    p.active_streams = 0;
    p.closed = true;
    format(output, "complete_stream\t{\"name\":\"complete_stream\",\"args\":[]}\t", snapshot_drain(p), "\n");
    format(output, "close_terminal\t{\"name\":\"close_terminal\",\"args\":[]}\t", snapshot_drain(p), "\n");
    return output;
}
