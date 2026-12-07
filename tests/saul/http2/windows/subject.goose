namespace http2_windows_subject;

import silly from "../../../../";

import std;

struct TraceState {
    connection: silly::H2Window = silly::H2Window {
    },
    stream0: silly::H2StreamSlot = silly::H2StreamSlot {
        key: silly::H2StreamKey {
            stream_id: 1,
            ..
        },
        phase: silly::H2StreamPhase.Open,
    },
    stream1: silly::H2StreamSlot = silly::H2StreamSlot {
        key: silly::H2StreamKey {
            stream_id: 3,
            ..
        },
        phase: silly::H2StreamPhase.Open,
    },
    offer: silly::H2WriteOffer = silly::H2WriteOffer {
    },
    initial_size: i64 = 8,
    selected: i64 = 0,
    accepted: bool = false,
    output: u8[>..] = [],
}

fn projected_send(window: silly::H2Window) -> i64 {
    return if window.send < 0 {
        0
    } else {
        window.send
    };
}

fn projected_debt(window: silly::H2Window) -> i64 {
    return if window.send < 0 {
        0 - window.send
    } else {
        0
    };
}

fn snapshot(state: TraceState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"connection_send\":", state.connection.send,
        ",\"initial_size\":", state.initial_size,
        ",\"stream0_send\":", projected_send(state.stream0.window),
        ",\"stream0_debt\":", projected_debt(state.stream0.window),
        ",\"stream1_send\":", projected_send(state.stream1.window),
        ",\"stream1_debt\":", projected_debt(state.stream1.window),
        ",\"offer_open\":", !silly::h2_offer_empty(state.offer),
        ",\"offer_bytes\":", state.offer.length,
        ",\"offer_sent\":", state.offer.sent,
        ",\"payload_sent\":", state.offer.payload_sent,
        ",\"last_selected\":", state.selected,
        ",\"last_accepted\":", state.accepted,
        "}}"
    );
}

fn append_event(state: TraceState&, label: u8[:], action: u8[:]) {
    format(state.output, label, "\t", action, "\t", snapshot(state), "\n");
}

fn trace_offer(state: TraceState&, label: u8[:], stream: i64, pending: i64) {
    var payload: u8[16384] = [0; 16384];
    let credit = if stream == 0 {
        silly::h2_data_credit(state.connection, state.stream0.window, pending, 16384)
    } else {
        silly::h2_data_credit(state.connection, state.stream1.window, pending, 16384)
    };
    state.selected = credit;
    state.accepted = false;
    if credit > 0 {
        if stream == 0 {
            state.accepted = silly::h2_offer_data(
                state.offer,
                state.connection,
                state.stream0,
                payload[..credit],
                false
            );
        } else {
            state.accepted = silly::h2_offer_data(
                state.offer,
                state.connection,
                state.stream1,
                payload[..credit],
                false
            );
        }
    }
    let action = str("{\"name\":\"offer\",\"args\":[", stream, ",", pending, ",16384]}");
    append_event(state, label, action);
}

fn trace_progress(state: TraceState&, label: u8[:], count: i64) {
    let payload_progress = silly::h2_offer_progress(state.offer, count);
    assert(payload_progress >= 0);
    let action = str("{\"name\":\"progress\",\"args\":[", count, "]}");
    append_event(state, label, action);
}

fn trace() -> u8[>..] {
    var state = TraceState {
    };
    state.connection.send = 5;
    state.stream0.window.send = 8;
    state.stream1.window.send = 8;
    append_event(state, "init", "[]");

    assert(silly::h2_window_rebase(state.stream0.window, state.initial_size, 2));
    assert(silly::h2_window_rebase(state.stream1.window, state.initial_size, 2));
    state.initial_size = 2;
    state.accepted = true;
    state.selected = 0;
    append_event(state, "rebase-small", "{\"name\":\"rebase\",\"args\":[0,8,2]}");
    trace_offer(state, "first-offer", 0, 5);
    trace_progress(state, "header-progress", 7);
    state.accepted = silly::h2_offer_data(state.offer, state.connection, state.stream0, "x", false);
    append_event(state, "retry-pending", "{\"name\":\"retry\",\"args\":[0,1]}");
    trace_progress(state, "body-progress", 4);

    assert(silly::h2_window_rebase(state.stream0.window, state.initial_size, 0));
    assert(silly::h2_window_rebase(state.stream1.window, state.initial_size, 0));
    state.initial_size = 0;
    state.accepted = true;
    state.selected = 0;
    append_event(state, "negative-setting-delta", "{\"name\":\"rebase\",\"args\":[0,2,0]}");
    state.accepted = silly::h2_window_update(state.stream0.window, 1);
    state.selected = 0;
    append_event(state, "stream-credit-one", "{\"name\":\"update\",\"args\":[1,1]}");
    state.accepted = silly::h2_window_update(state.stream0.window, 1);
    append_event(state, "stream-credit-two", "{\"name\":\"update\",\"args\":[1,1]}");
    assert(silly::h2_window_rebase(state.stream0.window, state.initial_size, 8));
    assert(silly::h2_window_rebase(state.stream1.window, state.initial_size, 8));
    state.initial_size = 8;
    state.accepted = true;
    state.selected = 0;
    append_event(state, "restore-setting", "{\"name\":\"rebase\",\"args\":[0,0,8]}");

    trace_offer(state, "stream-one-first", 1, 10);
    trace_progress(state, "stream-one-progress", state.offer.length);
    trace_offer(state, "aggregate-block", 1, 1);
    state.accepted = silly::h2_window_update(state.connection, 2);
    state.selected = 0;
    append_event(state, "connection-credit", "{\"name\":\"update\",\"args\":[0,2]}");
    trace_offer(state, "aggregate-resume", 1, 2);
    trace_progress(state, "aggregate-progress", state.offer.length);
    return copy(state.output);
}

fn receive_snapshot(window: silly::H2Window&, sibling: silly::H2Window&, target: i64, retained: i64) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":{\"available\":", max(0, window.receive),
        ",\"debt\":", max(0, -window.receive), ",\"sibling\":", sibling.receive,
        ",\"pending\":", window.grant_pending, ",\"offered\":", window.grant_offered,
        ",\"target\":", target, ",\"retained\":", retained, "}}");
}

fn receive_trace() -> u8[>..] {
    var window = silly::H2Window { receive: 4, .. };
    var sibling = silly::H2Window { receive: 4, .. };
    var output: u8[>..] = [];
    var retained = 0;
    var target = 4;
    format(output, "init\t[]\t", receive_snapshot(window, sibling, target, retained), "\n");
    assert(silly::h2_receive_stream_data(window, 3));
    retained = 2;
    silly::h2_receive_target(window, target, retained);
    format(output, "receive\t{\"name\":\"receive\",\"args\":[3,2]}\t", receive_snapshot(window, sibling, target, retained), "\n");
    let amount = silly::h2_receive_offer(window);
    format(output, "offer\t{\"name\":\"receive_offer\",\"args\":[]}\t", receive_snapshot(window, sibling, target, retained), "\n");
    retained -= 1;
    silly::h2_receive_target(window, target, retained);
    format(output, "consume\t{\"name\":\"consume\",\"args\":[1]}\t", receive_snapshot(window, sibling, target, retained), "\n");
    assert(silly::h2_receive_commit(window, amount));
    format(output, "commit\t{\"name\":\"commit\",\"args\":[]}\t", receive_snapshot(window, sibling, target, retained), "\n");
    assert(!silly::h2_receive_commit(window, amount));

    window = silly::H2Window { receive: 4, .. };
    retained = 0;
    format(output, "init\t[]\t", receive_snapshot(window, sibling, target, retained), "\n");
    assert(silly::h2_receive_stream_data(window, 3));
    retained = 3;
    silly::h2_receive_target(window, target, retained);
    format(output, "grace\t{\"name\":\"receive\",\"args\":[3,3]}\t", receive_snapshot(window, sibling, target, retained), "\n");
    target = 2;
    silly::h2_receive_rebase(window, 4, target);
    silly::h2_receive_target(window, target, retained);
    format(output, "reduced\t{\"name\":\"receive_reduce\",\"args\":[2]}\t", receive_snapshot(window, sibling, target, retained), "\n");
    retained -= 1;
    silly::h2_receive_target(window, target, retained);
    format(output, "grace-consume\t{\"name\":\"consume\",\"args\":[1]}\t", receive_snapshot(window, sibling, target, retained), "\n");
    let grant = silly::h2_receive_offer(window);
    var offer = silly::H2WriteOffer {};
    assert(silly::h2_offer_start(offer, 8, 0, 1, silly::h2_u32(grant)));
    format(output, "grace-offer\t{\"name\":\"receive_offer\",\"args\":[]}\t", receive_snapshot(window, sibling, target, retained), "\n");
    assert(silly::h2_offer_progress(offer, 5) == 0);
    format(output, "grace-retry\t{\"name\":\"receive_retry\",\"args\":[]}\t", receive_snapshot(window, sibling, target, retained), "\n");
    assert(silly::h2_offer_progress(offer, 8) == 0);
    assert(silly::h2_offer_empty(offer));
    assert(silly::h2_receive_commit(window, grant));
    format(output, "grace-commit\t{\"name\":\"commit\",\"args\":[]}\t", receive_snapshot(window, sibling, target, retained), "\n");
    retained = 0;
    silly::h2_receive_target(window, target, retained);
    format(output, "discard\t{\"name\":\"consume\",\"args\":[2]}\t", receive_snapshot(window, sibling, target, retained), "\n");
    let refill = silly::h2_receive_offer(window);
    format(output, "refill\t{\"name\":\"receive_offer\",\"args\":[]}\t", receive_snapshot(window, sibling, target, retained), "\n");
    assert(silly::h2_receive_commit(window, refill));
    format(output, "final-refill\t{\"name\":\"commit\",\"args\":[]}\t", receive_snapshot(window, sibling, target, retained), "\n");
    return output;
}

struct IngressState {
    storage: silly::ServerStorage&,
    first: silly::H2StreamKey,
    second: silly::H2StreamKey,
    output: u8[>..] = [],
}

fn ingress_snapshot(state: IngressState&) -> u8[>..] {
    let owner .= state.storage.http2;
    let session .= owner.connections[0];
    let first_live = silly::h2_stream_current(owner.streams, state.first);
    let second_live = silly::h2_stream_current(owner.streams, state.second);
    let first_window = if first_live {
        owner.streams.slots[state.first.slot].window
    } else {
        silly::H2Window { receive: 0, .. }
    };
    let second_window = if second_live {
        owner.streams.slots[state.second.slot].window
    } else {
        silly::H2Window { receive: 0, .. }
    };
    let first_request = if first_live {
        owner.requests[state.first.slot].request_count - owner.requests[state.first.slot].input_delivered
    } else {
        0
    };
    let second_request = if second_live {
        owner.requests[state.second.slot].request_count - owner.requests[state.second.slot].input_delivered
    } else {
        0
    };
    return str("{\"status\":\"accepted\",\"state\":{\"connection_available\":", session.window.receive,
        ",\"connection_pending\":", session.window.grant_pending,
        ",\"connection_offered\":", session.window.grant_offered,
        ",\"first_available\":", max(0, first_window.receive),
        ",\"first_debt\":", max(0, -first_window.receive),
        ",\"first_pending\":", first_window.grant_pending,
        ",\"first_offered\":", first_window.grant_offered,
        ",\"first_retained\":", first_request,
        ",\"second_live\":", second_live,
        ",\"second_available\":", max(0, second_window.receive),
        ",\"second_debt\":", max(0, -second_window.receive),
        ",\"second_pending\":", second_window.grant_pending,
        ",\"second_offered\":", second_window.grant_offered,
        ",\"second_retained\":", second_request,
        ",\"initial_ack\":", session.initial_ack,
        "}}");
}

fn append_ingress(state: IngressState&, label: u8[:], action: u8[:]) {
    format(state.output, label, "\t", action, "\t", ingress_snapshot(state), "\n");
}

fn unused_handler(driver: silly::NoState&, ctx: silly::BufferedContext&) {
    assert(false);
}

fn ingress_observe(driver: silly::NoState&, event: silly::ServerEvent) -> silly::HookResult {
    return silly::HookResult.Ok;
}

fn ingress_frame<D>(state: IngressState&, kind: u8, flags: u8, stream_id: i64, payload: u8[:],
    turn: silly::H2Turn&, driver: D&) {
    let owner .= state.storage.http2;
    let session .= owner.connections[0];
    let connection .= state.storage.connections[0];
    silly::h2_handle_frame(owner, session, connection, http2_wire::FrameView {
        header: http2_wire::FrameHeader {
            payload_bytes: payload.len,
            kind: kind,
            flags: flags,
            stream_id: stream_id,
        },
        payload: payload,
    }, turn, driver, unused_handler, silly::default_response_error, ingress_observe);
}

fn commit_ingress_grant(state: IngressState&, label: u8[:], stream_id: i64) {
    let owner .= state.storage.http2;
    let session .= owner.connections[0];
    let amount = if stream_id == 0 {
        silly::h2_receive_offer(session.window)
    } else {
        let key = silly::h2_stream_find(owner.streams, session.streams.slot, session.generation, stream_id);
        assert(key.slot >= 0);
        silly::h2_receive_offer(owner.streams.slots[key.slot].window)
    };
    assert(amount > 0);
    let payload = silly::h2_u32(amount);
    var offer = silly::H2WriteOffer {};
    assert(silly::h2_offer_start(offer, 8, 0, stream_id, payload));
    assert(silly::h2_offer_progress(offer, offer.length) == 0);
    assert(silly::h2_offer_empty(offer));
    silly::h2_commit_control_progress(owner, session, offer);
    append_ingress(state, label, str("{\"name\":\"commit_grant\",\"args\":[", stream_id, ",", amount, "]}"));
}

fn production_receive_trace() -> u8[>..] {
    var connections: silly::H2ConnectionState[1] = [silly::H2ConnectionState {
        generation: 1,
        limits: silly::Http2Limits {
            max_streams: 2,
            input_window_bytes: 4,
            ..
        },
        settings: http2_wire::ConnectionSettings {
            local_settings_outstanding: 1,
            ..
        },
        streams: silly::H2StreamConnection {
            slot: 0,
            generation: 1,
            max_streams: 2,
            ..
        },
        peer_settings: true,
        ..
    }];
    var requests: silly::H2RequestSlot[2] = [silly::H2RequestSlot {
        admission: silly::BodyAdmission {
            streamed: true,
            cap: 8,
            ..
        },
        stream_input: true,
        ..
    }; 2];
    var slots: silly::H2StreamSlot[..] = [..2];
    slots.resize(2, silly::H2StreamSlot {
    });
    var stream_owner = silly::H2StreamOwner {};
    silly::h2_stream_owner_init(stream_owner, slots);
    var payload: u8[32] = [0; 32];
    var physical: silly::Connection[1] = [silly::Connection {
        h2_active: true,
        generation: 1,
        slot: 0,
        phase: silly::ConnectionPhase.Reading,
        ..
    }];
    var empty: u8[0] = [];
    var fds: i32[0] = [];
    var hooks = silly::HookState {
    };
    var storage = silly::ServerStorage {
        connections: physical,
        input: empty,
        head: empty,
        body: empty,
        request: empty,
        staging: empty,
        fds: fds,
        interests: fds,
        events: fds,
        hooks: hooks,
        http2: silly::H2OwnerStorage {
            connections: connections,
            requests: requests,
            request_payload: payload,
            streams: copy(stream_owner),
            ..
        },
        ..
    };
    let owner .= storage.http2;
    let session .= owner.connections[0];
    let first = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 1);
    let second = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 3);
    assert(first.slot == 0 && second.slot == 1);
    silly::h2_track_open(session, first);
    silly::h2_track_open(session, second);
    owner.requests[first.slot].admission = silly::BodyAdmission {
        streamed: true,
        cap: 8,
        ..
    };
    owner.requests[first.slot].stream_input = true;
    owner.requests[second.slot].admission = silly::BodyAdmission {
        streamed: true,
        cap: 8,
        ..
    };
    owner.requests[second.slot].stream_input = true;
    var state = IngressState {
        storage: storage,
        first: first,
        second: second,
        ..
    };
    var turn = silly::H2Turn {
        options: silly::ServerOptions {
            ..
        },
        hooks: state.storage.hooks,
        ..
    };
    var driver = silly::NoState {};
    append_ingress(state, "init", "[]");
    let preack: u8[6] = ['p', 'r', 'e', 'a', 'c', 'k'];
    ingress_frame(state, 0, 0, 1, preack, turn, driver);
    append_ingress(state, "preack-data", "{\"name\":\"preack_data\",\"args\":[0,6,6]}");
    ingress_frame(state, 4, 1, 0, "", turn, driver);
    append_ingress(state, "settings-ack", "{\"name\":\"settings_ack\",\"args\":[]}");
    owner.requests[first.slot].input_delivered = 6;
    silly::h2_update_stream_credit(session, owner.streams.slots[first.slot], owner.requests[first.slot]);
    append_ingress(state, "consume-preack", "{\"name\":\"consume_ingress\",\"args\":[0,6]}");
    commit_ingress_grant(state, "connection-commit-preack", 0);
    commit_ingress_grant(state, "first-commit-preack", 1);

    let padded: u8[4] = [1, 'a', 'b', 0];
    ingress_frame(state, 0, 8, 1, padded, turn, driver);
    append_ingress(state, "padded-data", "{\"name\":\"padded_data\",\"args\":[0,4,2]}");
    owner.requests[first.slot].input_delivered += 1;
    silly::h2_update_stream_credit(session, owner.streams.slots[first.slot], owner.requests[first.slot]);
    append_ingress(state, "consume-padded", "{\"name\":\"consume_ingress\",\"args\":[0,1]}");
    commit_ingress_grant(state, "connection-commit-padded", 0);
    commit_ingress_grant(state, "first-stream-commit-padded", 1);

    owner.requests[second.slot].discard_body = true;
    let normal: u8[2] = ['x', 'y'];
    ingress_frame(state, 0, 0, 3, normal, turn, driver);
    append_ingress(state, "normal-discard-data", "{\"name\":\"normal_data\",\"args\":[1,2,2,1]}");
    let reset: u8[4] = [0, 0, 0, 8];
    ingress_frame(state, 3, 0, 3, reset, turn, driver);
    append_ingress(state, "normal-reset", "{\"name\":\"reset\",\"args\":[1,3]}");
    commit_ingress_grant(state, "connection-commit-discard", 0);
    return copy(state.output);
}
