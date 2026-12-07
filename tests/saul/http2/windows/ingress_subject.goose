namespace http2_windows_subject;

import silly from "../../../../";

import std;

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
        silly::H2Window {
            receive: 0,
            ..
        }
    };
    let second_window = if second_live {
        owner.streams.slots[state.second.slot].window
    } else {
        silly::H2Window {
            receive: 0,
            ..
        }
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

fn ingress_frame(state: IngressState&, kind: u8, flags: u8, stream_id: i64, payload: u8[:],
    turn: silly::H2Turn&) {
    let owner .= state.storage.http2;
    let session .= owner.connections[0];
    let connection .= state.storage.connections[0];
    var driver = silly::NoState {
    };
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
    var offer = silly::H2WriteOffer {
    };
    assert(silly::h2_offer_start(offer, 8, 0, stream_id, payload));
    assert(silly::h2_offer_progress(offer, offer.length) == 0);
    assert(silly::h2_offer_empty(offer));
    silly::h2_commit_control_progress(owner, session, offer, 0);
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
    var stream_owner = silly::H2StreamOwner {
    };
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
    return production_receive_trace_run(storage);
}

fn production_receive_trace_run(storage: silly::ServerStorage&) -> u8[>..] {
    let owner .= storage.http2;
    let session .= owner.connections[0];
    let first = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 1);
    let second = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 3);
    assert(first.slot == 0);
    assert(second.slot == 1);
    silly::h2_track_open(session, first);
    silly::h2_track_open(session, second);
    for key in[first, second] {
        owner.requests[key.slot].admission = silly::BodyAdmission {
            streamed: true,
            cap: 8,
            ..
        };
        owner.requests[key.slot].stream_input = true;
    }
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
    append_ingress(state, "init", "[]");
    let preack: u8[6] = ['p', 'r', 'e', 'a', 'c', 'k'];
    ingress_frame(state, 0, 0, 1, preack, turn);
    append_ingress(state, "preack-data", "{\"name\":\"preack_data\",\"args\":[0,6,6]}");
    ingress_frame(state, 4, 1, 0, "", turn);
    append_ingress(state, "settings-ack", "{\"name\":\"settings_ack\",\"args\":[]}");
    owner.requests[first.slot].input_delivered = 6;
    silly::h2_update_stream_credit(session, owner.streams.slots[first.slot], owner.requests[first.slot]);
    append_ingress(state, "consume-preack", "{\"name\":\"consume_ingress\",\"args\":[0,6]}");
    commit_ingress_grant(state, "connection-commit-preack", 0);
    commit_ingress_grant(state, "first-commit-preack", 1);

    let padded: u8[4] = [1, 'a', 'b', 0];
    ingress_frame(state, 0, 8, 1, padded, turn);
    append_ingress(state, "padded-data", "{\"name\":\"padded_data\",\"args\":[0,4,2]}");
    owner.requests[first.slot].input_delivered += 1;
    silly::h2_update_stream_credit(session, owner.streams.slots[first.slot], owner.requests[first.slot]);
    append_ingress(state, "consume-padded", "{\"name\":\"consume_ingress\",\"args\":[0,1]}");
    commit_ingress_grant(state, "connection-commit-padded", 0);
    commit_ingress_grant(state, "first-stream-commit-padded", 1);

    owner.requests[second.slot].discard_body = true;
    let normal: u8[2] = ['x', 'y'];
    ingress_frame(state, 0, 0, 3, normal, turn);
    append_ingress(state, "normal-discard-data", "{\"name\":\"normal_data\",\"args\":[1,2,2,1]}");
    let reset: u8[4] = [0, 0, 0, 8];
    ingress_frame(state, 3, 0, 3, reset, turn);
    append_ingress(state, "normal-reset", "{\"name\":\"reset\",\"args\":[1,3]}");
    commit_ingress_grant(state, "connection-commit-discard", 0);
    return copy(state.output);
}
