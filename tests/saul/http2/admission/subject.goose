namespace http2_admission_subject;

import hpack from "../../../../src/http2/hpack";
import silly from "../../../../";

import std;

fn snapshot(session: silly::H2ConnectionState&, requests: silly::H2RequestSlot[:], accepted: bool) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":{\"running\":", session.running_requests,
        ",\"streaming\":", session.streaming_requests,
        ",\"lease0\":", requests[0].running_permit,
        ",\"lease1\":", requests[1].running_permit,
        ",\"accepted\":", accepted, "}}");
}

fn trace() -> u8[>..] {
    var session = silly::H2ConnectionState {
    };
    var requests: silly::H2RequestSlot[2] = [silly::H2RequestSlot {
        }; 2];
    var output: u8[>..] = [];
    let init = snapshot(session, requests, false);
    format(output, "init\t[]\t", init, "\n");
    let first = silly::h2_acquire_permits(session, requests[0], true);
    format(output, "first\t{\"name\":\"acquire\",\"args\":[0,true]}\t", snapshot(session, requests, first), "\n");
    let second = silly::h2_acquire_permits(session, requests[1], false);
    format(output, "second\t{\"name\":\"acquire\",\"args\":[1,false]}\t", snapshot(session, requests, second), "\n");
    let duplicate = silly::h2_acquire_permits(session, requests[0], true);
    format(output, "duplicate\t{\"name\":\"acquire\",\"args\":[0,true]}\t",
        snapshot(session, requests, duplicate), "\n");
    silly::h2_release_permits(session, requests[0]);
    format(output, "release\t{\"name\":\"release\",\"args\":[0]}\t", snapshot(session, requests, true), "\n");
    silly::h2_release_permits(session, requests[0]);
    format(output, "duplicate-release\t{\"name\":\"release\",\"args\":[0]}\t", snapshot(session, requests, true), "\n");
    silly::h2_release_permits(session, requests[1]);
    format(output, "done\t{\"name\":\"release\",\"args\":[1]}\t", snapshot(session, requests, true), "\n");
    return output;
}

fn owner_snapshot(owner: silly::H2StreamOwner&, first: silly::H2StreamConnection&, second: silly::H2StreamConnection&,
    accepted: bool) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":{\"owner_active\":", owner.active,
        ",\"first_active\":", first.active, ",\"second_active\":", second.active,
        ",\"accepted\":", accepted, "}}");
}

fn owner_trace() -> u8[>..] {
    var owner = silly::H2StreamOwner {
    };
    var slots: silly::H2StreamSlot[2] = [silly::H2StreamSlot {
        }; 2];
    silly::h2_stream_owner_init(owner, slots);
    var first = silly::H2StreamConnection {
        max_streams: 2,
        ..
    };
    var second = silly::H2StreamConnection {
        max_streams: 1,
        ..
    };
    var output: u8[>..] = [];
    format(output, "init\t[]\t", owner_snapshot(owner, first, second, false), "\n");
    let key0 = silly::h2_stream_open(owner, first, 0, 1, 1);
    format(output, "lease0\t{\"name\":\"open_owner\",\"args\":[0]}\t",
        owner_snapshot(owner, first, second, key0.slot >= 0), "\n");
    let key1 = silly::h2_stream_open(owner, first, 0, 1, 3);
    format(output, "lease1\t{\"name\":\"open_owner\",\"args\":[0]}\t",
        owner_snapshot(owner, first, second, key1.slot >= 0), "\n");
    let refused = silly::h2_stream_open(owner, second, 1, 1, 1);
    format(output, "refused\t{\"name\":\"open_owner\",\"args\":[1]}\t",
        owner_snapshot(owner, first, second, refused.slot >= 0), "\n");
    let released = silly::h2_stream_release(owner, first, key0);
    format(output, "released\t{\"name\":\"release_owner\",\"args\":[0]}\t",
        owner_snapshot(owner, first, second, released), "\n");
    let key2 = silly::h2_stream_open(owner, second, 1, 1, 3);
    format(output, "other\t{\"name\":\"open_owner\",\"args\":[1]}\t",
        owner_snapshot(owner, first, second, key2.slot >= 0), "\n");
    assert(!silly::h2_stream_release(owner, first, key0));
    let remaining = silly::h2_stream_release(owner, first, key1);
    format(output, "released1\t{\"name\":\"release_owner\",\"args\":[0]}\t",
        owner_snapshot(owner, first, second, remaining), "\n");
    let capped = silly::h2_stream_open(owner, second, 1, 1, 5);
    format(output, "capped\t{\"name\":\"open_owner\",\"args\":[1]}\t",
        owner_snapshot(owner, first, second, capped.slot >= 0), "\n");
    let done = silly::h2_stream_release(owner, second, key2);
    format(output, "end\t{\"name\":\"release_owner\",\"args\":[1]}\t",
        owner_snapshot(owner, first, second, done), "\n");
    return output;
}

fn pending_snapshot(owner: silly::H2OwnerStorage&, session: silly::H2ConnectionState&, waiting: silly::H2StreamKey,
    regular: silly::H2StreamKey) -> u8[>..] {
    let selected = silly::h2_next_pending(owner, session);
    let code = if selected.slot == waiting.slot {
        1
    } else if selected.slot == regular.slot {
        2
    } else {
        0
    };
    return str("{\"status\":\"accepted\",\"state\":{\"running\":", session.running_requests,
        ",\"streaming\":", session.streaming_requests,
        ",\"pending_stream\":", owner.requests[waiting.slot].pending,
        ",\"pending_regular\":", owner.requests[regular.slot].pending,
        ",\"selected\":", code, ",\"retained\":", owner.requests[waiting.slot].request_count,
        ",\"input_reserved\":", silly::h2_request_payload(owner, waiting.slot).len,
        ",\"output_reserved\":", silly::h2_response_payload(owner, regular.slot).len,
        ",\"queued_output\":", owner.requests[regular.slot].response_count - owner.requests[regular.slot].response_sent,
        "}}");
}

fn pending_trace() -> u8[>..] {
    var requests: silly::H2RequestSlot[3] = [silly::H2RequestSlot {
        }; 3];
    var body_bytes: u8[24] = [0; 24];
    var response_bytes: u8[48] = [0; 48];
    var owner = silly::H2OwnerStorage {
        requests: requests,
        request_payload: body_bytes,
        response_payload: response_bytes,
        ..
    };
    var slots: silly::H2StreamSlot[3] = [silly::H2StreamSlot {
        }; 3];
    silly::h2_stream_owner_init(owner.streams, slots);
    var session = silly::H2ConnectionState {
        limits: silly::Http2Limits {
            max_streams: 3,
            ..
        },
        streams: silly::H2StreamConnection {
            max_streams: 3,
            ..
        },
        ..
    };
    let first = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 1);
    let waiting = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 3);
    let regular = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 5);
    assert(first.slot >= 0);
    assert(waiting.slot >= 0);
    assert(regular.slot >= 0);
    assert(silly::h2_acquire_permits(session, owner.requests[first.slot], true));
    var output: u8[>..] = [];
    format(output, "init\t[]\t", pending_snapshot(owner, session, waiting, regular), "\n");
    assert(!silly::h2_acquire_permits(session, owner.requests[waiting.slot], true));
    silly::h2_enqueue_pending(session, owner.requests[waiting.slot], waiting, true);
    let body = silly::h2_request_payload(owner, waiting.slot);
    assert(silly::h2_stage_received_data(owner, owner.requests[waiting.slot],
        owner.streams.slots[waiting.slot], session, silly::H2StageDataChunk {
        body: body,
        data: "ab",
        payload_bytes: 2,
    }));
    format(output, "queue-stream\t{\"name\":\"queue_stream\",\"args\":[]}\t",
        pending_snapshot(owner, session, waiting, regular), "\n");
    silly::h2_enqueue_pending(session, owner.requests[regular.slot], regular, false);
    format(output, "queue-regular\t{\"name\":\"queue_regular\",\"args\":[]}\t",
        pending_snapshot(owner, session, waiting, regular), "\n");
    assert(silly::h2_acquire_permits(session, owner.requests[regular.slot], false));
    silly::h2_dequeue_pending(session, owner.requests[regular.slot], regular);
    stage_fixture_response(owner, session, regular);
    format(output, "run-regular\t{\"name\":\"run_regular\",\"args\":[]}\t",
        pending_snapshot(owner, session, waiting, regular), "\n");
    silly::h2_release_streaming_permit(session, owner.requests[first.slot]);
    format(output, "finish-input\t{\"name\":\"finish_input\",\"args\":[]}\t",
        pending_snapshot(owner, session, waiting, regular), "\n");
    let target = silly::h2_response_payload(owner, regular.slot);
    assert(target[..2] == "ok");
    assert(silly::h2_offer_data(session.offer, session.window, owner.streams.slots[regular.slot], target[..2], true));
    owner.requests[regular.slot].response_sent += silly::h2_offer_progress(session.offer, 11);
    assert(silly::h2_offer_empty(session.offer));
    silly::h2_release_permits(session, owner.requests[regular.slot]);
    format(output, "finish-regular\t{\"name\":\"finish_regular\",\"args\":[]}\t",
        pending_snapshot(owner, session, waiting, regular), "\n");
    assert(silly::h2_acquire_permits(session, owner.requests[waiting.slot], true));
    silly::h2_dequeue_pending(session, owner.requests[waiting.slot], waiting);
    format(output, "run-stream\t{\"name\":\"run_stream\",\"args\":[]}\t",
        pending_snapshot(owner, session, waiting, regular), "\n");
    assert(body[..2] == "ab");
    return output;
}

fn stage_fixture_response(owner: silly::H2OwnerStorage&, session: silly::H2ConnectionState&,
    regular: silly::H2StreamKey) {
    var fields: silly::HeaderField[>..] = [];
    var headers: u8[>..] = [];
    var bytes: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: headers,
        output: bytes,
    };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::append_body(response, "ok") == silly::ResponseError.None);
    assert(silly::prepare_response(response) == silly::ResponseError.None);
    assert(silly::h2_stage_buffered_response(owner, session, regular, response, "GET"));
}

fn add_fixture_header(headers: hpack::HpackFields&, name: u8[:], value: u8[:]) {
    let name_offset = headers.bytes.len;
    headers.bytes.append(name);
    let value_offset = headers.bytes.len;
    headers.bytes.append(value);
    headers.fields.push(hpack::HpackField {
            name_offset: name_offset,
            name_length: name.len,
            value_offset: value_offset,
            value_length: value.len,
        });
}

fn prepare_fixture_request(request: silly::H2RequestSlot&) {
    var headers = hpack::HpackFields {
    };
    add_fixture_header(headers, ":method", "GET");
    add_fixture_header(headers, ":scheme", "https");
    add_fixture_header(headers, ":path", "/");
    add_fixture_header(headers, ":authority", "example.test");
    request = silly::H2RequestSlot {
        headers: headers,
        admission: silly::BodyAdmission {
            cap: 8,
        },
        head_valid: true,
        ..
    };
    request.completion.selection = silly::CompletionSelection.Matched;
    request.completion.route_id = 1;
}

fn fixture_handler(driver: silly::NoState&, ctx: silly::BufferedContext&) {
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, "ok") == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

struct AdmissionTrace {
    owner: silly::H2OwnerStorage&,
    first: silly::H2ConnectionState&,
    second: silly::H2ConnectionState&,
    first_turn: silly::H2Turn&,
    second_turn: silly::H2Turn&,
    first_active: silly::H2StreamKey,
    first_pending: silly::H2StreamKey,
    second_active: silly::H2StreamKey,
}

fn production_snapshot(state: AdmissionTrace&, reused: silly::H2StreamKey, stale_safe: bool) -> u8[>..] {
    let owner .= state.owner;
    let first .= state.first;
    let second .= state.second;
    let pending = state.first_pending;
    let output = silly::h2_response_payload(owner, pending.slot);
    return str("{\"status\":\"accepted\",\"state\":{\"owner_active\":", owner.streams.active,
        ",\"first_open\":", first.streams.active, ",\"second_open\":", second.streams.active,
        ",\"first_running\":", first.running_requests, ",\"second_running\":", second.running_requests,
        ",\"pending\":", owner.requests[pending.slot].pending,
        ",\"retained\":", owner.requests[pending.slot].request_count,
        ",\"dispatches\":", state.first_turn.dispatched + state.second_turn.dispatched,
        ",\"pending_callback\":", owner.requests[pending.slot].completion.handler_ran,
        ",\"pending_dispatched\":", owner.requests[pending.slot].stream_dispatched,
        ",\"pending_response_bytes\":", owner.requests[pending.slot].response_count,
        ",\"pending_output_reserved\":", output.len,
        ",\"reused_generation\":", reused.slot_generation,
        ",\"stale_safe\":", stale_safe, "}}");
}

fn fixture_connection(slot: i64, permits: i64) -> silly::H2ConnectionState {
    return silly::H2ConnectionState {
        limits: silly::Http2Limits {
            max_streams: 2,
            max_running_requests: permits,
            max_streaming_requests: permits,
            ..
        },
        streams: silly::H2StreamConnection {
            slot: slot,
            generation: 1,
            max_streams: 2,
            ..
        },
        ..
    };
}

fn production_trace() -> u8[>..] {
    var requests: silly::H2RequestSlot[3] = [silly::H2RequestSlot {
        }; 3];
    var request_bytes: u8[24] = [0; 24];
    var response_bytes: u8[48] = [0; 48];
    var owner = silly::H2OwnerStorage {
        requests: requests,
        request_payload: request_bytes,
        response_payload: response_bytes,
        ..
    };
    var owner_slots: silly::H2StreamSlot[3] = [silly::H2StreamSlot {
        }; 3];
    silly::h2_stream_owner_init(owner.streams, owner_slots);
    var first = fixture_connection(0, 1);
    var second = fixture_connection(1, 2);
    let first_active = silly::h2_stream_open(owner.streams, first.streams, 0, 1, 1);
    let first_pending = silly::h2_stream_open(owner.streams, first.streams, 0, 1, 3);
    let second_active = silly::h2_stream_open(owner.streams, second.streams, 1, 1, 1);
    assert(first_active.slot >= 0);
    assert(first_pending.slot >= 0);
    assert(second_active.slot >= 0);
    silly::h2_track_open(first, first_active);
    silly::h2_track_open(first, first_pending);
    silly::h2_track_open(second, second_active);
    prepare_fixture_request(owner.requests[first_active.slot]);
    prepare_fixture_request(owner.requests[first_pending.slot]);
    prepare_fixture_request(owner.requests[second_active.slot]);

    var hooks = silly::HookState {
    };
    var options = silly::ServerOptions {
        limits: silly::Limits {
            output_bytes_max: 32,
            ..
        },
        dispatches_per_turn: 8,
        ..
    };
    var first_turn = silly::H2Turn {
        options: options,
        hooks: hooks,
        ..
    };
    var second_turn = silly::H2Turn {
        options: options,
        hooks: hooks,
        ..
    };
    var state = AdmissionTrace {
        owner: owner,
        first: first,
        second: second,
        first_turn: first_turn,
        second_turn: second_turn,
        first_active: first_active,
        first_pending: first_pending,
        second_active: second_active,
    };
    return production_trace_run(state, hooks);
}

fn production_trace_run(state: AdmissionTrace&, hooks: silly::HookState&) -> u8[>..] {
    let owner .= state.owner;
    let first .= state.first;
    let second .= state.second;
    let first_turn .= state.first_turn;
    let second_turn .= state.second_turn;
    let first_active = state.first_active;
    let first_pending = state.first_pending;
    let second_active = state.second_active;
    var driver = silly::NoState {
    };
    var output: u8[>..] = [];
    format(output, "init\t[]\t", production_snapshot(state,
        silly::H2StreamKey {
        }, false), "\n");

    assert(silly::h2_dispatch_request(owner, first, first_active, first_turn, driver, false,
        fixture_handler, silly::default_response_error, silly::no_server_observer));
    format(output, "dispatch-first\t{\"name\":\"dispatch_first\",\"args\":[]}\t",
        production_snapshot(state, silly::H2StreamKey {
        }, false), "\n");

    let pending_body = silly::h2_request_payload(owner, first_pending.slot);
    assert(silly::h2_stage_received_data(owner, owner.requests[first_pending.slot],
        owner.streams.slots[first_pending.slot], first, silly::H2StageDataChunk {
        body: pending_body,
        data: "ab",
        payload_bytes: 2,
    }));
    assert(pending_body[..2] == "ab");
    assert(silly::h2_dispatch_request(owner, first, first_pending, first_turn, driver, false,
        fixture_handler, silly::default_response_error, silly::no_server_observer));
    format(output, "queue-pending\t{\"name\":\"queue_pending\",\"args\":[]}\t",
        production_snapshot(state, silly::H2StreamKey {
        }, false), "\n");

    assert(silly::h2_dispatch_request(owner, second, second_active, second_turn, driver, false,
        fixture_handler, silly::default_response_error, silly::no_server_observer));
    format(output, "dispatch-other\t{\"name\":\"dispatch_other_connection\",\"args\":[]}\t",
        production_snapshot(state, silly::H2StreamKey {
        }, false), "\n");

    silly::h2_complete_request(owner, first, first_active, driver, hooks,
        silly::TransferOutcome.Delivered, silly::no_server_observer);
    format(output, "complete-first\t{\"name\":\"complete_first\",\"args\":[]}\t",
        production_snapshot(state, silly::H2StreamKey {
        }, false), "\n");

    production_trace_reuse(state, hooks, driver, output);
    return output;
}

fn production_trace_reuse(state: AdmissionTrace&, hooks: silly::HookState&, driver: silly::NoState&, output: u8[>..]&) {
    let owner .= state.owner;
    let first .= state.first;
    let second .= state.second;
    let first_turn .= state.first_turn;
    let second_turn .= state.second_turn;
    let first_active = state.first_active;
    let reused = silly::h2_stream_open(owner.streams, second.streams, 1, 1, 3);
    assert(reused.slot == first_active.slot);
    assert(reused.slot_generation > first_active.slot_generation);
    silly::h2_track_open(second, reused);
    prepare_fixture_request(owner.requests[reused.slot]);
    silly::h2_complete_request(owner, first, first_active, driver, hooks,
        silly::TransferOutcome.Cancelled, silly::no_server_observer);
    let stale_safe = !silly::h2_stream_current(owner.streams, first_active)
        && silly::h2_stream_current(owner.streams, reused)
        && !owner.requests[reused.slot].cancelled;
    assert(stale_safe);
    format(output, "reuse-other\t{\"name\":\"reuse_other_connection\",\"args\":[]}\t",
        production_snapshot(state, reused, stale_safe), "\n");

    assert(silly::h2_dispatch_request(owner, second, reused, second_turn, driver, false,
        fixture_handler, silly::default_response_error, silly::no_server_observer));
    format(output, "dispatch-reused\t{\"name\":\"dispatch_reused\",\"args\":[]}\t",
        production_snapshot(state, reused, stale_safe), "\n");

    silly::h2_dispatch_pending(owner, first, first_turn, driver,
        fixture_handler, silly::default_response_error, silly::no_server_observer);
    format(output, "dispatch-pending\t{\"name\":\"dispatch_pending\",\"args\":[]}\t",
        production_snapshot(state, reused, stale_safe), "\n");
    silly::h2_dispatch_pending(owner, first, first_turn, driver,
        fixture_handler, silly::default_response_error, silly::no_server_observer);
    format(output, "repeat-pending\t{\"name\":\"dispatch_pending_again\",\"args\":[]}\t",
        production_snapshot(state, reused, stale_safe), "\n");
}
