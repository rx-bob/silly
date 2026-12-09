namespace http2_streams_subject;

import silly from "../../../../";

import std;

struct TraceState {
    storage: silly::ServerStorage&,
    completion_count: i64 = 0,
    last_opened: bool = false,
    last_released: bool = false,
    last_slot: i64 = 2,
    last_slot_generation: u64 = 0,
    first_key: silly::H2StreamKey = silly::H2StreamKey {
    },
    second_key: silly::H2StreamKey = silly::H2StreamKey {
    },
    reused_key: silly::H2StreamKey = silly::H2StreamKey {
    },
    last_key: silly::H2StreamKey = silly::H2StreamKey {
    },
    output: u8[>..] = [],
}

fn phase_code(phase: silly::H2StreamPhase) -> i64 {
    match phase {
        Free => {
            return 0;
        },
        Open => {
            return 1;
        },
        HalfClosedRemote => {
            return 2;
        },
        HalfClosedLocal => {
            return 3;
        },
    }
}

fn snapshot(state: TraceState&) -> u8[>..] {
    let owner .= state.storage.http2.streams;
    let connection .= state.storage.http2.connections[0].streams;
    let slot0 .= owner.slots[0];
    let slot1 .= owner.slots[1];
    assert(owner.active == connection.active);
    return str(
        "{\"status\":\"accepted\",\"state\":{\"connection_slot\":0,\"connection_generation\":",
        connection.generation,
        ",\"highest_stream_id\":", connection.highest,
        ",\"owner_active\":", owner.active,
        ",\"completion_count\":", state.completion_count,
        ",\"slot0_generation\":", slot0.key.slot_generation,
        ",\"slot0_stream_id\":", slot0.key.stream_id,
        ",\"slot0_phase\":", phase_code(slot0.phase),
        ",\"slot1_generation\":", slot1.key.slot_generation,
        ",\"slot1_stream_id\":", slot1.key.stream_id,
        ",\"slot1_phase\":", phase_code(slot1.phase),
        ",\"last_opened\":", state.last_opened,
        ",\"last_released\":", state.last_released,
        ",\"last_slot\":", state.last_slot,
        ",\"last_slot_generation\":", state.last_slot_generation,
        "}}"
    );
}

fn append_event(state: TraceState&, label: u8[:], action: u8[:]) {
    format(state.output, label, "\t", action, "\t", snapshot(state), "\n");
}

fn trace_open(state: TraceState&, label: u8[:], stream_id: i64) {
    let owner .= state.storage.http2;
    let session .= owner.connections[0];
    let key = silly::h2_stream_open(owner.streams, session.streams, 0, 1, stream_id);
    state.last_opened = key.slot >= 0;
    if state.last_opened {
        silly::h2_track_open(session, key);
        owner.requests[key.slot] = silly::H2RequestSlot {
            head_valid: true,
            ..
        };
    }
    state.last_released = false;
    state.last_slot = if state.last_opened {
        key.slot
    } else {
        2
    };
    state.last_slot_generation = if state.last_opened {
        key.slot_generation
    } else {
        0
    };
    if stream_id == 1 {
        state.first_key = key;
    } else if stream_id == 3 {
        state.second_key = key;
    } else if stream_id == 5 {
        state.reused_key = key;
    } else if stream_id == 9 {
        state.last_key = key;
    }
    let action = str("{\"name\":\"open\",\"args\":[0,1,", stream_id, "]}");
    append_event(state, label, action);
}

fn trace_end(state: TraceState&, label: u8[:], key: silly::H2StreamKey, remote: bool) {
    let owner .= state.storage.http2;
    let session .= owner.connections[0];
    var count: i64 = 0;
    var driver = silly::NoState {
    };
    fn observe(unused: silly::NoState&, event: silly::ServerEvent) -> silly::HookResult {
        match event {
            TransferFinished _ => {
                count += 1;
            },
            _ => {
            },
        }
        return silly::HookResult.Ok;
    }
    if silly::h2_stream_current(owner.streams, key) {
        let phase = owner.streams.slots[key.slot].phase;
        if (remote && phase == silly::H2StreamPhase.HalfClosedLocal)
            || (!remote && phase == silly::H2StreamPhase.HalfClosedRemote) {
            silly::h2_complete_request(owner, session, key, driver, state.storage.hooks,
                silly::TransferOutcome.Delivered, observe);
        } else {
            assert(!silly::h2_stream_end(owner.streams, session.streams, key, remote));
        }
    } else {
        assert(!silly::h2_stream_end(owner.streams, session.streams, key, remote));
    }
    state.last_released = count > 0;
    state.completion_count += count;
    state.last_opened = false;
    state.last_slot = key.slot;
    state.last_slot_generation = key.slot_generation;
    let direction = if remote {
        "true"
    } else {
        "false"
    };
    let action = str("{\"name\":\"half_close\",\"args\":[0,1,", key.slot, ",",
        key.slot_generation, ",", key.stream_id, ",", direction, "]}");
    append_event(state, label, action);
}

fn trace_release(state: TraceState&, label: u8[:], key: silly::H2StreamKey) {
    let owner .= state.storage.http2;
    let session .= owner.connections[0];
    var count: i64 = 0;
    var driver = silly::NoState {
    };
    fn observe(unused: silly::NoState&, event: silly::ServerEvent) -> silly::HookResult {
        match event {
            TransferFinished _ => {
                count += 1;
            },
            _ => {
            },
        }
        return silly::HookResult.Ok;
    }
    if label == "late-reused-release" {
        var executor = silly::ExecutorOwner {
            owner: 0,
            ..
        };
        let reply = silly::ExecReply<silly::IoOwner0> {
            key: silly::TransferKey {
                owner: 0,
                slot: key.slot,
                connection_generation: key.connection_generation,
                request_generation: key.slot_generation,
                stream_id: key.stream_id,
            },
            ..
        };
        var empty_entries: silly::RouteEntry<silly::NoState>[>..] = [];
        var empty_segments: silly::RouteSegment[>..] = [];
        var empty_bytes: u8[>..] = [];
        var empty_router = silly::Router<silly::NoState> {
            entries: empty_entries,
            segments: empty_segments,
            bytes: empty_bytes,
            ..
        };
        var empty_plan = silly::prepare(empty_router);
        assert(!silly::apply_h2_executor_reply<silly::IoOwner0, silly::NoState>(state.storage, silly::ServerOptions {
            }, executor, reply, 0, empty_plan,
            silly::default_response_error));
    } else if label == "reset-release" || label == "repeat-release" {
        silly::h2_reset_request(owner, session, key.stream_id, 8, driver, state.storage.hooks, observe);
    } else if label == "teardown-second" {
        silly::h2_cancel_connection(owner, 0, driver, state.storage.hooks, observe);
    } else {
        silly::h2_force_complete_request(owner, session, key, driver, state.storage.hooks,
            silly::TransferOutcome.Cancelled, observe);
    }
    state.last_released = count > 0;
    state.completion_count += count;
    state.last_opened = false;
    state.last_slot = key.slot;
    state.last_slot_generation = key.slot_generation;
    let action = str("{\"name\":\"release\",\"args\":[0,1,", key.slot, ",",
        key.slot_generation, ",", key.stream_id, "]}");
    append_event(state, label, action);
}

fn trace() -> u8[>..] {
    var connections: silly::H2ConnectionState[1] = [silly::H2ConnectionState {
            generation: 1,
            ..
        }];
    var requests: silly::H2RequestSlot[2] = [silly::H2RequestSlot {
        }; 2];
    var stream_slots: silly::H2StreamSlot[..] = [..2];
    stream_slots.resize(2, silly::H2StreamSlot {
        });
    var stream_owner = silly::H2StreamOwner {
    };
    silly::h2_stream_owner_init(stream_owner, stream_slots);
    var physical: silly::Connection[0] = [];
    var bytes: u8[0] = [];
    var poll: i32[0] = [];
    var hooks = silly::HookState {
    };
    var storage = silly::ServerStorage {
        connections: physical,
        input: bytes,
        head: bytes,
        body: bytes,
        request: bytes,
        staging: bytes,
        fds: poll,
        interests: poll,
        events: poll,
        hooks: hooks,
        http2: silly::H2OwnerStorage {
            connections: connections,
            requests: requests,
            streams: copy(stream_owner),
            ..
        },
        ..
    };
    var state = TraceState {
        storage: storage,
        ..
    };
    append_event(state, "init", "[]");
    trace_open(state, "first-open", 1);
    trace_open(state, "second-open", 3);
    trace_end(state, "remote-end", state.second_key, true);
    trace_end(state, "local-end", state.second_key, false);
    trace_open(state, "reused-open", 5);
    trace_open(state, "capacity-refusal", 7);
    trace_release(state, "late-reused-release", state.second_key);
    trace_release(state, "reset-release", state.first_key);
    trace_release(state, "repeat-release", state.first_key);
    trace_open(state, "second-reuse", 9);
    trace_end(state, "late-old-end", state.first_key, true);
    trace_release(state, "teardown-first", state.reused_key);
    trace_release(state, "teardown-second", state.last_key);
    return copy(state.output);
}
