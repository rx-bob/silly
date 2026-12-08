namespace status_subject;

import silly from "../../../..";

import std;

fn drain_two_streams(owner: silly::H2OwnerStorage&, session: silly::H2ConnectionState&,
    turn: silly::H2Turn&) -> silly::H2StreamKey, silly::H2StreamKey {
    let first = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 1);
    let second = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 3);
    assert(first.slot >= 0);
    assert(second.slot >= 0);
    silly::h2_track_open(session, first);
    silly::h2_track_open(session, second);
    owner.requests[first.slot].head_valid = true;
    owner.requests[second.slot].head_valid = true;
    silly::status_timing_begin(turn.hooks.status_source, first.slot, true, first.slot_generation, 1);
    silly::status_timing_begin(turn.hooks.status_source, second.slot, true, second.slot_generation, 3);
    assert(!silly::h2_stream_end(owner.streams, session.streams, first, true));
    assert(!silly::h2_stream_end(owner.streams, session.streams, second, true));
    assert(silly::h2_reserve_dispatch(owner, session, first, turn, true));
    assert(!silly::h2_reserve_dispatch(owner, session, second, turn, false));
    silly::h2_begin_drain(owner, session, turn.now);
    return first, second;
}

fn publish(source: silly::StatusSource&, epoch: i64, sequence: i64) {
    var writer = silly::StatusSource {
        modules: silly::STATUS_ALL,
        owner: 1,
        expected: 2,
        epoch: epoch,
        now: source.now,
        ..
    };
    writer.counters.delivered = sequence;
    writer.frames[1].sequence = sequence - 1;
    exercise_h2(writer, source);
}

fn start(source: silly::StatusSource&, connection: silly::Connection&) {
    silly::reset_connection(connection);
    connection.generation = 1;
    connection.slot = 0;
    connection.completion_pending = true;
    silly::status_timing_begin(source, 0, false, connection.generation, connection.request_generation);
}

fn finish(hooks: silly::HookState&, connection: silly::Connection&, delivered: bool) {
    var driver = silly::NoState {
    };
    silly::finish_transfer(connection, driver, hooks, if delivered {
            silly::TransferOutcome.Delivered
        } else {
            silly::TransferOutcome.Cancelled
        }, silly::no_server_observer);
    let source = hooks.status_source;
    guard source else {
        return;
    }
    sample(source, hooks, source.frames[0].total_rows);
}

fn sample(source: silly::StatusSource&, hooks: silly::HookState&, rows: i64) {
    var connections: silly::Connection[..] = [..33];
    connections.resize(33, silly::Connection {
        });
    for index in rows {
        connections[index].phase = silly::ConnectionPhase.Writing;
        connections[index].generation = 1;
        connections[index].completion_pending = true;
        connections[index].completion.target.append("PRIVATE_TARGET_TOKEN");
        connections[index].completion.audit.request_id.append("PRIVATE_AUDIT_TOKEN");
    }
    var bytes: u8[0] = [];
    var ints: i32[0] = [];
    var storage = silly::ServerStorage {
        connections: connections,
        input: bytes,
        head: bytes,
        body: bytes,
        request: bytes,
        staging: bytes,
        fds: ints,
        interests: ints,
        events: ints,
        hooks: hooks,
        ..
    };
    let settings = silly::ServerOptions {
        connections_max: 33,
        ..
    };
    silly::status_project(source.frames[0], storage, settings, source, source.now);
}

fn view(source: silly::StatusSource&, main: bool, allow_events: bool) -> u8[..512] {
    let path = if main {
        "/status/json?show=main,events,requests,ssl"
    } else {
        "/status/json?show=events,requests,ssl"
    };
    let allowed = silly::STATUS_MAIN | silly::STATUS_REQUESTS | (if allow_events {
            silly::STATUS_EVENTS
        } else {
            0
        });
    let selected, error = silly::status_selected_modules(path, allowed);
    assert(error == 0);
    var out: u8[>..] = [];
    assert(silly::status_json(source, selected, out, 65536));
    var scratch: u8[>..] = [];
    let json = silly::parse_json(out, scratch);
    assert(json.error == silly::JsonError.None);
    let status = silly::json_member(json.value, "main");
    let requests = silly::json_member(json.value, "requests");
    assert(requests.present);
    assert(!silly::json_member(json.value, "ssl").present);
    var rows = silly::json_array(silly::json_member(requests.value, "rows").value);
    var listed: i64 = 0;
    while silly::next_json_element(rows).present {
        listed += 1;
    }
    var missing = silly::json_array(silly::json_member(json.value, "missing").value);
    var stale = silly::json_array(silly::json_member(json.value, "stale").value);
    let missing_peer = silly::next_json_element(missing);
    let stale_peer = silly::next_json_element(stale);
    var observed: u8[..512] = [];
    format(observed, ",\"owners\":", silly::status_value(json.value, "owners_present"),
        ",\"missing_peer\":", missing_peer.present && missing_peer.value.raw == "1",
        ",\"stale_peer\":", stale_peer.present && stale_peer.value.raw == "1",
        ",\"main_visible\":", status.present,
        ",\"events_visible\":", silly::json_member(json.value, "events").present,
        ",\"saturated\":", if status.present {
            silly::status_value(status.value, "h2_at_open_limit")
        } else {
            "0"
        },
        ",\"draining\":", if status.present {
            silly::status_value(status.value, "drain_outstanding")
        } else {
            "0"
        },
        ",\"listed\":", listed, ",\"clipped\":", silly::status_value(requests.value, "omitted_rows"));
    return observed;
}

fn snapshot(source: silly::StatusSource&, connection: silly::Connection&, observed: u8[:]) -> u8[..1024] {
    let local .= source.frames[0];
    let peer .= source.frames[1];
    var shared_json: u8[>..] = [];
    assert(silly::status_json(source, 0, shared_json, 65536));
    var shared_scratch: u8[>..] = [];
    let shared = silly::parse_json(shared_json, shared_scratch);
    assert(shared.error == silly::JsonError.None);
    var samples = silly::json_array(silly::json_member(shared.value, "samples").value);
    let local_sample = silly::next_json_element(samples);
    assert(local_sample.present);
    assert(silly::status_value(local_sample.value, "owner") == "0");
    let peer_sample = silly::next_json_element(samples);
    if peer_sample.present {
        assert(silly::status_value(peer_sample.value, "owner") == "1");
    }
    // Render the observed owner's public counters independently of the peer's lifetime total.
    var owner_local = source;
    owner_local.expected = 1;
    var output: u8[>..] = [];
    assert(silly::status_json(owner_local, silly::STATUS_EVENTS | silly::STATUS_DURATIONS, output, 65536));
    var scratch: u8[>..] = [];
    let json = silly::parse_json(output, scratch);
    assert(json.error == silly::JsonError.None);
    let events = silly::json_member(json.value, "events").value;
    let durations = silly::json_member(json.value, "durations").value;
    let total = silly::json_member(durations, "total").value;
    var result: u8[..1024] = [];
    format(result, "{\"status\":\"accepted\",\"state\":{\"sequence\":", if peer_sample.present {
            silly::status_value(peer_sample.value, "sequence")
        } else {
            "0"
        }, ",\"peer_total\":", peer.counters.delivered,
        ",\"pending\":", connection.completion_pending, ",\"delivered\":", silly::status_value(events, "delivered"),
        ",\"cancelled\":", silly::status_value(events, "cancelled"), ",\"timed\":", silly::status_value(total, "count"),
        ",\"rows\":", local.rows.len, ",\"omitted\":", local.total_rows - local.rows.len,
        ",\"fresh\":", silly::status_present(source, 1), observed, "}}");
    return result;
}

fn h2_trace() {
    var h2_timing: silly::StatusTiming[2] = [silly::StatusTiming {
        }; 2];
    var source = silly::StatusSource {
        modules: silly::STATUS_ALL,
        duration_stats: true,
        h2_timing: h2_timing,
        ..
    };
    exercise_h2(source, null);
}

fn exercise_h2(source: silly::StatusSource&, receiver: silly::StatusSource?) {
    var connections: silly::Connection[1] = [silly::Connection {
            h2_active: true,
            generation: 1,
            slot: 0,
            phase: silly::ConnectionPhase.Reading,
            ..
        }];
    var sessions: silly::H2ConnectionState[1] = [silly::H2ConnectionState {
            generation: 1,
            limits: silly::Http2Limits {
                max_streams: 2,
                max_running_requests: 1,
                max_streaming_requests: 1,
                ..
            },
            ..
        }];
    var requests: silly::H2RequestSlot[2] = [silly::H2RequestSlot {
        }; 2];
    var slots: silly::H2StreamSlot[2] = [silly::H2StreamSlot {
        }; 2];
    var hooks = silly::HookState {
        status_source: source,
        ..
    };
    var bytes: u8[0] = [];
    var ints: i32[0] = [];
    var storage = silly::ServerStorage {
        connections: connections,
        input: bytes,
        head: bytes,
        body: bytes,
        request: bytes,
        staging: bytes,
        fds: ints,
        interests: ints,
        events: ints,
        hooks: hooks,
        http2: silly::H2OwnerStorage {
            connections: sessions,
            requests: requests,
            ..
        },
        ..
    };
    let owner .= storage.http2;
    silly::h2_stream_owner_init(owner.streams, slots);
    let session .= owner.connections[0];
    let settings = silly::ServerOptions {
        connections_max: 1,
        ..
    };
    var turn = silly::H2Turn {
        options: settings,
        hooks: hooks,
        now: 100,
        ..
    };
    let first, second = drain_two_streams(owner, session, turn);
    if receiver {
        silly::status_project(source.frames[1], storage, settings, source, receiver.now);
        silly::status_publish(source);
        silly::status_receive(receiver);
        return;
    }
    check_h2_transfer(source, storage, turn, first, second);
}

fn check_h2_transfer(source: silly::StatusSource&, storage: silly::ServerStorage&, turn: silly::H2Turn&,
    first: silly::H2StreamKey, second: silly::H2StreamKey) {
    let owner .= storage.http2;
    let session .= owner.connections[0];
    let settings = turn.options;
    silly::status_project(source.frames[0], storage, settings, source, 150);
    let frame .= source.frames[0];
    assert(frame.h2_open == 2);
    assert(frame.h2_running == 1);
    assert(frame.h2_streaming == 1);
    assert(frame.h2_pending == 1);
    assert(frame.h2_at_open_limit == 1);
    assert(frame.h2_at_running_limit == 1);
    assert(frame.h2_at_streaming_limit == 1);
    assert(frame.h2_pool_used == 2);
    assert(frame.h2_pool_capacity == 2);
    assert(frame.drain_announcement == 1);
    assert(frame.drain_outstanding == 2);
    assert(frame.drain_oldest_ms == 50);
    var driver = silly::NoState {
    };
    assert(silly::h2_offer_data(session.offer, session.window, owner.streams.slots[first.slot], "payload", true));
    assert(silly::h2_offer_progress(session.offer, 5) == 0);
    silly::h2_finish_offer(owner, session, session.offer, driver, turn, silly::no_server_observer);
    assert(source.counters.delivered == 0);
    assert(source.durations[0].count == 0);
    assert(silly::h2_offer_progress(session.offer, session.offer.length - session.offer.sent) == 7);
    silly::h2_finish_offer(owner, session, session.offer, driver, turn, silly::no_server_observer);
    assert(source.counters.delivered == 1);
    assert(source.durations[0].count == 1);
    silly::h2_finish_offer(owner, session, session.offer, driver, turn, silly::no_server_observer);
    assert(source.counters.delivered == 1);
    assert(source.durations[0].count == 1);
    silly::status_project(frame, storage, settings, source, 200);
    assert(frame.h2_open == 1);
    assert(frame.h2_running == 0);
    assert(frame.h2_streaming == 0);
    assert(frame.drain_outstanding == 1);
    check_reuse(source, storage, turn, first, second);
}

fn check_reuse(source: silly::StatusSource&, storage: silly::ServerStorage&, turn: silly::H2Turn&,
    first: silly::H2StreamKey, second: silly::H2StreamKey) {
    let owner .= storage.http2;
    let session .= owner.connections[0];
    let hooks .= turn.hooks;
    var driver = silly::NoState {
    };
    // Reuse a released slot. A stale previous terminal cannot affect its new generation.
    let reused = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 5);
    assert(reused.slot == first.slot);
    assert(reused.slot_generation > first.slot_generation);
    owner.requests[reused.slot] = silly::H2RequestSlot {
        head_valid: true,
        ..
    };
    silly::h2_track_open(session, reused);
    silly::status_timing_begin(source, reused.slot, true, reused.slot_generation, 5);
    silly::h2_force_complete_request(owner, session, first, driver, hooks, silly::TransferOutcome.Delivered,
        silly::no_server_observer);
    assert(silly::h2_stream_current(owner.streams, reused));
    assert(source.counters.delivered == 1);
    assert(source.durations[0].count == 1);
    silly::h2_reset_request(owner, session, 5, 8, driver, hooks, silly::no_server_observer);
    assert(source.counters.cancelled == 1);
    assert(source.durations[0].count == 1);
    source.duration_stats = false;
    silly::h2_force_complete_request(owner, session, second, driver, hooks, silly::TransferOutcome.Delivered,
        silly::no_server_observer);
    assert(source.counters.delivered == 2);
    assert(source.durations[0].count == 1);
    print("status-snapshot H2 production terminal/partial/drain/reuse checks passed");
}
