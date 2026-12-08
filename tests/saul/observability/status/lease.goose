namespace status_lease;

import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

fn observe(source: silly::StatusSource&, storage: silly::ServerStorage&) -> u8[..512] {
    silly::status_project(source.frames[0], storage, silly::ServerOptions {
        }, source, source.now);
    var out: u8[>..] = [];
    assert(silly::status_json(source, silly::STATUS_EVENTS | silly::STATUS_DURATIONS, out, 65536));
    var scratch: u8[>..] = [];
    let json = silly::parse_json(out, scratch);
    assert(json.error == silly::JsonError.None);
    let events = silly::json_member(json.value, "events").value;
    let durations = silly::json_member(json.value, "durations").value;
    let total = silly::json_member(durations, "total").value;
    let stream .= storage.http2.streams.slots[0];
    var state: u8[..512] = [];
    format(state, "{\"status\":\"accepted\",\"state\":{\"generation\":", stream.key.slot_generation,
        ",\"live\":", stream.phase != silly::H2StreamPhase.Free,
        ",\"enabled\":", silly::status_value(durations, "enabled"),
        ",\"delivered\":", silly::status_value(events, "delivered"),
        ",\"cancelled\":", silly::status_value(events, "cancelled"),
        ",\"timed\":", silly::status_value(total, "count"), "}}");
    return state;
}

fn action(replay: i64, data: u8[:]) {
    var reply: u8[>..] = [];
    assert(saul::replay_begin_action(replay, data, reply));
    assert(saul::reply_status(reply, false) == 0);
}

fn check(replay: i64, source: silly::StatusSource&, storage: silly::ServerStorage&) {
    var reply: u8[>..] = [];
    assert(saul::replay_finish_action(replay, observe(source, storage), reply));
    if saul::reply_status(reply, true) != 0 {
        print("status-lease mismatch ", reply);
        assert(false);
    }
}

fn run(config: saul::Configuration, enabled: bool) {
    var reply: u8[>..] = [];
    let bundle, code = saul::open(config, reply);
    assert(code == 0);
    defer saul::bundle_free(bundle);
    let replay = saul::replay_start(bundle, "StatusLease");
    assert(replay != 0);
    defer saul::replay_free(replay);
    var requests: silly::H2RequestSlot[1] = [silly::H2RequestSlot {
        }];
    var slots: silly::H2StreamSlot[1] = [silly::H2StreamSlot {
        }];
    var session = silly::H2ConnectionState {
    };
    var timing: silly::StatusTiming[1] = [silly::StatusTiming {
        }];
    var source = silly::StatusSource {
        modules: silly::STATUS_EVENTS | silly::STATUS_DURATIONS,
        duration_stats: enabled,
        now: 1000,
        h2_timing: timing,
        ..
    };
    var hooks = silly::HookState {
        status_source: source,
        ..
    };
    var connections: silly::Connection[0] = [];
    var bytes: u8[0] = [];
    var ints: i32[0] = [];
    var storage = silly::ServerStorage {
        hooks: hooks,
        connections: connections,
        input: bytes,
        head: bytes,
        body: bytes,
        request: bytes,
        staging: bytes,
        fds: ints,
        interests: ints,
        events: ints,
        http2: silly::H2OwnerStorage {
            requests: requests,
            ..
        },
        ..
    };
    let owner .= storage.http2;
    silly::h2_stream_owner_init(owner.streams, slots);
    reply.clear();
    assert(saul::replay_begin_init(replay, str("[", enabled, "]"), reply));
    assert(saul::reply_status(reply, false) == 0);
    reply.clear();
    assert(saul::replay_finish_init(replay, observe(source, storage), reply));
    assert(saul::reply_status(reply, true) == 0);
    exercise(replay, source, storage, session);
}

fn exercise(replay: i64, source: silly::StatusSource&, storage: silly::ServerStorage&,
    session: silly::H2ConnectionState&) {
    let owner .= storage.http2;
    let hooks .= storage.hooks;
    var old = silly::H2StreamKey {
    };
    var driver = silly::NoState {
    };
    for index in 2 {
        action(replay, "{\"name\":\"acquire\",\"args\":[]}");
        let key = silly::h2_stream_open(owner.streams, session.streams, 0, 1, index * 2 + 1);
        assert(key.slot >= 0);
        silly::h2_track_open(session, key);
        owner.requests[key.slot] = silly::H2RequestSlot {
            head_valid: true,
            ..
        };
        silly::status_timing_begin(source, key.slot, true, key.slot_generation, key.stream_id as u64);
        check(replay, source, storage);
        if index == 1 {
            action(replay, str("{\"name\":\"terminal\",\"args\":[", old.slot_generation, ",true]}"));
            silly::h2_force_complete_request(owner, session, old, driver, hooks, silly::TransferOutcome.Delivered,
                silly::no_server_observer);
            check(replay, source, storage);
        }
        let delivered = index == 0;
        for attempt in 2 {
            action(replay, str("{\"name\":\"terminal\",\"args\":[", key.slot_generation, ",", delivered, "]}"));
            silly::h2_force_complete_request(owner, session, key, driver, hooks,
                if delivered {
                    silly::TransferOutcome.Delivered
                } else {
                    silly::TransferOutcome.Cancelled
                }, silly::no_server_observer);
            check(replay, source, storage);
        }
        old = key;
    }
}
