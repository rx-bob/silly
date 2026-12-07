namespace runtime_scheduler_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

const EMPTY_ENTRIES: silly::RouteEntry<i32>[0] = [];
const EMPTY_SEGMENTS: silly::RouteSegment[0] = [];

struct Counts {
    delivered: i64 = 0,
    order: i64 = 0,
}

fn observe(driver: silly::RouteDriver<i32, Counts> & , event: silly::ServerEvent) -> silly::HookResult {
    let counts .= driver.app;
    match event {
        TransferFinished done => {
            assert(done.completion.transfer == silly::TransferOutcome.Delivered);
            counts.delivered += 1;
            counts.order = counts.order * 10 + done.completion.route_id;
        },
        _ => {
        },
    }
    return silly::HookResult.Ok;
}

fn unused_handler(driver: silly::RouteDriver<i32, Counts> & , ctx: silly::BufferedContext&) {
    assert(false);
}

fn fixture() {
    let options = silly::ServerOptions {
        limits: silly::Limits {
            head_bytes_max: 64,
            body_bytes_max: 0,
            output_bytes_max: 256,
            ..
        },
        connections_max: 3,
        response_head_bytes_max: 128,
        accepts_per_turn: 3,
        dispatches_per_turn: 1,
        idle_timeout_ms: 100,
        poll_timeout_ms: 100,
        body_read_bytes_max: 64,
        ..
    };
    var connections: silly::Connection[3] = [silly::Connection {
        }; 3];
    var input: u8[192] = [0; 192];
    var h2_connections: silly::H2ConnectionState[3] = [silly::H2ConnectionState {
    }; 3];
    var h2_requests: silly::H2RequestSlot[2] = [silly::H2RequestSlot {
    }; 2];
    var head: u8[384] = [0; 384];
    var body: u8[768] = [0; 768];
    var request: u8[0] = [];
    var staging: u8[192] = [0; 192];
    var fds: i32[5] = [-1; 5];
    var interests: i32[5] = [0; 5];
    var events: i32[5] = [0; 5];
    var hooks = silly::HookState {
    };
    var storage = silly::ServerStorage {
        connections: connections,
        input: input,
        head: head,
        body: body,
        request: request,
        staging: staging,
        fds: fds,
        interests: interests,
        events: events,
        hooks: hooks,
        http2: silly::H2OwnerStorage {
            connections: h2_connections,
            requests: h2_requests,
            ..
        },
        ..
    };
    var h2_slots: silly::H2StreamSlot[2] = [silly::H2StreamSlot {}; 2];
    silly::h2_stream_owner_init(storage.http2.streams, h2_slots);
    exercise(storage, options);
}

fn exercise(storage: silly::ServerStorage&, options: silly::ServerOptions) {
    var counts = Counts {
    };
    var driver = silly::RouteDriver<i32, Counts> {
        plan: empty_plan(),
        app: counts
    };
    for index in 3 {
        storage.connections[index] = silly::Connection {
            phase: silly::ConnectionPhase.Writing,
            active_ms: 100,
            completion: silly::CompletionData {
                route_id: index + 1,
                ..
            },
            completion_pending: true,
            ..
        };
        storage.events[index + 2] = silly_transport::WRITE;
    }

    for turn in 3 {
        silly::service_connections(storage, options, 101, driver,
            unused_handler, silly::default_response_error, observe);
        assert(counts.delivered == turn + 1);
        assert(storage.service_cursor == (turn + 1) % 3);
        assert(storage.service_pending == (turn < 2));
    }
    assert(counts.order == 123);
    assert(silly::server_poll_deadline(storage, options, 190) == 100);
    storage.connections[0] = silly::Connection {
        phase: silly::ConnectionPhase.Reading,
        active_ms: 100,
        ..
    };
    assert(silly::server_poll_deadline(storage, options, 190) == 10);
    assert(silly::server_poll_deadline(storage, options, 200) == 0);
    assert(silly::server_poll_deadline(storage, options, 99) == 0);
    storage.connections[0].staged_bytes = 1;
    assert(silly::server_poll_deadline(storage, options, 101) == 0);
    storage.connections[0].staged_bytes = 0;
    storage.service_pending = true;
    assert(silly::server_poll_deadline(storage, options, 101) == 0);
    storage.service_pending = false;
    assert(silly::server_poll_deadline(storage, options, 101) == 99);
    stalled_slot(storage, options);
    h2_idle_deadlines(storage, options);
}

fn h2_idle_deadlines(storage: silly::ServerStorage&, options: silly::ServerOptions) {
    storage.http2.connections[0] = silly::H2ConnectionState {
    };
    storage.connections[0] = silly::Connection {
        h2_active: true,
        http2_limits: silly::Http2Limits {
            idle_timeout_ms: 10,
            ..
        },
        generation: 1,
        phase: silly::ConnectionPhase.Reading,
        active_ms: 200,
        ..
    };
    assert(silly::server_connection_timeout(storage, options, 0, 209) == silly::TimeoutKind.None);
    assert(silly::server_poll_deadline(storage, options, 209) == 1);
    assert(silly::server_connection_timeout(storage, options, 0, 210) == silly::TimeoutKind.Idle);
    assert(silly::server_poll_deadline(storage, options, 210) == 0);
    assert(silly::server_connection_timeout(storage, options, 0, 211) == silly::TimeoutKind.Idle);

    // Positive wire progress starts a new idle interval.
    storage.connections[0].active_ms = 205;
    assert(silly::server_connection_timeout(storage, options, 0, 214) == silly::TimeoutKind.None);
    assert(silly::server_poll_deadline(storage, options, 214) == 1);

    // A server-owned operation returning to peer wait also rearms the timer.
    storage.http2.connections[0].server_work_blocked = true;
    silly::h2_update_server_work_wait(storage.http2, storage.http2.connections[0], storage.connections[0], 215);
    assert(storage.connections[0].active_ms == 215);
    assert(silly::server_connection_timeout(storage, options, 0, 224) == silly::TimeoutKind.None);
    assert(silly::server_connection_timeout(storage, options, 0, 225) == silly::TimeoutKind.Idle);

    // An executor owns the wait until its earlier deadline; idle cannot close it.
    let key = silly::H2StreamKey {
        connection_slot: 0,
        connection_generation: 1,
        stream_id: 1,
        slot: 0,
        slot_generation: 1,
    };
    storage.http2.connections[0].server_work_blocked = false;
    storage.http2.connections[0].live_keys.append([key]);
    storage.http2.streams.slots[0] = silly::H2StreamSlot {
        key: key,
        phase: silly::H2StreamPhase.Open,
        ..
    };
    storage.http2.requests[0] = silly::H2RequestSlot {
        completion: silly::CompletionData {
            execution: silly::ExecutionOutcome.Queued,
            ..
        },
        execution_deadline: 218,
        ..
    };
    storage.http2.requests[1] = silly::H2RequestSlot {
    };
    assert(silly::server_connection_wait_ms(storage, options, 0, 216) == 2);
    assert(silly::server_connection_timeout(storage, options, 0, 218) == silly::TimeoutKind.None);
    assert(silly::server_poll_deadline(storage, options, 218) == 0);

    // Waiting for request input is peer-blocked, even while a running permit is held.
    storage.http2.requests[0].completion.execution = silly::ExecutionOutcome.None;
    storage.http2.requests[0].running_permit = true;
    storage.connections[0].active_ms = 300;
    assert(silly::server_connection_timeout(storage, options, 0, 309) == silly::TimeoutKind.None);
    assert(silly::server_connection_timeout(storage, options, 0, 310) == silly::TimeoutKind.Idle);

    // Ready output uses write deadline, which can expire before H2 idle.
    var write_options = options;
    write_options.write_timeout_ms = 5;
    storage.http2.connections[0].failed = true;
    storage.http2.connections[0].write_progress_ms = 400;
    storage.connections[0].active_ms = 402;
    assert(silly::server_connection_wait_ms(storage, write_options, 0, 403) == 2);
    storage.connections[0].active_ms = 404;
    assert(silly::server_connection_timeout(storage, write_options, 0, 404) == silly::TimeoutKind.None);
    assert(silly::server_connection_timeout(storage, write_options, 0, 405) == silly::TimeoutKind.Write);
}

fn stalled_slot(storage: silly::ServerStorage&, options: silly::ServerOptions) {
    var counts = Counts {
    };
    var driver = silly::RouteDriver<i32, Counts> {
        plan: empty_plan(),
        app: counts
    };
    storage.connections[0].phase = silly::ConnectionPhase.Writing;
    storage.events[2] = 0;
    storage.connections[1] = silly::Connection {
        phase: silly::ConnectionPhase.Writing,
        active_ms: 100,
        completion: silly::CompletionData {
            route_id: 2,
            ..
        },
        completion_pending: true,
        ..
    };
    storage.events[3] = silly_transport::WRITE;
    storage.service_cursor = 0;
    silly::service_connections(storage, options, 101, driver,
        unused_handler, silly::default_response_error, observe);
    assert(counts.delivered == 1);
    assert(counts.order == 2);
    assert(storage.connections[0].phase == silly::ConnectionPhase.Writing);
    assert(!storage.service_pending);
}

fn empty_plan() -> silly::RoutePlan<i32> {
    return silly::RoutePlan<i32> {
        entries: EMPTY_ENTRIES,
        segments: EMPTY_SEGMENTS,
        bytes: "",
        limits: silly::RouteLimits {
        },
        issue: silly::RouteIssue {
        },
        ..
    };
}

fn::main() {
    runtime_scheduler_test::fixture();
    print("runtime_scheduler_test: ok");
}
