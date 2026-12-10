namespace application_identity_owner_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

enum Route {
    Reply,
}

const EMPTY_ENTRIES: silly::RouteEntry<Route>[0] = [];
const EMPTY_SEGMENTS: silly::RouteSegment[0] = [];
const EMPTY_ACTIONS: Route[0] = [];

struct ClockProbe {
    second: i64 = 0,
    calls: i64 = 0,
    formats: i64 = 0,
    handled: i64 = 0,
}

struct OwnerResult {
    owner: i64,
    calls: i64,
    formats: i64,
    handled: i64,
}

fn sample(probe: ClockProbe&) -> i64 {
    probe.calls += 1;
    return probe.second;
}

fn format(probe: ClockProbe&, second: i64) -> u8[..29] {
    probe.formats += 1;
    return silly::format_http_date(second);
}

fn handle(driver: silly::RouteDriver<Route, ClockProbe> & , ctx: silly::BufferedContext&) {
    let app .= driver.app;
    app.handled += 1;
    assert(silly::respond_text(ctx, 200, "owner-response") == silly::ResponseError.None);
}

fn observe(driver: silly::RouteDriver<Route, ClockProbe> & , event: silly::ServerEvent) -> silly::HookResult {
    return silly::HookResult.Ok;
}

fn select_identity(driver: silly::RouteDriver<Route, ClockProbe> & , response: silly::Response&,
    buffers: silly::ConnectionBuffers) -> silly::ResponseError {
    let probe .= driver.app;
    return silly::select_response_identity_with(response, buffers.identity, buffers.date_cache, false,
        probe, sample, format);
}

fn plan() -> silly::RoutePlan<Route> {
    return silly::RoutePlan<Route> {
        entries: EMPTY_ENTRIES,
        segments: EMPTY_SEGMENTS,
        bytes: "",
        limits: silly::RouteLimits {
        },
        issue: silly::RouteIssue {
        },
        prefix_actions: EMPTY_ACTIONS,
    };
}

fn options() -> silly::ServerOptions {
    return silly::ServerOptions {
        response_identity: silly::ResponseIdentityOptions {
            name: "owner-server",
            ..
        },
        limits: silly::Limits {
            head_bytes_max: 128,
            body_bytes_max: 16,
            output_bytes_max: 64,
            ..
        },
        connections_max: 33,
        response_head_bytes_max: 256,
        work_bytes_per_turn: 16,
        body_read_bytes_max: 16,
        ..
    };
}

fn request() -> silly::Request {
    return silly::Request {
        method: "GET",
        target: "/identity",
        body_state: silly::RequestBody.Buffered {
            bytes: "",
        },
        ..
    };
}

fn fresh_connection(owner: i64, slot: i64) -> silly::Connection {
    return silly::Connection {
        generation: (owner + 1) as u64,
        request_generation: 1,
        slot: slot,
        phase: silly::ConnectionPhase.Reading,
        completion: silly::CompletionData {
            route_id: 0,
            selection: silly::CompletionSelection.Matched,
            handler_ran: true,
            ..
        },
        ..
    };
}

fn field_occurrences(bytes: u8[:], value: u8[:]) -> i64 {
    var at: i64 = 0;
    var count: i64 = 0;
    while at < bytes.len {
        let relative = find(bytes[at..], value);
        if relative < 0 {
            break;
        }
        count += 1;
        at += relative + value.len;
    }
    return count;
}

fn check_staged_head(storage: silly::ServerStorage&, options: silly::ServerOptions, slot: i64, second: i64) {
    let start = slot * options.response_head_bytes_max;
    let end = start + storage.connections[slot].head_bytes;
    let head = storage.head[start..end];
    assert(field_occurrences(head, "Server: ") == 1);
    assert(field_occurrences(head, "Server: owner-server\r\n") == 1);
    let expected_date = if second == 0 {
        "Thu, 01 Jan 1970 00:00:00 GMT"
    } else {
        "Thu, 01 Jan 1970 00:00:01 GMT"
    };
    assert(field_occurrences(head, "Date: ") == 1);
    assert(field_occurrences(head, str("Date: ", expected_date, "\r\n")) == 1);
    assert(find(head, "owner-response") < 0);
    let body_start = slot * options.limits.output_bytes_max;
    assert(storage.body[body_start..body_start + "owner-response".len] == "owner-response");
}

fn run_slots(storage: silly::ServerStorage&, config: silly::ServerOptions,
    driver: silly::RouteDriver<Route, ClockProbe> & , owner: i64) {
    let wire = silly::ResponseWireOptions {
        close: false,
        ..
    };
    var connection_state = fresh_connection(owner, 0);
    for generation in 32 {
        connection_state.request_generation = (generation + 1) as u64;
        storage.connections[0] = connection_state;
        let buffers = silly::connection_buffers(storage, config, 0);
        let failure = silly::application_reply_with(storage.connections[0], buffers, config,
            request(), wire, driver, handle, observe, select_identity);
        assert(failure.error == silly::ResponseError.None);
        assert(storage.connections[0].phase == silly::ConnectionPhase.Writing);
        check_staged_head(storage, config, 0, owner);
        silly::reset_connection(storage.connections[0]);
        connection_state = storage.connections[0];
    }
    for slot in 1..33 {
        storage.connections[slot] = fresh_connection(owner, slot);
        let buffers = silly::connection_buffers(storage, config, slot);
        let failure = silly::application_reply_with(storage.connections[slot], buffers, config,
            request(), wire, driver, handle, observe, select_identity);
        assert(failure.error == silly::ResponseError.None);
        assert(storage.connections[slot].phase == silly::ConnectionPhase.Writing);
        check_staged_head(storage, config, slot, owner);
    }
}

fn run_owner(owner: i64) -> OwnerResult {
    let config = options();
    var connections: silly::Connection[33] = [silly::Connection {
        }; 33];
    var input: u8[4224] = [0; 4224];
    var head: u8[8448] = [0; 8448];
    var body: u8[2112] = [0; 2112];
    var request_bytes: u8[528] = [0; 528];
    var staging: u8[528] = [0; 528];
    var date_cache: silly::ResponseDateCache[1] = [silly::ResponseDateCache {
        }];
    var hooks = silly::HookState {
    };
    var storage = silly::ServerStorage {
        connections: connections,
        input: input,
        head: head,
        body: body,
        request: request_bytes,
        staging: staging,
        hooks: hooks,
        http2: silly::H2OwnerStorage {
            identity: config.response_identity,
            date_cache: date_cache,
            ..
        },
        ..
    };
    var probe = ClockProbe {
        second: owner,
        ..
    };
    var driver = silly::RouteDriver<Route, ClockProbe> {
        plan: plan(),
        app: probe,
    };
    run_slots(storage, config, driver, owner);
    assert(probe.calls == 64);
    assert(probe.formats == 1);
    assert(probe.handled == 64);
    return OwnerResult {
        owner: owner,
        calls: probe.calls,
        formats: probe.formats,
        handled: probe.handled,
    };
}

thread_fn owner_thread(owner: i64) {
    assert(qput(run_owner(owner)));
}

fn::main() {
    qlimit<application_identity_owner_test::OwnerResult>(2);
    let first = thread_spawn(application_identity_owner_test::owner_thread, 0);
    let second = thread_spawn(application_identity_owner_test::owner_thread, 1);
    let a, a_ready = qget<application_identity_owner_test::OwnerResult>(10000);
    let b, b_ready = qget<application_identity_owner_test::OwnerResult>(10000);
    assert(a_ready);
    assert(b_ready);
    assert(a.owner != b.owner);
    assert(a.calls == 64);
    assert(b.calls == 64);
    assert(a.formats == 1);
    assert(b.formats == 1);
    assert(a.handled == 64);
    assert(b.handled == 64);
    assert(thread_wait(first));
    assert(thread_wait(second));
    print("application reply production selector caches one Date per owner across reused and fresh H1 slots");
}
