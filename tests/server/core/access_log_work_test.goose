namespace access_log_work_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

enum Route {
    Home
}
struct Rendered {
}
struct Queued {
    id: i64
}

struct Compiled {
}
struct Opened {
}

fn compile_probe(text: const u8[:], escape: silly::AccessLogEscape) -> silly::AccessLogFormat {
    assert(qput(Compiled {
        }));
    return silly::access_log_compile(text, escape);
}

fn open_probe(registry: i64, path: const u8[:]) -> i64 {
    assert(qput(Opened {
        }));
    assert(registry == 1);
    assert(path == "unused");
    return 1;
}

fn check_setup_counts(plan: silly::RoutePlan<Route>&) {
    let compile, compiled = qpoll<Compiled>();
    let unexpected, extra = qpoll<Compiled>();
    assert(compiled);
    assert(!extra);
    var options = silly::ServerOptions {
        access_log_registry: 1,
        ..
    };
    let opened = silly::open_access_log_sinks_with(plan.access_log, options, open_probe);
    assert(opened.ok);
    assert(options.access_sink_ids[0] == 1);
    assert(options.access_sink_ids[1] == 1);
    let one, first = qpoll<Opened>();
    let two, second = qpoll<Opened>();
    let three, extra_open = qpoll<Opened>();
    assert(first);
    assert(second);
    assert(!extra_open);
}

fn render(out: u8[:], text: const u8[:], compiled: const silly::AccessLogFormat&,
    data: silly::AccessLogData) -> i64 {
    assert(qput(Rendered {
        }));
    return silly::render_access_log_into(out, text, compiled, data);
}

fn enqueue(registry: i64, id: i64, record: const u8[:]) -> bool {
    assert(qput(Queued {
            id: id
        }));
    assert(record == "GET 200 2\n");
    return id == 1;
}

fn fail_clock() -> i64 {
    assert(false);
    return -1;
}

fn fail_timestamp(output: u8[:]) -> i64 {
    assert(false);
    return 0;
}

fn fail_peer(fd: i32, output: u8[:]) -> i64 {
    assert(false);
    return 0;
}

fn verify_empty(hooks: silly::HookState&) {
    var no_driver = silly::NoState {
    };
    var empty = silly::Connection {
    };
    silly::start_access_capture_with(empty, no_driver, fail_clock, fail_timestamp, fail_peer);
    assert(empty.access_selection.ids.len == 0);
    assert(empty.access_started_us == -1);
    silly::emit_access_records_with(empty, no_driver, hooks, enqueue, render);
    let unused_r, empty_r = qpoll<Rendered>();
    let unused_q, empty_q = qpoll<Queued>();
    assert(!empty_r);
    assert(!empty_q);
}

fn verify_simple(hooks: silly::HookState&) {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.access_log(silly::AccessLog {
            path: "unused",
            format: "%m %s %b",
            has_format: true
        });
    router.access_log(silly::AccessLog {
            path: "unused",
            format: "%m %s %b",
            has_format: true
        });
    router.get("/", Route.Home);
    silly::compile_access_log_formats_with(router, compile_probe);
    var plan = silly::prepare(router);
    check_setup_counts(plan);
    assert(plan.issue.error == silly::RouteError.None);
    assert(plan.access_log.formats.len == 1);
    var connection = silly::Connection {
    };
    silly::start_access_capture_with(connection, plan, fail_clock, fail_timestamp, fail_peer);
    assert(connection.access_selection.ids.len == 2);
    assert(connection.access_started_us == -1);
    assert(connection.access_peer.len == 0);
    assert(connection.access_timestamp.len == 0);
    assert(connection.access_line_bytes == 0);
    assert(connection.access_header_count == 0);
    hooks.access_sink_ids[0] = 1;
    hooks.access_sink_ids[1] = 2;
    connection.access_method_bytes = 3;
    connection.slot = 0;
    hooks.access_input = "GET";
    hooks.access_head_stride = 3;
    connection.completion.status = 200;
    connection.access_payload_bytes = 2;
    silly::emit_access_records_with(connection, plan, hooks, enqueue, render);
    let r, rendered = qpoll<Rendered>();
    let r2, extra = qpoll<Rendered>();
    assert(rendered);
    assert(!extra);
    let first, first_ok = qpoll<Queued>();
    let second, second_ok = qpoll<Queued>();
    let third, third_ok = qpoll<Queued>();
    assert(first_ok);
    assert(second_ok);
    assert(!third_ok);
    assert(first.id == 1);
    assert(second.id == 2);
    let c, compiled_after = qpoll<Compiled>();
    let o, opened_after = qpoll<Opened>();
    assert(!compiled_after);
    assert(!opened_after);
}

fn verify_selected_completions(hooks: silly::HookState&) {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.scope("/active") {
        area =>
        area.access_log(silly::AccessLog {
                path: "active", format: "%m %s %b", ..
            });
        area.get("", Route.Home);
    };
    router.scope("/unrelated") {
        area =>
        for index in 32 {
            let path = str("foreign-", index);
            area.access_log(silly::AccessLog {
                    path: path,
                    format: "%r %V %{X-Unused}i",
                    ..
                });
        }
        area.get("", Route.Home);
    };
    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    assert(plan.access_log.declarations.len == 33);
    assert(plan.access_log.formats.len == 2);
    let selected = silly::HostSelection {
        status: silly::HostSelectStatus.LegacyScope,
        scope: 0,
        ..
    };
    hooks.access_sink_ids[0] = 1;
    for id in 1..33 {
        hooks.access_sink_ids[id] = 99;
    }
    var connection = silly::Connection {
    };
    for request in 100 {
        silly::start_access_capture_with(connection, plan, fail_clock, fail_timestamp, fail_peer);
        connection.access_selection = silly::effective_access_logs(plan.access_log, selected, "/active", 0);
        assert(connection.access_selection.ids == [0]);
        assert(connection.access_header_count == 0);
        assert(connection.access_started_us == -1);
        connection.access_method_bytes = 3;
        connection.slot = 0;
        connection.completion.status = 200;
        connection.access_payload_bytes = 2;
        silly::emit_access_records_with(connection, plan, hooks, enqueue, render);
        let record, rendered = qpoll<Rendered>();
        let other, extra_render = qpoll<Rendered>();
        let attempt, queued = qpoll<Queued>();
        let extra_attempt, extra_enqueue = qpoll<Queued>();
        assert(rendered);
        assert(!extra_render);
        assert(queued);
        assert(!extra_enqueue);
        assert(attempt.id == 1);
        silly::reset_connection(connection);
    }
}

struct ClockTick {
    value: i64
}
struct DurationAttempt {
    bytes: u8[..24] = []
}

fn deterministic_clock() -> i64 {
    let tick, present = qpoll<ClockTick>();
    assert(present);
    return tick.value;
}

fn duration_enqueue(registry: i64, id: i64, record: const u8[:]) -> bool {
    var attempt = DurationAttempt {
    };
    attempt.bytes.append(record);
    assert(qput(attempt));
    return true;
}

fn assert_duration(plan: silly::RoutePlan<Route>&, connection: silly::Connection&, hooks: silly::HookState&,
    start: i64, end: i64, expected: const u8[:]) {
    assert(qput(ClockTick {
            value: start
        }));
    silly::start_access_capture_with(connection, plan, deterministic_clock, fail_timestamp, fail_peer);
    if start >= 0 {
        assert(qput(ClockTick {
                value: end
            }));
    }
    silly::emit_access_records_with_clock(connection, plan, hooks, duration_enqueue, silly::render_access_log_into,
        deterministic_clock);
    let attempt, attempted = qpoll<DurationAttempt>();
    assert(attempted);
    assert(attempt.bytes == expected);
    let remaining, unexpected = qpoll<ClockTick>();
    assert(!unexpected);
}

fn verify_duration_generations(hooks: silly::HookState&) {
    qlimit<ClockTick>(4);
    qlimit<DurationAttempt>(4);
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.access_log(silly::AccessLog {
            path: "unused",
            format: "%{duration}x",
            ..
        });
    router.get("/", Route.Home);
    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    var connection = silly::Connection {
    };
    assert_duration(plan, connection, hooks, 1000000, 1000500, "0.000500\n");
    silly::reset_connection(connection);
    assert(connection.access_started_us == -1);
    assert_duration(plan, connection, hooks, 9000000, 9000123, "0.000123\n");
    silly::reset_connection(connection);
    assert_duration(plan, connection, hooks, -1, -1, "-\n");
}

fn::main() {
    qlimit<access_log_work_test::Rendered>(4);
    qlimit<access_log_work_test::Compiled>(4);
    qlimit<access_log_work_test::Opened>(4);
    qlimit<access_log_work_test::Queued>(4);
    var render_storage: u8[2 * silly::ACCESS_LOG_RECORD_MAX] = [0; 2 * silly::ACCESS_LOG_RECORD_MAX];
    var hooks = silly::HookState {
        access_log_registry: 1,
        access_render_bytes: render_storage,
        ..
    };
    access_log_work_test::verify_empty(hooks);
    access_log_work_test::verify_simple(hooks);
    access_log_work_test::verify_selected_completions(hooks);
    access_log_work_test::verify_duration_generations(hooks);
    assert(silly::access_duration_us(-1, 100) == -1);
    assert(silly::access_duration_us(100, 99) == -1);
    assert(silly::access_duration_us(100, 100) == 0);
    assert(silly::access_duration_us(100, 1000100) == 1000000);
    assert(silly::access_duration_us(100, 124) == 24);
}
