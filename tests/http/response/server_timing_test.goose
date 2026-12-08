namespace server_timing_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

enum Route {
    Health,
}

fn policy_selection() {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.get("/before", Route.Health);
    router.server_timing(silly::ServerTiming.On);
    router.scope("/export") {
        group =>
        group.get("", Route.Health);
        group.server_timing(silly::ServerTiming.Enforce);
        group.scope("/private") {
            nested =>
            nested.server_timing(silly::ServerTiming.Off);
            nested.get("", Route.Health);
        };
        group.get("/sibling", Route.Health);
    };
    router.get("/exported", Route.Health);
    router.host("api") {
        api =>
        api.alias("api.silly.test");
        api.error_policy(7);
        api.server_timing(silly::ServerTiming.Enforce);
        api.request_errors(silly::RequestErrorLog.Off);
        api.policy = silly::RoutePolicy {
            method_not_allowed: true,
            ..
        };
        api.get("/ok", Route.Health);
        api.scope("/quiet") {
            quiet =>
            quiet.server_timing(silly::ServerTiming.Off);
            quiet.get("", Route.Health);
        };
    };
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    assert(plan.server_timing_enabled);
    let fields: silly::HeaderView[0] = [];
    assert(silly::response_policy(plan, "GET", "/before", fields).server_timing == silly::ServerTiming.On);
    assert(silly::response_policy(plan, "GET", "/export", fields).server_timing == silly::ServerTiming.Enforce);
    assert(silly::response_policy(plan, "GET", "/export/private", fields).server_timing == silly::ServerTiming.Off);
    assert(silly::response_policy(plan, "GET", "/export/sibling", fields).server_timing == silly::ServerTiming.Enforce);
    let private_missing = silly::response_policy(plan, "GET", "/export/private/missing", fields);
    assert(private_missing.server_timing == silly::ServerTiming.Off);
    assert(silly::response_policy(plan, "GET", "/exported", fields).server_timing == silly::ServerTiming.On);
    let api = silly::HostContext {
        authority: "api.silly.test",
        port: 80,
        ..
    };
    let matched = silly::match_host_route(plan, api, "GET", "/ok");
    let policy = silly::response_policy_for_match(plan, matched, "GET", "/ok", fields);
    assert(policy.server_timing == silly::ServerTiming.Enforce);
    assert(policy.error_policy == 7);
    assert(!policy.emit_request_errors);
    let missing = silly::match_host_route(plan, api, "GET", "/quiet/missing");
    let missing_policy = silly::response_policy_for_match(plan, missing, "GET", "/quiet/missing", fields);
    assert(missing_policy.server_timing == silly::ServerTiming.Off);
    let wrong = silly::match_host_route(plan, api, "POST", "/ok");
    let rejected = silly::response_policy_for_match(plan, wrong, "POST", "/ok", fields);
    assert(rejected.server_timing == silly::ServerTiming.Enforce);
    assert(rejected.method_not_allowed);
}

fn policy_limits() {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var capped = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        limits: silly::RouteLimits {
            response_policies_max: 0,
            ..
        },
        ..
    };
    capped.server_timing(silly::ServerTiming.On);
    assert(capped.issue.error == silly::RouteError.PolicyLimit);
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.server_timing(silly::ServerTiming.Off);
    let plan = silly::prepare(router);
    assert(!plan.server_timing_enabled);
    router.server_timing(silly::ServerTiming.Enforce);
    assert(router.issue.error == silly::RouteError.AlreadyPrepared);
}

fn arithmetic() {
    var facts = silly::TimingFacts {
        accepted_ms: 5,
        request_ms: 10,
        head_ms: 12,
        body_ms: 19,
        final_ms: 40,
        terminal_ms: 71,
        proxy: silly::ProxyTimingFacts {
            start_ms: 21,
            ready_ms: 24,
            sent_ms: 28,
            response_ms: 32,
            complete_ms: 50,
        },
    };
    assert(silly::timing_early(facts) == "connect;dur=5, request-header;dur=2, request-body;dur=7, request-total;dur=9, process;dur=21, proxy.idle;dur=11, proxy.connect;dur=3, proxy.request;dur=4, proxy.process;dur=4");
    assert(silly::timing_late(facts) == "response;dur=31, total;dur=61, proxy.response;dur=18, proxy.total;dur=26");
    facts.body_ms = -1;
    facts.proxy.sent_ms = 33;
    assert(find(silly::timing_early(facts), "request-body") < 0);
    assert(find(silly::timing_early(facts), "process") < 0);
    facts.body_ms = facts.head_ms;
    assert(find(silly::timing_early(facts), "request-body;dur=0") >= 0);
}

fn work_counts() {
    var clocks: i64 = 0;
    var renders: i64 = 0;
    fn clock() -> i64 {
        clocks += 1;
        return 10;
    }

    fn render(facts: silly::TimingFacts) -> u8[>..] {
        renders += 1;
        return silly::timing_early(facts);
    }
    var fields: silly::HeaderField[>..] = [];
    var headers: u8[>..] = [];
    var output: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: headers,
        output: output,
        ..
    };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::append_body(response, "ok") == silly::ResponseError.None);
    assert(silly::prepare_response(response) == silly::ResponseError.None);
    let options = silly::ResponseWireOptions {
    };
    var connection = silly::Connection {
    };
    var timing: silly::TimingFacts[1] = [silly::TimingFacts {
            accepted_ms: 1,
            request_ms: 2,
            head_ms: 3,
            body_ms: 4,
            ..
        }];
    connection.timing = timing;
    probe(response, connection, options, clock, render);
    assert(clocks == 0);
    assert(renders == 0);
    connection.response_policy.server_timing = silly::ServerTiming.On;
    probe(response, connection, options, clock, render);
    assert(clocks == 2);
    assert(renders == 2);
    timing_capacity(response, connection, options, clock, render);
    print("disabled H1/H2 head pipeline clock and formatter count=0");
}

fn probe<Clock, Render>(response: silly::Response&, connection: silly::Connection&,
    options: silly::ResponseWireOptions) {
    var h1: u8[>..] = [];
    var h2: u8[..silly::H2_HEADER_BLOCK_MAX] = [];
    assert(silly::prepare_timed_h1_head_with(h1, response, options, 1024, connection, -1, Clock, Render).error
        == silly::ResponseError.None);
    assert(silly::h2_encode_timed_response_with(response, options, h2, connection.timing[0],
        silly::H2TimingOptions {
            peer_limit: 1024,
            mode: connection.response_policy.server_timing,
            cap: 1024,
            stamp: -1,
            ..
        },
        Clock, Render).error == silly::ResponseError.None);
}

fn timing_capacity<Clock, Render>(response: silly::Response&, connection: silly::Connection&,
    options: silly::ResponseWireOptions) {
    var h1: u8[>..] = [];
    var h2: u8[..silly::H2_HEADER_BLOCK_MAX] = [];
    connection.response_policy.server_timing = silly::ServerTiming.Enforce;
    h1.clear();
    let small = silly::prepare_timed_h1_head_with(h1, response, options, 100, connection, -1, Clock, Render);
    assert(small.error == silly::ResponseError.None);
    assert(small.framing == silly::ResponseFraming.Fixed);
    assert(!connection.timing_pending);
    h1.clear();
    let ample = silly::prepare_timed_h1_head_with(h1, response, options, 1024, connection, -1, Clock, Render);
    assert(ample.error == silly::ResponseError.None);
    assert(connection.timing_pending);
    let exact = h1.len + silly::TIMING_TRAILER_RESERVE + 5 + 20;
    h1.clear();
    let fits = silly::prepare_timed_h1_head_with(h1, response, options, exact, connection, -1, Clock, Render);
    assert(fits.error == silly::ResponseError.None);
    assert(connection.timing_pending);
    assert(fits.framing == silly::ResponseFraming.Chunked);
    h1.clear();
    let one_less = silly::prepare_timed_h1_head_with(h1, response, options, exact - 1, connection, -1, Clock, Render);
    assert(one_less.error == silly::ResponseError.None);
    assert(!connection.timing_pending);
    assert(one_less.framing == silly::ResponseFraming.Fixed);
    assert(find(h1, "Server-Timing:") >= 0);
    response.limits.header_count_max = 1;
    h1.clear();
    h2.clear();
    let h1_limited = silly::prepare_timed_h1_head_with(h1, response, options, 1024, connection, -1, Clock, Render);
    assert(h1_limited.error == silly::ResponseError.None);
    assert(!connection.timing_pending);
    assert(h1_limited.framing == silly::ResponseFraming.Fixed);
    assert(find(h1, "Server-Timing:") >= 0);
    let h2_limited = silly::h2_encode_timed_response_with(response, options, h2, connection.timing[0],
        silly::H2TimingOptions {
            peer_limit: 1024,
            mode: silly::ServerTiming.Enforce,
            cap: 1024,
            stamp: -1,
            ..
        },
        Clock, Render);
    assert(h2_limited.error == silly::ResponseError.None);
    assert(!h2_limited.timing_pending);
    assert(h2_limited.timing_head_bytes > 0);
}

fn shared_clocks() {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.server_timing(silly::ServerTiming.On);
    router.access_log(silly::AccessLog {
            path: "unused",
            format: "%{duration}x",
            ..
        });
    router.get("/", Route.Health);
    var plan = silly::prepare(router);
    var calls: i64 = 0;
    fn access_clock() -> i64 {
        calls += 1;
        return 12000;
    }

    fn unused_timestamp(output: u8[:]) -> i64 {
        assert(false);
        return 0;
    }

    fn unused_peer(descriptor: i32, output: u8[:]) -> i64 {
        assert(false);
        return 0;
    }
    var timing: silly::TimingFacts[1] = [silly::TimingFacts {
            request_ms: 11,
            ..
        }];
    var connection = silly::Connection {
        turn_ms: 11,
        timing: timing,
        ..
    };
    silly::start_access_capture_with(connection, plan, access_clock, unused_timestamp, unused_peer);
    silly::share_access_timing(connection);
    assert(calls == 1);
    assert(timing[0].request_ms == 12);
    check_status_clock(timing[0].request_ms);
}

fn check_status_clock(stamp: i64) {
    var ages: silly::StatusTiming[1] = [silly::StatusTiming {
        }];
    var phases: silly::StatusPhaseTimes[1] = [silly::StatusPhaseTimes {
        }];
    var source = silly::StatusSource {
        duration_stats: true,
        h1_timing: ages,
        h1_phases: phases,
        ..
    };
    silly::status_timing_begin(source, 0, false, 1, 1, stamp);
    silly::status_timing_phase(source, 0, false, 1, 1, silly::StatusPhaseSample {
            phase: 1,
            stamp: 15,
            ..
        });
    silly::status_timing_phase(source, 0, false, 1, 1, silly::StatusPhaseSample {
            phase: 2,
            stamp: 18,
            ..
        });
    assert(source.work.duration_clocks == 0);
    assert(ages[0].start == 12);
    assert(phases[0].head == 15);
    assert(phases[0].body == 18);
    silly::status_timing_phase(source, 0, false, 1, 1, silly::StatusPhaseSample {
            phase: 3,
            ..
        });
    assert(source.work.duration_clocks == 1);
    print("access/status shared ingress clock and independent processing clock verified");
}

fn checked_budget() {
    var options = silly::ServerOptions {
    };
    let h1 = silly::server_required_buffer_bytes(options);
    assert(h1.ok);
    assert(h1.bytes == 270279168);
    options.server_timing_enabled = true;
    let timed_h1 = silly::server_required_buffer_bytes(options);
    assert(timed_h1.ok);
    assert(timed_h1.bytes == 270280704);
    options.protocols = silly::ListenerProtocols.Http1AndHttp2 {
    };
    let h2 = silly::server_required_buffer_bytes(options);
    assert(h2.ok);
    assert(h2.bytes == 307049984);
    options.server_timing_enabled = false;
    assert(silly::server_required_buffer_bytes(options).bytes == 307048256);
    options.protocols = silly::ListenerProtocols.Http1AndHttp2 {
        limits: silly::Http2Limits {
            max_streams: 4,
            ..
        },
        ..
    };
    assert(silly::server_required_buffer_bytes(options).bytes == 341193600);
    options.server_timing_enabled = true;
    let timed = silly::server_required_buffer_bytes(options);
    assert(timed.ok);
    assert(timed.bytes == 341195520);
    options.buffer_bytes_max = timed.bytes;
    assert(silly::valid_server_options(options));
    options.buffer_bytes_max -= 1;
    assert(!silly::valid_server_options(options));
    options.connections_max = 4;
    options.response_head_bytes_max = 16 * 1024;
    options.limits.head_bytes_max = 16 * 1024;
    options.limits.body_bytes_max = 64 * 1024;
    options.limits.output_bytes_max = 64 * 1024;
    let small = silly::server_required_buffer_bytes(options);
    assert(small.ok);
    assert(small.bytes == 3020352);
    options.server_timing_enabled = false;
    assert(silly::server_required_buffer_bytes(options).bytes == 3019584);
    options.server_timing_enabled = true;
    options.send_informational = silly::SendInformational.All;
    options.protocols = silly::ListenerProtocols.Http1AndHttp2 {
        tls_provider: 1,
        limits: silly::Http2Limits {
            max_streams: 4,
            ..
        },
        ..
    };
    assert(silly::server_required_buffer_bytes(options).bytes == 7280192);
    print("timing checked owner budgets verified");
}

fn::main() {
    server_timing_test::policy_selection();
    server_timing_test::policy_limits();
    server_timing_test::arithmetic();
    server_timing_test::work_counts();
    server_timing_test::checked_budget();
    server_timing_test::shared_clocks();
    print("server timing policy selection and unequal phase arithmetic passed");
}
