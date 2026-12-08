namespace status_budget_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

enum Route {
    Status
}

fn step(state: i64&, event: silly::StreamEvent, out: silly::ChunkWriter&) -> silly::StreamStep {
    return silly::StreamStep.Done;
}

fn handle(ctx: silly::Context<i64, i64> & , route: Route) {
    ctx.serve_status();
}

fn observe(app: i64&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    app += 1;
    return silly::HookResult.Ok;
}

fn verify(plan: silly::RoutePlan<Route>, delta: i64) {
    var options = silly::ServerOptions {
        log_config: quill::Config {
            level: quill::OFF,
            ..
        },
        connections_max: 1,
        accepts_per_turn: 1,
        ..
    };
    options.status_modules = plan.status_modules;
    options.status_duration_stats = plan.status_duration_stats;
    let size = silly::server_required_buffer_bytes(options);
    assert(size.ok);
    options.buffer_bytes_max = size.bytes + delta;
    options.status_modules = 0;
    options.status_duration_stats = false;
    assert(silly::valid_server_options(options));
    var incoming = silly_transport::listen("127.0.0.1", 0, 16);
    var wake = silly_transport::wake_pair();
    assert(incoming.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);
    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    var observed: i64 = 0;
    let result = silly::run_prepared_stream_server<Route, i64, i64>(options, incoming.descriptor, wake.reader,
        plan, observed, handle, step, observe);
    silly_transport::close(wake.writer);
    if delta < 0 {
        assert(!result.ok);
        assert(result.error == silly::ServerError.InvalidOptions);
        assert(result.stage == silly::ServerStage.Startup);
        assert(observed == 0);
    } else {
        assert(result.ok);
        assert(observed == 2);
    }
}

fn::main() {
    var entries: silly::RouteEntry<status_budget_test::Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<status_budget_test::Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.status("/status", status_budget_test::Route.Status, silly::StatusOptions {
            duration_stats: true,
            ..
        });
    let plan = silly::prepare(router);
    status_budget_test::verify(plan, -1);
    status_budget_test::verify(plan, 0);
}
