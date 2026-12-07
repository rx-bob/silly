namespace stream_access_fixture;

import quill from "../../../../../vendors/quill";
import silly from "../../../../..";

import std;

extern fn tls_runtime_wait_stop() -> i64;

thread_fn stop_waiter(fd: i32) {
    tls_runtime_wait_stop();
    silly_transport::notify(silly_transport::Descriptor {
            fd: fd
        });
}

enum Route {
    Full,
    Legacy,
    Head,
    Cancel
}

struct Config {
    directory: u8[..1024] = [],
    owner: i64 = -1,
}

struct State {
    route: Route,
    calls: i64 = 0,
}

fn define(router: silly::Router<Route>&, state: Config&) {
    let path = str(state.directory, "/stream.log");
    router.access_log(silly::AccessLog {
            path: path,
            format: "%m %s %b",
            has_format: true
        });
    router.get("/full", Route.Full);
    router.get("/legacy", Route.Legacy);
    router.head("/head", Route.Head);
    router.get("/cancel", Route.Cancel);
}

fn handle(ctx: silly::Context<Config, State> & , route: Route) {
    assert(ctx.stream(200, State {
            route: route
        }, silly::StreamOptions {
            content_type: "application/octet-stream",
            pending_bytes_max: 16,
            ..
        }) == silly::ResponseError.None);
}

fn step(state: State&, event: silly::StreamEvent, out: silly::ChunkWriter&) -> silly::StreamStep {
    if event == silly::StreamEvent.Cancelled {
        assert(out.bytes.len == 0);
        return silly::StreamStep.Done;
    }
    assert(event == silly::StreamEvent.Ready);
    state.calls += 1;

    if state.route == Route.Cancel {
        if state.calls == 1 {
            assert(silly::append(out, "first"));
            return silly::StreamStep.Chunk {
                flush: true,
                next: silly::Wake.After {
                    delay_ms: 1000
                }
            };
        }
        return silly::StreamStep.Done;
    }

    if state.calls > 3 {
        return silly::StreamStep.Done;
    }
    let chunk = if state.calls == 1 {
        "one"
    } else if state.calls == 2 {
        "twenty"
    } else {
        "end!"
    };
    assert(silly::append(out, chunk));
    return silly::StreamStep.Chunk {
        flush: false,
        next: silly::Wake.After {
            delay_ms: 1
        }
    };
}

fn lifecycle(state: Config&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    return silly::HookResult.Ok;
}

fn::main() {
    let argv = args();
    assert(argv.len == 2);
    var config = stream_access_fixture::Config {
        directory: [],
    };
    config.directory.append(argv[1]);

    var listener = silly_transport::listen("127.0.0.1", 0, 128);
    assert(listener.status == silly_transport::IoStatus.Ready);
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let thread = thread_spawn(stream_access_fixture::stop_waiter, wake.writer.fd);
    print(silly_transport::local_port(listener.descriptor).count);
    flush_stdout();

    var entries: silly::RouteEntry<stream_access_fixture::Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<stream_access_fixture::Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    stream_access_fixture::define(router, config);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let result = silly::run_prepared_stream_server<stream_access_fixture::Route,
    stream_access_fixture::Config, stream_access_fixture::State>(
        silly::ServerOptions {
            log_config: quill::Config {
                level: quill::OFF,
                ..
            },
            connections_max: 4,
            accepts_per_turn: 4,
            ..
        }, listener.descriptor, wake.reader, plan, config,
        stream_access_fixture::handle, stream_access_fixture::step, stream_access_fixture::lifecycle);
    assert(thread_wait(thread));
    silly_transport::close(wake.writer);
    assert(result.ok);
}
