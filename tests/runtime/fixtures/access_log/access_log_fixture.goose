namespace access_log_fixture;

import quill from "../../../../vendors/quill";
import silly from "../../../..";

import os;
import std;

extern fn tls_runtime_wait_stop() -> i64;

thread_fn stop_waiter(fd: i32) {
    tls_runtime_wait_stop();
    silly_transport::notify(silly_transport::Descriptor {
            fd: fd
        });
}

enum Route {
    Home
}

struct Config {
    directory: u8[..1024] = [],
    owner: i64 = -1,
}

fn initialize(seed: Config, owner: silly::Owner) -> Config {
    var state = seed;
    state.owner = owner.id;
    return state;
}

fn define(router: silly::Router<Route>&, state: Config&) {
    let file = str(state.directory, "/combined.log");
    let simple = str(state.directory, "/simple.log");
    let json = str(state.directory, "/access.json");
    let unix = str(state.directory, "/stream.sock");
    let pipe = str("|echo $$ >> ", state.directory, "/launches; exec cat >> ", state.directory, "/pipe.log");
    let json_format = str("{\"authority\":\"%V\",\"request\":\"%r\",\"status\":%s,\"body\":%b,",
        "\"duration\":%{duration}x,\"error\":\"%{error}x\",\"agent\":\"%{User-Agent}i\"}");
    router.access_log(file);
    router.access_log(silly::AccessLog {
            path: json,
            format: json_format,
            escape: silly::AccessLogEscape.JSON,
            ..
        });
    router.access_log(silly::AccessLog {
            path: simple,
            format: "%m %s %b",
            has_format: true
        });
    router.access_log(silly::AccessLog {
            path: unix,
            format: "%m %s %b",
            has_format: true
        });
    router.access_log(silly::AccessLog {
            path: pipe,
            format: "%m %s %b",
            has_format: true
        });
    router.host("primary") {
        host =>
        host.alias("localhost");
        let primary = str(state.directory, "/primary.log");
        host.access_log(silly::AccessLog {
                path: primary,
                format: "%m %s %b",
                ..
            });
        define_primary(host, state);
    };
    router.host("foreign") {
        host =>
        host.alias("foreign.local");
        let foreign_path = str(state.directory, "/foreign.log");
        host.access_log(silly::AccessLog {
                path: foreign_path,
                format: "%m %s %b",
                ..
            });
        host.get("/", Route.Home);
    };
    router.default_host("primary");
}

fn define_primary(router: silly::Router<Route>&, state: Config&) {
    router.get("/", Route.Home);
    router.head("/", Route.Home);
    router.post("/", Route.Home);
    router.scope("/closed") {
        area =>
        area.request_errors(silly::RequestErrorLog.Off);
        area.post("", Route.Home);
    };
    router.scope("/a") {
        a =>
        let path = str(state.directory, "/a.log");
        a.access_log(silly::AccessLog {
                path: path,
                format: "%m %s %b",
                has_format: true,
            });
        a.access_log(silly::AccessLog {
                path: path,
                format: "%m %s %b",
                has_format: true,
            });
        a.get("", Route.Home);
    };
    router.scope("/ab") {
        ab =>
        let path = str(state.directory, "/ab.log");
        ab.access_log(silly::AccessLog {
                path: path,
                format: "%m %s %b",
                has_format: true,
            });
        ab.head("", Route.Home);
    };
}

fn handle(ctx: silly::Context<Config, silly::NoStream> & , route: Route) {
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    let owner = str(ctx.app.owner);
    assert(silly::add_header(ctx.response, "X-Owner", owner) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, "ok") == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

fn lifecycle(state: Config&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    return silly::HookResult.Ok;
}

thread_fn worker(start: silly::WorkerStart, seed: Config) {
    silly::run_runtime_worker<Route>(start, seed, initialize, define, handle, lifecycle);
}

fn::main() {
    let argv = args();
    assert(argv.len == 3);
    var config = access_log_fixture::Config {
    };
    config.directory.append(argv[1]);
    var listener = silly_transport::listen("127.0.0.1", 0, 128);
    assert(listener.status == silly_transport::IoStatus.Ready);
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let thread = thread_spawn(access_log_fixture::stop_waiter, wake.writer.fd);
    print(silly_transport::local_port(listener.descriptor).count);
    flush_stdout();
    let result = if argv[2] == "runtime" {
        silly::run_runtime(silly::RuntimeOptions {
                workers: 2,
                worker: silly::WorkerOptions {
                    log_config: quill::Config {
                        level: quill::OFF,
                        ..
                    },
                    connections_max: 2,
                    accepts_per_turn: 2,
                    ..
                },
                ..
            }, listener.descriptor, wake.reader, config, access_log_fixture::worker)
    } else {
        var entries: silly::RouteEntry<access_log_fixture::Route>[>..] = [];
        var segments: silly::RouteSegment[>..] = [];
        var bytes: u8[>..] = [];
        var router = silly::Router<access_log_fixture::Route> {
            entries: entries,
            segments: segments,
            bytes: bytes,
            ..
        };
        access_log_fixture::define(router, config);
        let plan = silly::prepare(router);
        silly::run_prepared_server_with_lifecycle(silly::ServerOptions {
                log_config: quill::Config {
                    level: quill::OFF,
                    ..
                },
                connections_max: 4,
                accepts_per_turn: 4,
                ..
            }, listener.descriptor, wake.reader, plan, config,
            access_log_fixture::handle, access_log_fixture::lifecycle)
    };
    assert(thread_wait(thread));
    silly_transport::close(wake.writer);
    assert(result.ok);
    assert(argv[2] != "runtime" || result.drain == silly::DrainStatus.Complete);
}
