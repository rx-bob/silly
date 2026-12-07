namespace error_log_routing_fixture;

import quill from "../../../../../vendors/quill";
import silly from "../../../../..";
import tls from "../../../../../packages/tls";

import os;
import std;

import tls.tls;

extern fn tls_runtime_wait_stop() -> i64;

thread_fn stop_waiter(fd: i32) {
    tls_runtime_wait_stop();
    silly_transport::notify(silly_transport::Descriptor {
            fd: fd,
        });
}

enum Route {
    Home,
}

struct Config {
    raw_access_path: u8[512] = [0; 512],
    raw_access_len: i64 = 0,
}

fn initialize(seed: Config, owner: silly::Owner) -> Config {
    return seed;
}

fn define(router: silly::Router<Route>&, state: Config&) {
    router.access_log(silly::AccessLog {
            path: state.raw_access_path[..state.raw_access_len],
            format: "%m %s %b %{error}x",
            has_format: true,
        });
    router.get("/", Route.Home);
    router.post("/", Route.Home);
    router.scope("/closed") {
        area =>
        area.request_errors(silly::RequestErrorLog.Off);
        area.post("", Route.Home);
    };
}

fn handle(ctx: silly::Context<Config, silly::NoStream> & , route: Route) {
    ctx.text(200, "ok");
}

fn lifecycle(state: Config&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    return silly::HookResult.Ok;
}

thread_fn worker(start: silly::WorkerStart, seed: Config) {
    silly::run_runtime_worker<Route>(start, seed, initialize, define, handle, lifecycle);
}

fn open_log(path: u8[:]) -> quill::Logger {
    return quill::new(quill::Config {
            format: quill::Format.Json,
            output: quill::Output.File {
                path: path,
            },
            async: true,
            ..
        });
}

fn verify_held_port(port: i32, access: quill::Logger, errors: silly::ErrorLog,
    state: Config) -> i32 {
    let held = silly::serve<Route>(silly::ServerOptions {
            log_selection: silly::ServerLog.Borrowed {
                logger: access,
            },
            error_log: errors,
            port: port,
            ..
        }, state, define, handle);
    assert(!held.ok);
    assert(held.error == silly::ServerError.Listen);
    assert(held.system_error != 0);
    return held.system_error;
}

fn config_for_access(path: u8[:]) -> Config {
    let raw_access_path = str(path, ".formatted");
    var config = error_log_routing_fixture::Config {
        ..
    };
    config.raw_access_len = raw_access_path.len;
    for index in raw_access_path.len {
        config.raw_access_path[index] = raw_access_path[index];
    }
    return config;
}

fn runtime_options(access: quill::Logger, errors: silly::ErrorLog, context: i64,
    pipe_mode: bool) -> silly::RuntimeOptions {
    return silly::RuntimeOptions {
        listener_tls_provider: [silly_tls::dispatch(), 0, 0, 0],
        listener_tls_context: [context, 0, 0, 0],
        workers: if pipe_mode {
            2
        } else {
            1
        },
        accept_queue_max: if pipe_mode {
            8
        } else {
            16
        },
        worker: silly::WorkerOptions {
            log_selection: silly::ServerLog.Borrowed {
                logger: access
            },
            error_log: errors,
            connections_max: if pipe_mode {
                4
            } else {
                16
            },
            accepts_per_turn: if pipe_mode {
                4
            } else {
                16
            },
            handshake_timeout_ms: 3000,
            handshakes_max: 2,
            ..
        },
        ..
    };
}

fn::main() {
    let argv = args();
    assert(argv.len == 5 || argv.len == 7);
    let pipe_mode = argv.len == 7;
    var access = error_log_routing_fixture::open_log(argv[3]);
    var errors = error_log_routing_fixture::open_log(argv[4]);
    var error_route: silly::ErrorLog = silly::ErrorLog.Borrowed {
        logger: errors
    };
    if pipe_mode {
        error_route = silly::error_log_pipe(argv[5]);
    }
    var listener = silly_transport::listen("127.0.0.1", 0, 128);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor).count as i32;
    let config = error_log_routing_fixture::config_for_access(argv[3]);
    let system_error = error_log_routing_fixture::verify_held_port(port, access, error_route, config);

    var context = silly_tls::prepare(argv[1], argv[2]);
    assert(context.handle != 0);
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let thread = thread_spawn(error_log_routing_fixture::stop_waiter, wake.writer.fd);
    print(str(port, " ", system_error));
    flush_stdout();

    let options = error_log_routing_fixture::runtime_options(access, error_route, context.handle,
        pipe_mode);
    let result = silly::run_runtime(options, listener.descriptor, wake.reader, config,
        error_log_routing_fixture::worker);
    assert(thread_wait(thread));
    silly_transport::close(wake.writer);
    assert(result.ok);
    assert(result.drain == silly::DrainStatus.Complete);
    silly_tls::free_context(context);
    quill::close(errors);
    quill::close(access);
}
