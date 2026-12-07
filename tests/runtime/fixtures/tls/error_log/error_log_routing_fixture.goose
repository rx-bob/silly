namespace error_log_routing_fixture;

import quill from "../../../../../vendors/quill";
import silly from "../../../../..";
import tls from "../../../../../tls";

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

fn initialize(seed: i64, owner: silly::Owner) -> silly::NoState {
    return silly::NoState {
    };
}

fn define(router: silly::Router<Route>&, state: silly::NoState&) {
    router.get("/", Route.Home);
    router.post("/", Route.Home);
}

fn handle(ctx: silly::Context<silly::NoState, silly::NoStream> & , route: Route) {
    ctx.text(200, "ok");
}

fn lifecycle(state: silly::NoState&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    return silly::HookResult.Ok;
}

thread_fn worker(start: silly::WorkerStart, seed: i64) {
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

fn verify_held_port(port: i32, access: quill::Logger, errors: quill::Logger) -> i32 {
    var state = silly::NoState {
    };
    let held = silly::serve<Route>(silly::ServerOptions {
            log_selection: silly::ServerLog.Borrowed {
                logger: access,
            },
            error_log: silly::ErrorLog.Borrowed {
                logger: errors,
            },
            port: port,
            ..
        }, state, define, handle);
    assert(!held.ok);
    assert(held.error == silly::ServerError.Listen);
    assert(held.system_error != 0);
    return held.system_error;
}

fn::main() {
    let argv = args();
    assert(argv.len == 5);
    var access = error_log_routing_fixture::open_log(argv[3]);
    var errors = error_log_routing_fixture::open_log(argv[4]);
    var listener = silly_transport::listen("127.0.0.1", 0, 128);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor).count as i32;
    let system_error = error_log_routing_fixture::verify_held_port(port, access, errors);

    var context = silly_tls::prepare(argv[1], argv[2]);
    assert(context.handle != 0);
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let thread = thread_spawn(error_log_routing_fixture::stop_waiter, wake.writer.fd);
    print(str(port, " ", system_error));
    flush_stdout();

    let options = silly::RuntimeOptions {
        listener_tls_provider: [silly_tls::dispatch(), 0, 0, 0],
        listener_tls_context: [context.handle, 0, 0, 0],
        worker: silly::WorkerOptions {
            log_selection: silly::ServerLog.Borrowed {
                logger: access,
            },
            error_log: silly::ErrorLog.Borrowed {
                logger: errors,
            },
            handshake_timeout_ms: 3000,
            handshakes_max: 2,
            ..
        },
        ..
    };
    let result = silly::run_runtime(options, listener.descriptor, wake.reader, 0, error_log_routing_fixture::worker);
    assert(thread_wait(thread));
    silly_transport::close(wake.writer);
    assert(result.ok);
    assert(result.drain == silly::DrainStatus.Complete);
    silly_tls::free_context(context);
    quill::close(errors);
    quill::close(access);
}
