// Native keep-alive benchmark fixture. Build once; select logging at runtime.
namespace quill_access_server;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

extern fn benchmark_install_signal(fd: i32) -> i32;

extern fn benchmark_restore_signal() -> i32;

enum Route {
    Root
}
struct App {
}

fn initialize(seed: i64, owner: silly::Owner) -> App {
    return App {
    };
}

fn routes(router: silly::Router<Route>&, app: App&) {
    router.get("/", Route.Root);
}

fn simple_routes(router: silly::Router<Route>&) {
    router.get("/", Route.Root);
}

fn simple_handle(ctx: silly::Context<silly::NoState, silly::NoStream> & , route: Route) {
    ctx.text(200, "ok");
}

fn handle(ctx: silly::Context<App, silly::NoStream> & , route: Route) {
    ctx.text(200, "ok");
}

fn lifecycle(app: App&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    return silly::HookResult.Ok;
}
thread_fn worker(start: silly::WorkerStart, seed: i64) {
    silly::run_runtime_worker<Route>(start, seed, initialize, routes, handle, lifecycle);
}

fn number(s: u8[:]) -> i64 {
    var result: i64 = 0;
    if s.len == 0 {
        return -1;
    }
    for c in s {
        if c < '0' || c > '9' || result > 65535 {
            return -1;
        }
        result = result * 10 + (c - '0');
    }
    return result;
}

fn::main() {
    let argv = args();
    if argv.len == 1 {
        return;
    }
    if argv.len != 7 || argv[1] != "--port" || argv[3] != "--workers" || argv[5] != "--logging" {
        exit(2);
    }
    let port = quill_access_server::number(argv[2]);
    let workers = quill_access_server::number(argv[4]);
    if port < 1 || port > 65535 || workers < 1 || workers > 4 || (argv[6] != "info" && argv[6] != "off") {
        exit(2);
    }
    var cfg = quill::Config {
        output: quill::Output.Stderr,
        async: true,
        ..
    };
    if argv[6] == "off" {
        cfg.level = quill::OFF;
    }
    var listener = silly_transport::listen("127.0.0.1", port as i32, 128);
    var wake = silly_transport::wake_pair();
    if listener.status != silly_transport::IoStatus.Ready || wake.status != silly_transport::IoStatus.Ready {
        exit(1);
    }
    if workers == 1 {
        quill_access_server::single(listener.descriptor, wake, cfg);
        return;
    }
    quill_access_server::multi(listener.descriptor, wake, cfg, workers);
}

fn multi(listener: silly_transport::Descriptor, wake: silly_transport::PairResult,
    cfg: quill::Config, workers: i64) {
    var signals = silly::install_shutdown_signals();
    if !signals.ok {
        exit(1);
    }
    let options = silly::RuntimeOptions {
        signal_token: signals.token,
        workers: workers,
        connections_max: 256,
        worker: silly::WorkerOptions {
            log_config: cfg,
            limits: silly::Limits {
                body_bytes_max: 65536,
                output_bytes_max: 65536,
                ..
            },
            connections_max: 16,
            ..
        },
        ..
    };
    var result = silly::run_runtime(options, listener, wake.reader, 0, quill_access_server::worker);
    while result.pending.active {
        result = silly::resume_shutdown(result.pending, 1000);
    }
    silly_transport::close(wake.writer);
    let restored = silly::uninstall_shutdown_signals(signals);
    if !result.ok || !restored {
        exit(1);
    }
}

fn single(listener: silly_transport::Descriptor, wake: silly_transport::PairResult, cfg: quill::Config) {
    if benchmark_install_signal(wake.writer.fd) != 0 {
        exit(1);
    }
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    simple_routes(router);
    let plan = silly::prepare(router);
    let options = silly::ServerOptions {
        log_config: cfg,
        ..
    };
    let result = silly::run_prepared_server(options, listener, wake.reader, plan,
        simple_handle);
    if benchmark_restore_signal() != 0 || !result.ok {
        exit(1);
    }
}
