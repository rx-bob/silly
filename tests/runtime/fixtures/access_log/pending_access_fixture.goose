namespace pending_access_fixture;

import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

extern fn tls_runtime_wait_stop() -> i64;

extern fn pending_access_gate_create() -> i64;

extern fn pending_access_gate_reset(gate: i64) -> i32;

extern fn pending_access_gate_wait(gate: i64) -> i32;

extern fn pending_access_gate_release(gate: i64) -> i32;

extern fn pending_access_gate_destroy(gate: i64);

thread_fn stop_waiter(fd: i32) {
    pending_access_fixture::tls_runtime_wait_stop();
    silly_transport::notify(silly_transport::Descriptor {
            fd: fd
        });
}

enum Route {
    Home
}

struct Config {
    directory: u8[..1024] = [],
    gate: i64 = 0,
}

fn initialize(seed: Config, owner: silly::Owner) -> Config {
    return seed;
}

fn define(router: silly::Router<Route>&, state: Config&) {
    let path = str("|echo $$ >> ", state.directory, "/access.pid; cat >> ", state.directory,
        "/access.log");
    router.access_log(silly::AccessLog {
            path: path,
            format: "%m %s %b",
            has_format: true
        });
    router.get("/", Route.Home);
    router.post("/", Route.Home);
}

fn handle(ctx: silly::Context<Config, silly::NoStream> & , route: Route) {
    silly::respond_text(ctx, 200, "ok");
}

fn lifecycle(state: Config&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    match event {
        Stop _ => {
            if state.gate != 0 {
                assert(pending_access_fixture::pending_access_gate_wait(state.gate) == 0);
            }
        },
        _ => {
        },
    }
    return silly::HookResult.Ok;
}

thread_fn worker(start: silly::WorkerStart, seed: Config) {
    silly::run_runtime_worker<pending_access_fixture::Route>(start, seed,
        pending_access_fixture::initialize, pending_access_fixture::define,
        pending_access_fixture::handle, pending_access_fixture::lifecycle);
}

fn pipe_error(directory: const u8[:], mode: const u8[:]) -> silly::ErrorLog {
    let command = if mode == "broken" {
        str("echo $$ >> ", directory, "/error.pid; exit 0")
    } else if mode == "stalled" {
        str("echo $$ >> ", directory, "/error.pid; exec sleep 60")
    } else {
        str("echo $$ >> ", directory, "/error.pid; cat >> ", directory, "/error.log")
    };
    return silly::error_log_pipe(command);
}

fn options(directory: const u8[:], timeout: i64, mode: const u8[:]) -> silly::RuntimeOptions {
    return silly::RuntimeOptions {
        workers: 1,
        shutdown_timeout_ms: timeout,
        worker: silly::WorkerOptions {
            log_config: quill::Config {
                format: quill::Format.Json,
                output: quill::Output.Stderr,
                async: true,
                ..
            },
            error_log: pending_access_fixture::pipe_error(directory, mode),
            connections_max: 4,
            accepts_per_turn: 4,
            idle_timeout_ms: 10000,
            poll_timeout_ms: 10,
            ..
        },
        ..
    };
}

fn run_one(label: const u8[:], directory: const u8[:], gate: i64,
    timeout: i64, mode: const u8[:]) -> silly::ServerResult {
    var config = pending_access_fixture::Config {
        directory: [],
        gate: gate,
    };
    config.directory.append(directory);
    var listener = silly_transport::listen("127.0.0.1", 0, 128);
    assert(listener.status == silly_transport::IoStatus.Ready);
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let thread = thread_spawn(pending_access_fixture::stop_waiter, wake.writer.fd);
    print(str(label, " ", silly_transport::local_port(listener.descriptor).count));
    flush_stdout();
    let result = silly::run_runtime(pending_access_fixture::options(directory, timeout, mode),
        listener.descriptor, wake.reader, config, pending_access_fixture::worker);
    assert(thread_wait(thread));
    silly_transport::close(wake.writer);
    return result;
}

fn::main() {
    let argv = args();
    if argv.len == 3 {
        let mode = argv[2];
        assert(mode == "broken" || mode == "stalled");
        let directory = str(argv[1], "/", mode);
        let result = pending_access_fixture::run_one(mode, directory, 0, 3000, mode);
        assert(result.ok);
        assert(result.drain == silly::DrainStatus.Complete);
        print("done");
        flush_stdout();
    } else {
        assert(argv.len == 2);
        let first_directory = str(argv[1], "/first");
        let second_directory = str(argv[1], "/second");
        let gate = pending_access_fixture::pending_access_gate_create();
        assert(gate != 0);
        defer pending_access_fixture::pending_access_gate_destroy(gate);
        assert(pending_access_fixture::pending_access_gate_reset(gate) == 0);

        let first = pending_access_fixture::run_one("first", first_directory, gate, 0, "cooperative");
        assert(!first.ok);
        assert(first.drain == silly::DrainStatus.Incomplete);
        print("pending");
        flush_stdout();
        pending_access_fixture::tls_runtime_wait_stop();
        assert(pending_access_fixture::pending_access_gate_release(gate) == 0);
        var pending = first.pending;
        let resumed = silly::resume_shutdown(pending, 10000);
        assert(resumed.ok);
        assert(resumed.drain == silly::DrainStatus.Complete);
        print("resumed");
        flush_stdout();

        let second = pending_access_fixture::run_one("second", second_directory, 0, 5000,
            "cooperative");
        assert(second.ok);
        assert(second.drain == silly::DrainStatus.Complete);
        print("done");
        flush_stdout();
    }
}
