namespace tls_pending_fixture;

import quill from "../../../../vendors/quill";
import silly from "../../../..";
import tls from "../../../../packages/tls";

import os;
import std;

import tls.tls;

extern fn tls_pending_observer(provider: i64, blocked: i32) -> i64;

extern fn tls_pending_arm_handshake();

extern fn tls_pending_small_sendbuf(fd: i32);

extern fn tls_pending_set_epoch(epoch: i64);

extern fn tls_pending_epoch() -> i64;

extern fn tls_pending_draining();

extern fn tls_pending_started();

extern fn tls_pending_report();

extern fn tls_pending_restarted();

extern fn tls_pending_wait();

extern fn tls_pending_release();

extern fn tls_pending_command() -> i64;
enum Route {
    Inline,
    Block,
    Large
}

fn initialize(seed: i64, owner: silly::Owner) -> silly::NoState {
    return silly::NoState {
    };
}

fn define(router: silly::Router<Route>&, state: silly::NoState&) {
    router.get("/", Route.Inline);
    router.get("/large", Route.Large);
    router.get("/block", Route.Block, silly::RouteOptions {
            execution: silly::Execution.Lane {
                index: 0
            },
            ..
        });
}

fn handle(ctx: silly::Context<silly::NoState, silly::NoStream> & , route: Route) {
    if route == Route.Large {
        assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
        let chunk: u8[4096] = ['x'; 4096];
        for index in 2048 {
            assert(silly::append_body(ctx.response, chunk) == silly::ResponseError.None);
        }
        assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
        tls_pending_started();
        return;
    }
    if route == Route.Block {
        tls_pending_started();
        tls_pending_wait();
    }
    ctx.text(200, str("listener:", ctx.request.listener_id));
}

fn lifecycle(state: silly::NoState&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    return silly::HookResult.Ok;
}
thread_fn worker(start: silly::WorkerStart, seed: i64) {
    tls_pending_fixture::tls_pending_set_epoch(start.control_epoch);
    silly::run_runtime_worker<Route>(start, seed, initialize, define, handle, lifecycle);
}
thread_fn lane(start: silly::LaneStart, seed: i64) {
    silly::run_executor_lane<Route>(start, seed, initialize, define, handle, lifecycle);
}
thread_fn control(fd: i32, immediate: bool, drain: bool) {
    if immediate {
        assert(tls_pending_fixture::tls_pending_command() == 'r');
        tls_pending_fixture::tls_pending_release();
        assert(tls_pending_fixture::tls_pending_command() == 's');
        silly_transport::notify(silly_transport::Descriptor {
                fd: fd
            });
    } else {
        if drain {
            assert(tls_pending_fixture::tls_pending_command() == 'h');
            tls_pending_fixture::tls_pending_arm_handshake();
        }
        assert(tls_pending_fixture::tls_pending_command() == 's');
        silly_transport::notify(silly_transport::Descriptor {
                fd: fd
            });
        if drain {
            while silly::runtime_control_stage(tls_pending_fixture::tls_pending_epoch()) != 1 {
            }
            tls_pending_fixture::tls_pending_draining();
        }
        assert(tls_pending_fixture::tls_pending_command() == 'r');
        tls_pending_fixture::tls_pending_release();
    }
}
thread_fn stop_again(fd: i32) {
    assert(tls_pending_fixture::tls_pending_command() == 's');
    silly_transport::notify(silly_transport::Descriptor {
            fd: fd
        });
}

fn port(text: u8[:]) -> i32 {
    var result: i32 = 0;
    for digit in text {
        result = result * 10 + (digit - '0');
    }
    return result;
}

fn settings(provider: i64, context: i64, drain: bool, zero: bool, stale: bool) -> silly::RuntimeOptions {
    return silly::RuntimeOptions {
        listener_tls_provider: [provider, 0, 0, 0],
        listener_tls_context: [context, 0, 0, 0],
        shutdown_timeout_ms: if drain {
            5000
        } else if zero {
            0
        } else {
            50
        },
        worker: silly::WorkerOptions {
            limits: silly::Limits {
                output_bytes_max: 8 * 1024 * 1024,
                ..
            },
            connections_max: if stale {
                1
            } else {
                4
            },
            accepts_per_turn: if stale {
                1
            } else {
                4
            },
            poll_timeout_ms: 10,
            ..
        },
        executor: silly::ExecutorOptions {
            lanes: 1,
            queue_max: 1,
            outstanding_per_owner: 2,
            task_timeout_ms: 10000,
            ..
        },
        ..
    };
}

fn::main() {
    let argv = args();
    var context = silly_tls::prepare(argv[1], argv[2]);
    assert(context.handle != 0);
    var listener = silly_transport::listen("127.0.0.1", tls_pending_fixture::port(argv[3]), 128);
    var wake = silly_transport::wake_pair();
    assert(listener.status == silly_transport::IoStatus.Ready);
    let drain = argv.len > 4 && argv[4] == "drain";
    let blocked = argv.len > 4 && (argv[4] == "blocked" || argv[4] == "zero");
    let zero = argv.len > 4 && argv[4] == "zero";
    let stale = argv.len > 4 && argv[4] == "stale";
    if blocked {
        tls_pending_fixture::tls_pending_small_sendbuf(listener.descriptor.fd);
    }
    let provider = tls_pending_fixture::tls_pending_observer(silly_tls::dispatch(), if blocked && !zero {
            1
        } else {
            0
        });
    let options = tls_pending_fixture::settings(provider, context.handle, drain, zero, stale);
    let immediate = argv.len > 4 && (argv[4] == "deliver" || stale);
    let thread = thread_spawn(tls_pending_fixture::control, wake.writer.fd, immediate, drain);
    var result = silly::run_runtime_with_executor(options, listener.descriptor, wake.reader, 0,
        tls_pending_fixture::worker, tls_pending_fixture::lane);
    if !immediate && !drain {
        assert(result.drain == silly::DrainStatus.Incomplete);
        assert(result.pending.active);
        silly_tls::free_context(context);
        tls_pending_fixture::tls_pending_report();
        tls_pending_fixture::tls_pending_wait();
        result = silly::resume_shutdown(result.pending, 10000);
    } else {
        silly_tls::free_context(context);
    }
    assert(result.drain == silly::DrainStatus.Complete);
    assert(thread_wait(thread));
    silly_transport::close(wake.writer);
    if !immediate && !drain && !blocked {
        tls_pending_fixture::restart(options, argv[1], argv[2], argv[3]);
    }
}

fn restart(options: silly::RuntimeOptions, certificate: const u8[:], key: const u8[:], port_text: const u8[:]) {
    var next_context = silly_tls::prepare(certificate, key);
    var next_listener = silly_transport::listen("127.0.0.1", tls_pending_fixture::port(port_text), 128);
    var next_wake = silly_transport::wake_pair();
    assert(next_context.handle != 0);
    assert(next_listener.status == silly_transport::IoStatus.Ready);
    var next_options = options;
    next_options.listener_tls_context[0] = next_context.handle;
    let next_thread = thread_spawn(tls_pending_fixture::stop_again, next_wake.writer.fd);
    tls_pending_fixture::tls_pending_restarted();
    let next_result = silly::run_runtime_with_executor(next_options, next_listener.descriptor, next_wake.reader, 0,
        tls_pending_fixture::worker, tls_pending_fixture::lane);
    assert(next_result.ok);
    assert(next_result.drain == silly::DrainStatus.Complete);
    assert(thread_wait(next_thread));
    silly_transport::close(next_wake.writer);
    silly_tls::free_context(next_context);
}
