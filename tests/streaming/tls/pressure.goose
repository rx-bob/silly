// A stopped TCP reader exhausts finite transport capacity and pauses the real producer.
namespace pressure;

import quill from "../../../vendors/quill";
import silly from "../../../";
import tls from "../../../tls";

import os;
import std;

extern fn pressure_provider(provider: i64) -> i64;

extern fn pressure_fragment_records(context: i64) -> i32;

extern fn pressure_blocked() -> i64;

var releases: i64 = 0;
struct App {
    started: bool = false
}
struct State {
    emitted: i64 = 0,
    cancelled: bool = false
}
enum Route {
    Flood,
    Snapshot
}
type Context = silly::Context<App, State>;
struct Started {
    value: bool = true
}
struct Began {
    value: bool = true
}
struct Released {
    calls: i64
}
struct Finished {
    outcome: silly::TransferOutcome
}
struct Stopped {
    ok: bool
}

fn define(router: silly::Router<Route>&, app: App&) {
    router.get("/flood", Route.Flood);
    router.get("/snapshot", Route.Snapshot);
}

fn handle(ctx: Context&, route: Route) {
    if route == Route.Snapshot {
        ctx.text(200, str(pressure_blocked()));
        return;
    }
    assert(ctx.stream(200, State {
        }, silly::StreamOptions {
            pending_bytes_max: 4096,
            ..
        })
        == silly::ResponseError.None);
}

fn step(state: State&, event: silly::StreamEvent, out: silly::ChunkWriter&) -> silly::StreamStep {
    if event == silly::StreamEvent.Cancelled {
        assert(!state.cancelled);
        state.cancelled = true;
        releases += 1;
        assert(qput(Released {
                calls: state.emitted
            }));
        return silly::StreamStep.Done;
    }
    assert(event == silly::StreamEvent.Ready);
    if state.emitted == 1024 {
        releases += 1;
        return silly::StreamStep.Done;
    }
    state.emitted += 1;
    let bytes: u8[4096] = [(state.emitted % 251)as u8; 4096];
    assert(silly::append(out, bytes));
    return silly::StreamStep.Chunk {
        flush: false,
        next: silly::Wake.Ready
    };
}

fn lifecycle(app: App&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    match event {
        Start _ => {
            assert(!app.started);
            app.started = true;
            assert(qput(Started {
                }));
        },
        HandlerFinished done => {
            if done.completion.data.target == "/flood" {
                assert(qput(Began {
                    }));
            }
        },
        TransferFinished done => {
            if done.completion.data.target == "/flood" {
                assert(qput(Finished {
                        outcome: done.completion.data.transfer
                    }));
            }
        },
        _ => {
        },
    }
    return silly::HookResult.Ok;
}

fn serve(listener: i32, wake: i32, context: i64) {
    releases = 0;
    var app = App {
    };
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    define(router, app);
    let provider = pressure_provider(silly_tls::dispatch());
    let options = silly::ServerOptions {
        tls_provider: provider,
        tls_context: context,
        limits: silly::Limits {
            body_bytes_max: 0,
            output_bytes_max: 64,
            ..
        },
        connections_max: 2,
        response_head_bytes_max: 512,
        buffer_bytes_max: 8 * 1024 * 1024,
        work_bytes_per_turn: 4096,
        accepts_per_turn: 2,
        dispatches_per_turn: 2,
        poll_timeout_ms: 10,
        idle_timeout_ms: 60000,
        handshakes_max: 2,
        write_timeout_ms: 60000,
        ..
    };
    let result = silly::run_prepared_stream_server<Route, App, State>(options,
        silly_transport::Descriptor {
            fd: listener
        }, silly_transport::Descriptor {
            fd: wake
        },
        silly::prepare(router), app, handle, step, lifecycle);
    assert(qput(Stopped {
            ok: result.ok
        }));
}

fn descriptor(number: const u8[:]) -> silly_transport::Descriptor {
    var fd: i32 = 0;
    for digit in number {
        assert(digit >= '0');
        assert(digit <= '9');
        fd = fd * 10 + (digit - '0');
    }
    return silly_transport::Descriptor {
        fd: fd
    };
}

fn::main() {
    let argv = args();
    assert(argv.len == 5);
    var context = silly_tls::prepare(argv[1], argv[2]);
    assert(context.handle != 0);
    assert(pressure::pressure_fragment_records(context.handle) == 1);
    qlimit<pressure::Started>(1);
    qlimit<pressure::Began>(8);
    qlimit<pressure::Finished>(8);
    qlimit<pressure::Released>(8);
    qlimit<pressure::Stopped>(1);
    pressure::serve(pressure::descriptor(argv[3]).fd, pressure::descriptor(argv[4]).fd, context.handle);
    let stopped, done = qpoll<pressure::Stopped>();
    assert(done);
    assert(stopped.ok);
    assert(pressure::releases == 1);
    let transfer, present = qpoll<pressure::Finished>();
    assert(present);
    if transfer.outcome == silly::TransferOutcome.Delivered {
        print("delivered");
    } else {
        assert(transfer.outcome == silly::TransferOutcome.Cancelled);
        print("cancelled");
    }
    silly_tls::free_context(context);
}
