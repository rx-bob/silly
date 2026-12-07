namespace tls_runtime_fixture;

import quill from "../../../../vendors/quill";
import silly from "../../../..";
import tls from "../../../../packages/tls";

import os;
import std;

import tls.tls;

extern fn tls_runtime_wait_stop() -> i64;
thread_fn stop_waiter(fd: i32) {
    tls_runtime_fixture::tls_runtime_wait_stop();
    silly_transport::notify(silly_transport::Descriptor {
            fd: fd
        });
}
enum Route {
    Home
}

fn initialize(seed: i64, owner: silly::Owner) -> silly::NoState {
    return silly::NoState {
    };
}

fn define(router: silly::Router<Route>&, state: silly::NoState&) {
    router.get("/", Route.Home);
}

fn handle(ctx: silly::Context<silly::NoState, silly::NoStream> & , route: Route) {
    ctx.text(200, str("listener:", ctx.request.listener_id));
}

fn lifecycle(state: silly::NoState&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    return silly::HookResult.Ok;
}
thread_fn worker(start: silly::WorkerStart, seed: i64) {
    silly::run_runtime_worker<Route>(start, seed, initialize, define, handle, lifecycle);
}

fn port(text: u8[:]) -> i32 {
    var result: i32 = 0;
    for digit in text {
        result = result * 10 + (digit - '0');
    }
    return result;
}

fn::main() {
    let argv = args();
    let context = silly_tls::prepare(argv[1], argv[2]);
    assert(context.handle != 0);
    var plain = silly_transport::listen("127.0.0.1", tls_runtime_fixture::port(argv[3]), 128);
    var secure = silly_transport::listen("127.0.0.1", tls_runtime_fixture::port(argv[4]), 128);
    var wake = silly_transport::wake_pair();
    assert(plain.status == silly_transport::IoStatus.Ready);
    assert(secure.status == silly_transport::IoStatus.Ready);
    var listeners: silly_transport::Descriptor[2] = [plain.descriptor, secure.descriptor];
    let options = silly::RuntimeOptions {
        listener_tls_provider: [0, silly_tls::dispatch(), 0, 0],
        listener_tls_context: [0, context.handle, 0, 0],
        ..
    };
    let thread = thread_spawn(tls_runtime_fixture::stop_waiter, wake.writer.fd);
    let result = silly::run_runtime_listeners(options, listeners, wake.reader, 0, tls_runtime_fixture::worker);
    assert(thread_wait(thread));
    silly_transport::close(wake.writer);
    assert(result.ok);
    assert(result.drain == silly::DrainStatus.Complete);
}
