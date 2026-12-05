namespace tls_admission_test;

import silly from "../../";

import std;

extern fn tls_admission_provider() -> i64;

extern fn tls_admission_created() -> i64;

extern fn tls_admission_released() -> i64;

extern fn tls_admission_retained() -> i64;

extern fn tls_admission_contexts_released() -> i64;
thread_fn failing_worker(start: silly::WorkerStart, seed: i64) {
    var wake = silly_transport::Descriptor {
        fd: start.wake
    };
    silly_transport::close(wake);
    silly::publish_worker_report(start.report_wake, silly::WorkerReport {
            owner: start.owner,
            ok: false,
            error: silly::ServerError.InvalidOptions,
            ..
        });
}

fn::main() {
    var budget = silly::WorkerOptions {
        connections_max: 1,
        accepts_per_turn: 1,
        ..
    };
    budget.listener_tls_provider[0] = tls_admission_test::tls_admission_provider();
    budget.listener_tls_context[0] = 1;
    let charged = silly::worker_buffer_bytes(budget);
    budget.listener_tls_provider[0] = 0;
    budget.listener_tls_context[0] = 0;
    assert(charged - silly::worker_buffer_bytes(budget) == silly::TLS_SESSION_BYTES);
    qlimit<silly::AcceptMessage<silly::IoOwner0>>(4);
    var slots: silly::Connection[2] = [silly::Connection {
        }; 2];
    let options = silly::ServerOptions {
        listener_tls_provider: [tls_admission_test::tls_admission_provider(), 0, 0, 0],
        listener_tls_context: [1, 0, 0, 0],
        connections_max: 2,
        accepts_per_turn: 2,
        handshake_timeout_ms: 10,
        handshakes_max: 1,
        ..
    };
    var old = silly_transport::wake_pair();
    assert(qput(silly::AcceptMessage<silly::IoOwner0> {
            accepted_ms: 10,
            fd: old.reader.fd,
            ..
        }));
    old.reader.fd = -1;
    silly::drain_worker_tls_accepts<silly::IoOwner0>(slots, options, 20);
    assert(tls_admission_test::tls_admission_created() == 0);
    var fresh = silly_transport::wake_pair();
    assert(qput(silly::AcceptMessage<silly::IoOwner0> {
            accepted_ms: 19,
            fd: fresh.reader.fd,
            ..
        }));
    fresh.reader.fd = -1;
    silly::drain_worker_tls_accepts<silly::IoOwner0>(slots, options, 20);
    assert(tls_admission_test::tls_admission_created() == 1);
    assert(slots[0].phase == silly::ConnectionPhase.Handshake && slots[0].accepted_ms == 19);
    var extra = silly_transport::wake_pair();
    assert(qput(silly::AcceptMessage<silly::IoOwner0> {
            accepted_ms: 20,
            fd: extra.reader.fd,
            ..
        }));
    extra.reader.fd = -1;
    silly::drain_worker_tls_accepts<silly::IoOwner0>(slots, options, 20);
    assert(tls_admission_test::tls_admission_created() == 1);
    silly::release_connection(slots[0]);
    silly::release_connection(slots[0]);
    assert(tls_admission_test::tls_admission_released() == 1);
    silly_transport::close(old.writer);
    silly_transport::close(fresh.writer);
    silly_transport::close(extra.writer);
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    var wake = silly_transport::wake_pair();
    let runtime = silly::RuntimeOptions {
        listener_tls_provider: [tls_admission_test::tls_admission_provider(), 0, 0, 0],
        listener_tls_context: [1, 0, 0, 0],
        ..
    };
    let failed = silly::run_runtime(runtime, listener.descriptor, wake.reader, 0, tls_admission_test::failing_worker);
    assert(!failed.ok && failed.drain == silly::DrainStatus.Complete);
    assert(tls_admission_test::tls_admission_retained() == 1);
    assert(tls_admission_test::tls_admission_contexts_released() == 1);
    silly_transport::close(wake.writer);
    print("owner TLS admission deadline and capacity passed");
}
