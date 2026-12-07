namespace tls_admission_test;

import quill from "../../../vendors/quill";
import silly from "../../..";
import test_helpers from "../../support/shared";

import std;

import test_helpers.web.body_socket_fixture;

let FAILING_TLS_CONTEXT = 2;

extern fn tls_admission_provider() -> i64;

extern fn tls_admission_created() -> i64;

extern fn tls_admission_released() -> i64;

extern fn tls_admission_retained() -> i64;

extern fn tls_admission_contexts_released() -> i64;
thread_fn failing_worker(start: silly::WorkerStart, seed: i64) {
    var wake = silly_transport::Descriptor {
        fd: start.wake,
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
    tls_admission_test::check_admission();
    tls_admission_test::check_drain();
    tls_admission_test::check_direct_admission();
    tls_admission_test::check_runtime_failure();
    print("owner TLS admission deadline and capacity passed");
}

fn check_admission() {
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
    var logger = quill::new(quill::Config {
            level: quill::INFO,
            format: quill::Format.Json,
            output: quill::Output.Stderr,
            ..
        });
    let options = silly::ServerOptions {
        resolved_error_logger: logger,
        listener_tls_provider: [tls_admission_test::tls_admission_provider(), 0, 0, 0],
        listener_tls_context: [1, 0, 0, 0],
        connections_max: 2,
        accepts_per_turn: 2,
        handshake_timeout_ms: 10,
        handshakes_max: 1,
        ..
    };
    offer_worker(slots, options, 10);
    assert(tls_admission_test::tls_admission_created() == 0);
    offer_worker(slots, options, 19);
    assert(tls_admission_test::tls_admission_created() == 1);
    assert(slots[0].phase == silly::ConnectionPhase.Handshake);
    assert(slots[0].accepted_ms == 19);
    offer_worker(slots, options, 20);
    assert(tls_admission_test::tls_admission_created() == 1);
    offer_worker(slots, options, 10);
    assert(tls_admission_test::tls_admission_created() == 1);
    silly::release_connection(slots[0]);
    silly::release_connection(slots[0]);
    assert(tls_admission_test::tls_admission_released() == 1);

    var failure_options = options;
    failure_options.listener_tls_context[0] = FAILING_TLS_CONTEXT;
    offer_worker(slots, failure_options, 20);
    assert(tls_admission_test::tls_admission_created() == 1);
    assert(slots[0].phase == silly::ConnectionPhase.Free);
    offer_worker(slots, options, 20);
    assert(tls_admission_test::tls_admission_created() == 2);
    assert(slots[0].phase == silly::ConnectionPhase.Handshake);
    silly::release_connection(slots[0]);

    offer_worker(slots, options, 10, 1);
    assert(slots[0].phase == silly::ConnectionPhase.Reading);
    silly::release_connection(slots[0]);
    quill::close(logger);
}

fn offer_worker(slots: silly::Connection[:], options: silly::ServerOptions, accepted: i64, listener: i64 = 0) {
    var pair = silly_transport::wake_pair();
    assert(qput(silly::AcceptMessage<silly::IoOwner0> {
            listener_id: listener,
            accepted_ms: accepted,
            fd: pair.reader.fd,
            ..
        }));
    pair.reader.fd = -1;
    silly::drain_worker_tls_accepts<silly::IoOwner0>(slots, options, 20);
    silly_transport::close(pair.writer);
}

fn check_drain() {
    var phases: silly::Connection[4] = [silly::Connection {
        }; 4];
    phases[0].phase = silly::ConnectionPhase.Handshake;
    phases[0].tls_provider = tls_admission_test::tls_admission_provider();
    phases[0].tls_session = 11;
    phases[1].phase = silly::ConnectionPhase.Reading;
    phases[1].tls_provider = tls_admission_test::tls_admission_provider();
    phases[1].tls_session = 12;
    phases[2].phase = silly::ConnectionPhase.Writing;
    phases[3].phase = silly::ConnectionPhase.Closing;
    var bytes: u8[0] = [];
    var numbers: i32[0] = [];
    var hooks = silly::HookState {
    };
    var storage = silly::ServerStorage {
        connections: phases,
        input: bytes,
        head: bytes,
        body: bytes,
        request: bytes,
        staging: bytes,
        fds: numbers,
        interests: numbers,
        events: numbers,
        hooks: hooks,
        ..
    };
    var driver = silly::NoState {
    };
    silly::drain_worker_connections(storage, driver, 0, silly::no_server_observer);
    assert(phases[0].phase == silly::ConnectionPhase.Free);
    assert(phases[1].phase == silly::ConnectionPhase.Free);
    assert(phases[2].phase == silly::ConnectionPhase.Writing);
    assert(phases[2].draining);
    assert(phases[3].phase == silly::ConnectionPhase.Closing);
    assert(phases[3].draining);
    assert(tls_admission_test::tls_admission_released() == 4);
}

fn check_direct_admission() {
    var logger = quill::new(quill::Config {
            level: quill::INFO,
            format: quill::Format.Json,
            output: quill::Output.Stderr,
            ..
        });
    let options = silly::ServerOptions {
        resolved_error_logger: logger,
        tls_provider: tls_admission_provider(),
        tls_context: 1,
        connections_max: 2,
        accepts_per_turn: 1,
        handshakes_max: 1,
        ..
    };
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor).count as i32;
    var slots: silly::Connection[2] = [silly::Connection {
        }; 2];
    var first = check_direct_admission_offer(slots, listener.descriptor, port, options);
    assert(slots[0].phase == silly::ConnectionPhase.Handshake);
    var second = check_direct_admission_offer(slots, listener.descriptor, port, options);
    assert(slots[1].phase == silly::ConnectionPhase.Free);
    silly::release_connection(slots[0]);
    var failure_options = options;
    failure_options.tls_context = FAILING_TLS_CONTEXT;
    var third = check_direct_admission_offer(slots, listener.descriptor, port, failure_options);
    assert(slots[0].phase == silly::ConnectionPhase.Free);
    var fourth = check_direct_admission_offer(slots, listener.descriptor, port, options);
    assert(slots[0].phase == silly::ConnectionPhase.Handshake);
    silly::release_connection(slots[0]);
    var plain_options = options;
    plain_options.tls_context = 0;
    plain_options.tls_provider = 0;
    var plain = check_direct_admission_offer(slots, listener.descriptor, port, plain_options);
    assert(slots[0].phase == silly::ConnectionPhase.Reading);
    silly::release_connection(slots[0]);
    silly_transport::close(plain);
    silly_transport::close(first);
    silly_transport::close(second);
    silly_transport::close(third);
    silly_transport::close(fourth);
    silly_transport::close(listener.descriptor);
    quill::close(logger);
}

fn check_direct_admission_offer(slots: silly::Connection[:], listener: silly_transport::Descriptor,
    port: i32, options: silly::ServerOptions) -> silly_transport::Descriptor {
    let client = body_socket::connect(port);
    let deadline = body_socket::now() + body_socket::DEADLINE_MS;
    while body_socket::now() < deadline {
        body_socket::ready(listener, silly_transport::READ, deadline);
        let result = silly::accept_connections(slots, listener, options, 10);
        if result.status == silly_transport::IoStatus.Ready {
            return client;
        }
        assert(result.status == silly_transport::IoStatus.WouldBlock
            || result.status == silly_transport::IoStatus.Interrupted);
    }
    abort("direct admission timed out");
}

fn check_runtime_failure() {
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    var wake = silly_transport::wake_pair();
    let runtime = silly::RuntimeOptions {
        listener_tls_provider: [tls_admission_test::tls_admission_provider(), 0, 0, 0],
        listener_tls_context: [1, 0, 0, 0],
        worker: silly::WorkerOptions {
            log_config: quill::Config {
                level: quill::OFF,
                ..
            },
            ..
        },
        ..
    };
    let failed = silly::run_runtime(runtime, listener.descriptor, wake.reader, 0, tls_admission_test::failing_worker);
    assert(!failed.ok);
    assert(failed.drain == silly::DrainStatus.Complete);
    assert(tls_admission_test::tls_admission_retained() == 1);
    assert(tls_admission_test::tls_admission_contexts_released() == 1);
    silly_transport::close(wake.writer);
}
