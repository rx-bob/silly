namespace tls_dispatch_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

extern fn tls_dispatch_fixture_provider() -> i64;

extern fn tls_dispatch_fixture_reads() -> i64;

extern fn tls_dispatch_fixture_writes() -> i64;

extern fn tls_dispatch_fixture_reset_handshakes();

fn handler(state: silly::NoState&, ctx: silly::BufferedContext&) {
}

fn ::main() {
    let options = silly::ServerOptions {
        limits: silly::Limits {
            head_bytes_max:   128,
            body_bytes_max:   0,
            output_bytes_max: 128,
            ..
        },
        connections_max:         1,
        response_head_bytes_max: 128,
        buffer_bytes_max:        1024,
        accepts_per_turn:        1,
        work_bytes_per_turn:     64,
        body_read_bytes_max:     64,
        ..
    };
    var slots: silly::Connection[1] = [silly::Connection {
        tls_provider: tls_dispatch_test::tls_dispatch_fixture_provider(),
        tls_session:  1,
        phase:        silly::ConnectionPhase.Writing,
        head_bytes:   3,
        active_ms:    10,
        ..
    }];
    var input:     u8[128] = [0; 128];
    var head:      u8[128] = [0; 128];
    var body:      u8[128] = [0; 128];
    var request:   u8[0]   = [];
    var staging:   u8[64]  = [0; 64];
    var fds:       i32[3]  = [-1; 3];
    var interests: i32[3]  = [0; 3];
    var events:    i32[3]  = [0; 3];
    var hooks = silly::HookState {
    };
    var storage = silly::ServerStorage {
        connections: slots,
        input:       input,
        head:        head,
        body:        body,
        request:     request,
        staging:     staging,
        fds:         fds,
        interests:   interests,
        events:      events,
        hooks:       hooks,
        ..
    };
    tls_dispatch_test::exercise(storage, options);
    tls_dispatch_test::failed_handshakes(storage, options, quill::DEBUG);
    tls_dispatch_test::failed_handshakes(storage, options, quill::INFO);
    tls_dispatch_test::failed_handshakes(storage, options, quill::OFF);
}

fn exercise(storage: silly::ServerStorage&, options: silly::ServerOptions) {
    var driver = silly::NoState {
    };
    let dummy = silly_transport::Descriptor {
    };
    silly::prepare_poll(storage, dummy, dummy);
    assert(storage.interests[2] == silly_transport::WRITE);
    storage.events[2] = silly_transport::WRITE;
    silly::service_connections(storage, options, 10, driver, tls_dispatch_test::handler,
        silly::default_response_error, silly::no_server_observer);
    assert(tls_dispatch_test::tls_dispatch_fixture_writes() == 1);
    assert(storage.connections[0].head_sent == 0);
    silly::prepare_poll(storage, dummy, dummy);
    assert(storage.interests[2] == silly_transport::READ);
    storage.events[2] = silly_transport::WRITE;
    silly::service_connections(storage, options, 10, driver, tls_dispatch_test::handler,
        silly::default_response_error, silly::no_server_observer);
    assert(tls_dispatch_test::tls_dispatch_fixture_writes() == 1);
    assert(storage.connections[0].head_sent == 0);
    storage.events[2] = silly_transport::READ;

    storage.connections[0].head_bytes = 4;
    silly::service_connections(storage, options, 10, driver, tls_dispatch_test::handler,
        silly::default_response_error, silly::no_server_observer);
    assert(tls_dispatch_test::tls_dispatch_fixture_writes() == 2);
    assert(storage.connections[0].head_sent == 3);
    storage.connections[0].phase = silly::ConnectionPhase.Reading;
    storage.connections[0].tls_want = 0;
    storage.connections[0].tls_operation = 0;
    storage.events[2] = silly_transport::READ;
    silly::prepare_poll(storage, dummy, dummy);
    silly::service_connections(storage, options, 10, driver, tls_dispatch_test::handler,
        silly::default_response_error, silly::no_server_observer);
    assert(tls_dispatch_test::tls_dispatch_fixture_reads() == 1);
    assert(storage.connections[0].input_bytes == 0);
    silly::prepare_poll(storage, dummy, dummy);
    assert(storage.interests[2] == silly_transport::WRITE);
    storage.events[2] = silly_transport::READ;
    silly::service_connections(storage, options, 10, driver, tls_dispatch_test::handler,
        silly::default_response_error, silly::no_server_observer);
    assert(tls_dispatch_test::tls_dispatch_fixture_reads() == 1);
    storage.events[2] = silly_transport::WRITE;
    silly::service_connections(storage, options, 10, driver, tls_dispatch_test::handler,
        silly::default_response_error, silly::no_server_observer);
    assert(tls_dispatch_test::tls_dispatch_fixture_reads() == 2);
    assert(storage.connections[0].input_bytes == 1);
    assert(tls_dispatch_test::tls_dispatch_fixture_writes() == 2);
    print("TLS poll direction dispatch passed");
}

fn failed_handshakes(storage: silly::ServerStorage&, options: silly::ServerOptions, level: quill::Level) {
    var logger = quill::new(quill::Config {
        level:  level,
        format: quill::Format.Json,
        output: quill::Output.Stderr,
        ..
    });
    var settings = options;
    settings.resolved_error_logger = logger;
    tls_dispatch_fixture_reset_handshakes();
    var driver = silly::NoState {
    };
    let slot .= storage.connections[0];
    slot = silly::Connection {
        tls_provider: tls_dispatch_fixture_provider(),
        tls_session:  1,
        phase:        silly::ConnectionPhase.Handshake,
        ..
    };
    silly::service_tls_handshake(slot, 1, logger);
    assert(slot.tls_want == silly_transport::READ);
    silly::service_tls_handshake(slot, 2, logger);
    assert(slot.tls_want == silly_transport::WRITE);
    silly::service_tls_handshake(slot, 3, logger);
    assert(slot.phase == silly::ConnectionPhase.Free);
    slot = silly::Connection {
        tls_provider: tls_dispatch_fixture_provider(),
        tls_session:  1,
        phase:        silly::ConnectionPhase.Handshake,
        ..
    };
    silly::service_connection(storage, settings, settings.handshake_timeout_ms + 1, driver, 0,
        handler, silly::default_response_error, silly::no_server_observer);
    assert(slot.phase == silly::ConnectionPhase.Free);
    slot = silly::Connection {
        tls_provider: tls_dispatch_fixture_provider(),
        tls_session:  1,
        phase:        silly::ConnectionPhase.Handshake,
        ..
    };
    silly::service_tls_handshake(slot, 1, logger);
    assert(slot.phase == silly::ConnectionPhase.Free);
    slot = silly::Connection {
        tls_provider: tls_dispatch_fixture_provider(),
        tls_session:  1,
        phase:        silly::ConnectionPhase.Handshake,
        ..
    };
    silly::service_tls_handshake(slot, 1, logger);
    assert(slot.tls_want == silly_transport::READ);
    silly::service_tls_handshake(slot, 2, logger);
    assert(slot.tls_want == silly_transport::WRITE);
    silly::service_tls_handshake(slot, 3, logger);
    assert(slot.phase == silly::ConnectionPhase.Reading);
    silly::release_connection(slot);
    quill::close(logger);
}
