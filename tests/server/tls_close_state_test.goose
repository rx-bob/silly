namespace tls_close_state_test;

import quill from "../../vendors/quill";
import silly from "../../";

import std;

extern fn close_test_provider() -> i64;

extern fn close_test_releases() -> i64;

fn::main() {
    var connection = silly::Connection {
        tls_provider: tls_close_state_test::close_test_provider(),
        tls_session: 1,
        phase: silly::ConnectionPhase.Closing,
        active_ms: 100,
        ..
    };
    let options = silly::ServerOptions {
        write_timeout_ms: 500,
        ..
    };
    silly::drive_tls_close(connection);
    assert(connection.phase == silly::ConnectionPhase.Closing);
    assert(connection.tls_want == silly_transport::READ);
    assert(silly::connection_timeout(connection, options, 599) == silly::TimeoutKind.None);
    assert(silly::connection_timeout(connection, options, 600) == silly::TimeoutKind.Write);
    assert(silly::connection_wait_ms(connection, options, 599) == 1);
    silly::drive_tls_close(connection);
    assert(connection.phase == silly::ConnectionPhase.Free);
    assert(connection.tls_session == 0);
    assert(tls_close_state_test::close_test_releases() == 1);
    silly::release_connection(connection);
    assert(tls_close_state_test::close_test_releases() == 1);
    // A forced stop while close is blocked reclaims the session once; a recycled
    // connection starts with a new generation and does not retain the old want.
    connection = silly::Connection {
        tls_provider: tls_close_state_test::close_test_provider(),
        tls_session: 2,
        generation: 7,
        phase: silly::ConnectionPhase.Closing,
        ..
    };
    silly::drive_tls_close(connection);
    assert(connection.tls_want == silly_transport::READ);
    silly::release_connection(connection);
    silly::release_connection(connection);
    assert(tls_close_state_test::close_test_releases() == 1);
    connection = silly::Connection {
        generation: connection.generation + 1,
        phase: silly::ConnectionPhase.Reading,
        ..
    };
    assert(connection.generation == 8);
    assert(connection.tls_session == 0);
    assert(connection.tls_want == 0);
    print("tls close retry and deadline passed");
}
