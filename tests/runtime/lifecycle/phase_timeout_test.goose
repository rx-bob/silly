namespace phase_timeout_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn head_and_body() {
    let options = silly::ServerOptions {
        idle_timeout_ms: 1000,
        head_timeout_ms: 20,
        body_timeout_ms: 30,
        write_timeout_ms: 40,
        poll_timeout_ms: 100,
        ..
    };
    var connection = silly::Connection {
        phase: silly::ConnectionPhase.Reading,
        input_bytes: 1,
        active_ms: 119,
        phase_started_ms: 100,
        timed_phase: silly::ConnectionPhase.Reading,
        ..
    };
    assert(silly::connection_timeout(connection, options, 119) == silly::TimeoutKind.None);
    assert(silly::connection_wait_ms(connection, options, 119) == 1);
    assert(silly::connection_timeout(connection, options, 120) == silly::TimeoutKind.Head);
    connection.phase = silly::ConnectionPhase.ReadingBody;
    silly::sync_connection_phase(connection, 120);
    assert(connection.phase_started_ms == 120);
    connection.phase = silly::ConnectionPhase.Continue;
    silly::sync_connection_phase(connection, 125);
    assert(connection.phase_started_ms == 120);
    connection.phase = silly::ConnectionPhase.ReadingBody;
    connection.active_ms = 149;
    silly::sync_connection_phase(connection, 149);
    assert(silly::connection_wait_ms(connection, options, 149) == 1);
    assert(silly::connection_timeout(connection, options, 150) == silly::TimeoutKind.Body);
}

fn activity_and_execution() {
    let options = silly::ServerOptions {
        idle_timeout_ms: 10,
        write_timeout_ms: 40,
        poll_timeout_ms: 10,
        ..
    };
    var connection = silly::Connection {
        phase: silly::ConnectionPhase.Writing,
        active_ms: 100,
        ..
    };
    assert(silly::connection_timeout(connection, options, 120) == silly::TimeoutKind.None);
    assert(silly::connection_timeout(connection, options, 140) == silly::TimeoutKind.Write);
    connection.active_ms = 135;
    assert(silly::connection_timeout(connection, options, 140) == silly::TimeoutKind.None);
    connection.phase = silly::ConnectionPhase.Reading;
    assert(silly::connection_timeout(connection, options, 145) == silly::TimeoutKind.Idle);
    connection.phase = silly::ConnectionPhase.Executing;
    connection.execution_deadline = 142;
    assert(silly::connection_timeout(connection, options, 142) == silly::TimeoutKind.Execution);
    assert(silly::connection_wait_ms(connection, options, 142) == 0);
    connection.phase = silly::ConnectionPhase.Free;
    assert(silly::connection_timeout(connection, options, 999) == silly::TimeoutKind.None);
    connection.phase = silly::ConnectionPhase.Writing;
    assert(silly::connection_timeout(connection, options, 134) == silly::TimeoutKind.Write);
}

fn interim_write() {
    let options = silly::ServerOptions {
        idle_timeout_ms: 1000,
        body_timeout_ms: 100,
        write_timeout_ms: 20,
        ..
    };
    var connection = silly::Connection {
        phase: silly::ConnectionPhase.Continue,
        active_ms: 100,
        phase_started_ms: 100,
        timed_phase: silly::ConnectionPhase.ReadingBody,
        ..
    };
    assert(silly::connection_wait_ms(connection, options, 119) == 1);
    assert(silly::connection_timeout(connection, options, 120) == silly::TimeoutKind.Write);
    assert(silly::connection_timeout(connection, options, 200) == silly::TimeoutKind.Body);
}

fn terminal_write_deadline(logger: quill::Logger) {
    var connection = silly::Connection {
        phase: silly::ConnectionPhase.Writing,
        completion: silly::CompletionData {
            timeout: silly::TimeoutKind.Write,
            status: 200,
            ..
        },
        completion_pending: true,
        response_started: true,
        ..
    };
    var input: u8[64] = [0; 64];
    var head: u8[64] = [0; 64];
    var body: u8[64] = [0; 64];
    var request: u8[64] = [0; 64];
    var staging: u8[64] = [0; 64];
    var hooks = silly::HookState {
    };
    let buffers = silly::ConnectionBuffers {
        input: input,
        head: head,
        body: body,
        request: request,
        staging: staging,
        hooks: hooks,
    };
    let options = silly::ServerOptions {
        resolved_error_logger: logger,
        ..
    };
    silly::request_timeout(connection, buffers, options, silly::default_response_error);
    assert(connection.phase == silly::ConnectionPhase.Free);
    assert(connection.first_request_failure == "write_timeout");
}

fn interrupted_response(logger: quill::Logger, truncated: bool) -> i32 {
    var pair = silly_transport::wake_pair();
    assert(pair.status == silly_transport::IoStatus.Ready);
    var connection = silly::Connection {
        socket: pair.writer,
        phase: if truncated {
            silly::ConnectionPhase.ReadingBody
        } else {
            silly::ConnectionPhase.Writing
        },
        completion: silly::CompletionData {
            status: 200,
            ..
        },
        completion_pending: true,
        ..
    };
    pair.writer.fd = -1;
    var input: u8[64] = [0; 64];
    var head: u8[512] = [0; 512];
    var body: u8[128] = [0; 128];
    var request: u8[64] = [0; 64];
    var staging: u8[64] = [0; 64];
    var hooks = silly::HookState {
        error_logger: logger,
        ..
    };
    let buffers = silly::ConnectionBuffers {
        input: input,
        head: head,
        body: body,
        request: request,
        staging: staging,
        hooks: hooks,
    };
    if truncated {
        connection.completion.status = 0;
        silly::request_body_error(connection, buffers, silly::ServerOptions {
                resolved_error_logger: logger,
                ..
            }, silly::BodyStatus.Truncated, silly::default_response_error);
        assert(connection.first_request_failure == "body_truncated");
    } else {
        let reply = "HTTP/1.1 200 OK\r\n\r\n";
        silly::copy_server_bytes(head, reply);
        connection.head_bytes = reply.len;
    }
    var driver = silly::NoState {
    };
    silly::write_connection_observed(connection, head, body, 1, driver, hooks, silly::no_server_observer);
    assert(connection.phase == silly::ConnectionPhase.Writing);
    assert(connection.response_started);
    assert(connection.completion.wire_bytes == 1);
    assert(connection.head_sent == 1);
    interrupted_response_read_first_byte(pair.reader);
    silly_transport::close(pair.reader);
    silly::write_connection_observed(connection, head, body, 128, driver, hooks, silly::no_server_observer);
    assert(connection.phase == silly::ConnectionPhase.Free);
    assert(connection.completion.transfer == silly::TransferOutcome.Cancelled);
    assert(connection.completion.wire_bytes == 1);
    let expected = if truncated {
        "body_truncated"
    } else {
        "write_error"
    };
    assert(connection.first_request_failure == expected);
    assert(connection.completion.system_error != 0);
    return connection.completion.system_error;
}

fn interrupted_response_read_first_byte(reader: silly_transport::Descriptor) {
    var events: i32[1] = [0];
    assert(silly_transport::poll([reader.fd], [silly_transport::READ], events, 1000).count == 1);
    var byte: u8[1] = [0];
    let received = silly_transport::read(reader, byte);
    assert(received.status == silly_transport::IoStatus.Ready);
    assert(received.count == 1);
    assert(byte[0] == 'H');
}

fn terminal_records() {
    let path = str("/tmp/silly-phase-errors-", clock_ns(), ".log");
    var logger = quill::new(quill::Config {
            output: quill::Output.File {
                path: path
            },
            time: quill::Time.Off,
            ..
        });
    terminal_write_deadline(logger);
    let write_error = interrupted_response(logger, false);
    interrupted_response(logger, true);
    quill::close(logger);
    var records: u8[>..] = [];
    assert(read_file(path, records));
    delete_file(path);
    assert(find(records, "reason=write_timeout status=200") >= 0);
    assert(find(records, "reason=body_truncated status=400") >= 0);
    let error = find(records, str("reason=write_error status=200 system_error=", write_error));
    assert(error >= 0);
    assert(find(records[error + 1..], "reason=write_error") < 0);
    var count = 0;
    for index in records.len {
        if records[index] == '\n' {
            count += 1;
        }
    }
    assert(count == 3);
}

fn::main() {
    phase_timeout_test::head_and_body();
    phase_timeout_test::activity_and_execution();
    phase_timeout_test::interim_write();
    phase_timeout_test::terminal_records();
    var options = silly::ServerOptions {
    };
    options.head_timeout_ms = 0;
    assert(!silly::valid_server_options(options));
    options.head_timeout_ms = 1;
    options.body_timeout_ms = 0;
    assert(!silly::valid_server_options(options));
    options.body_timeout_ms = 1;
    options.write_timeout_ms = 0;
    assert(!silly::valid_server_options(options));
}
