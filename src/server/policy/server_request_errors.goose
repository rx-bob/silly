namespace silly;

import quill from "../../../vendors/quill";

import src.http.body.body_types;
import src.http.parser.http_head_types;
import src.http.parser.http_request_line;
import src.http.response.response_wire_types;
import src.response.response_errors;
import src.runtime.lifecycle.timeout_types;
import src.server.connection.connection;
import src.server.core.server_loop;
import src.server.core.server_options;
import src.server.io.server_body;
import src.server.io.server_buffers;

struct RequestFailureCodes {
    system_error: i32 = 0,
    transport_code: i64 = 0,
}

fn request_error<E>(connection: Connection&, buffers: ConnectionBuffers, options: ServerOptions,
    failure: ResponseFailure) {
    connection.close_after_reply = true;
    var wire = ResponseWireOptions {
        http_minor: connection.http_minor,
        close: true,
        ..
    };
    if connection.scan.request_line_end >= 0 {
        let line = parse_request_line(buffers.input[..connection.scan.request_line_end]);
        if line.result == HeadResult.Complete {
            wire.http_minor = line.http_minor;
            wire.request_method = line.method;
        }
    }
    render_reply(connection, buffers, options, wire, failure, E);
}

fn request_head_error<E>(connection: Connection&, buffers: ConnectionBuffers, options: ServerOptions,
    result: HeadResult) {
    request_error(connection, buffers, options, ResponseFailure {
            kind: ResponseFailureKind.RequestHead,
            status: head_status(result),
            head_error: result,
            ..
        }, E);
}

fn request_body_error<E>(connection: Connection&, buffers: ConnectionBuffers, options: ServerOptions,
    result: BodyStatus) {
    request_error(connection, buffers, options, ResponseFailure {
            kind: ResponseFailureKind.RequestBody,
            status: if result == BodyStatus.NeedOutput {
                413
            } else {
                body_status_code(result)
            },
            body_error: result,
            ..
        }, E);
}

fn request_eof<E>(connection: Connection&, buffers: ConnectionBuffers, options: ServerOptions) {
    if connection.phase == ConnectionPhase.Reading && connection.input_bytes == 0 {
        release_connection(connection);
        return;
    }
    let body = connection.phase == ConnectionPhase.ReadingBody;
    request_error(connection, buffers, options, ResponseFailure {
            kind: if body {
                ResponseFailureKind.RequestBody
            } else {
                ResponseFailureKind.RequestHead
            },
            status: 400,
            head_error: if body {
                HeadResult.Complete
            } else {
                HeadResult.Truncated
            },
            body_error: if body {
                BodyStatus.Truncated
            } else {
                BodyStatus.Complete
            },
            transport_status: silly_transport::IoStatus.Closed,
            ..
        }, E);
}

fn request_timeout<E>(connection: Connection&, buffers: ConnectionBuffers, options: ServerOptions) {
    if connection.completion.timeout == TimeoutKind.Handshake {
        handshake_failure(error_destination(options), "timeout", 0);
    }
    if connection.phase == ConnectionPhase.Executing {
        connection.completion.execution = ExecutionOutcome.Deadline;
        request_error(connection, buffers, options, ResponseFailure {
                timeout: connection.completion.timeout,
                kind: ResponseFailureKind.Timeout,
                status: 504,
                ..
            }, E);
    } else if (connection.phase == ConnectionPhase.Reading && connection.input_bytes > 0)
        || connection.phase == ConnectionPhase.ReadingBody {
        request_error(connection, buffers, options, ResponseFailure {
                timeout: connection.completion.timeout,
                kind: ResponseFailureKind.Timeout,
                status: 408,
                ..
            }, E);
    } else {
        if connection.completion.timeout == TimeoutKind.Write && connection.completion_pending {
            report_request_failure(connection, error_destination(options), "write_timeout", false,
                connection.completion.status, RequestFailureCodes {
                });
        }
        release_connection(connection);
    }
}

fn report_response_failure(connection: Connection&, destination: DiagnosticDestination,
    failure: const ResponseFailure&) {
    if failure.kind == ResponseFailureKind.Admission && failure.status == 404
        && connection.completion.selection == CompletionSelection.NotFound {
        return;
    }
    let reason = match failure.kind {
        RequestHead => match failure.head_error {
            Truncated => "head_truncated",
            RequestLineLimit => "request_line_limit",
            HeadLimit => "head_limit",
            HeaderLimit => "header_limit",
            UnsupportedMethod => "unsupported_method",
            UnsupportedBody => "unsupported_body",
            UnsupportedVersion => "unsupported_version",
            UnsupportedTransferCoding => "unsupported_transfer_coding",
            _ => "head_bad_request",
        },
        RequestBody => match failure.body_error {
            Truncated => "body_truncated",
            BadFraming => "body_bad_framing",
            Limit => "body_limit",
            NeedOutput => "body_limit",
            OverheadLimit => "body_overhead_limit",
            InvalidLimits => "body_invalid_limits",
            _ => "body_error",
        },
        MissingResponse => "missing_response",
        HandlerFailure => "handler_failure",
        Serialization => "serialization",
        Admission => match connection.completion.execution {
            QueueFull => "execution_queue_full",
            InputLimit => "execution_input_limit",
            OutputLimit => "execution_output_limit",
            Unavailable => "execution_unavailable",
            Abandoned => "execution_abandoned",
            _ => "admission_rejected",
        },
        Timeout => match failure.timeout {
            Head => "head_timeout",
            Body => "body_timeout",
            Execution => "execution_timeout",
            Write => "write_timeout",
            _ => if connection.phase == ConnectionPhase.Reading {
                "head_timeout"
            } else if connection.phase == ConnectionPhase.ReadingBody {
                "body_timeout"
            } else {
                "request_timeout"
            },
        },
        _ => "",
    };
    if reason.len == 0 {
        return;
    }
    let internal = failure.kind == ResponseFailureKind.MissingResponse
        || failure.kind == ResponseFailureKind.HandlerFailure || failure.kind == ResponseFailureKind.Serialization
        || failure.status == 500;
    report_request_failure(connection, destination, reason, internal, failure.status, RequestFailureCodes {
            system_error: failure.system_error,
            ..
        });
}

fn report_request_failure(connection: Connection&, logger: const quill::Logger&, reason: const u8[:],
    internal: bool, status: i32 = 0, codes: RequestFailureCodes = RequestFailureCodes {
    }) {
    report_request_failure_with(connection, logger, reason, internal, status, codes,
        format_request_failure, deliver_request_failure);
}

fn report_request_failure(connection: Connection&, destination: DiagnosticDestination, reason: const u8[:],
    internal: bool, status: i32, codes: RequestFailureCodes) {
    fn deliver(logger: const quill::Logger&, level: quill::Level, fields: const u8[:]) {
        deliver_server_diagnostic(destination, level, "request failure", fields);
    }
    report_request_failure_with(connection, destination.logger, reason, internal, status, codes,
        format_request_failure, deliver);
}

fn report_request_failure_with<F, D>(connection: Connection&, logger: const quill::Logger&, reason: const u8[:],
    internal: bool, status: i32, codes: RequestFailureCodes) {
    if connection.first_request_failure.len != 0 {
        return;
    }
    connection.first_request_failure.append(reason);
    let level = if internal {
        quill::ERROR
    } else {
        quill::WARN
    };
    if !connection.response_policy.emit_request_errors || !quill::enabled(logger, level) {
        return;
    }
    let event = F(logger, reason, status, codes.system_error, codes.transport_code,
        connection.completion.audit.request_id);
    D(logger, level, event.body);
}

fn format_request_failure(logger: const quill::Logger&, reason: const u8[:], status: i32,
    system_error: i32, transport_code: i64, request_id: const u8[:]) -> quill::Ev {
    var event = quill::Ev {
        fmt: logger.cfg.format,
        color: logger.use_color,
        body: [],
    };
    event.text("phase", "request");
    event.text("reason", reason);
    if status != 0 {
        event.int("status", status);
    }
    if system_error != 0 {
        event.int("system_error", system_error);
    }
    if transport_code != 0 {
        event.int("transport_code", transport_code);
    }
    if request_id.len > 0 {
        event.text("request_id", request_id);
    }
    return event;
}

fn deliver_request_failure(logger: const quill::Logger&, level: quill::Level, fields: u8[:]) {
    quill::deliver(logger, level, "request failure", fields);
}
