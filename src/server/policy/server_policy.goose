namespace silly;

import src.http.response.response_identity;
import src.policy.header_rewrite.header_rewrite;
import src.server.connection.connection;
import src.server.core.server_options;
import src.server.io.server_body;
import src.server.io.server_buffers;
import src.server.policy.server_request_errors;

fn consume_request_head_initialize_response_policy<D>(connection: Connection&, driver: D&) {
    connection.rewrite_failed = false;
    connection.response_policy.rewrite_leaf = 0;
    connection.response_policy.rewrite_final = global_header_rewrite(driver, HeaderRewritePhase.Final);
    connection.response_policy.rewrite_early = global_header_rewrite(driver, HeaderRewritePhase.Early);
    connection.response_policy.emit_request_errors = global_request_errors(driver);
    connection.response_policy.server_timing = global_server_timing(driver);
}

fn policy_error<E>(connection: Connection&, buffers: ConnectionBuffers, options: ServerOptions,
    status: i32, error: ResponseError = ResponseError.None) {
    request_error(connection, buffers, options, ResponseFailure {
            kind: ResponseFailureKind.Admission,
            status: status,
            error: error,
            ..
        }, E);
}

fn finish_policy_request<E>(connection: Connection&, buffers: ConnectionBuffers, options: ServerOptions,
    parsed: ParsedHead) -> bool {
    let policy = connection.response_policy;
    if policy.error != ResponseError.None {
        policy_error(connection, buffers, options, 500, policy.error, E);
        return true;
    }
    if policy.cors.early_status != 0 {
        if policy.cors.early_status >= 400 {
            policy_error(connection, buffers, options, policy.cors.early_status, E);
        } else {
            if parsed.framing == BodyFraming.Chunked || parsed.content_length > 0 {
                connection.close_after_reply = true;
            }
            connection.completion.selection = CompletionSelection.Generated;
            prepare_preflight(connection, buffers, options, parsed.http_minor, policy.cors.early_status);
        }
        return true;
    }
    if policy.method_not_allowed {
        policy_error(connection, buffers, options, 405, E);
        return true;
    }
    return false;
}

fn prepare_preflight(connection: Connection&, buffers: ConnectionBuffers, options: ServerOptions,
    minor: i32, status: i32) {
    var fields: HeaderField[>..] = [];
    var headers: u8[>..] = [];
    var output: u8[>..] = [];
    var response = Response {
        limits: options.limits,
        header_fields: fields,
        header_bytes: headers,
        output: output,
        ..
    };
    let started = begin_response(response, status);
    if started != ResponseError.None || prepare_response(response) != ResponseError.None {
        report_request_failure(connection, error_destination(options), "serialization", true, 500,
            RequestFailureCodes {
            });
        build_failure(connection, buffers, options, minor);
        return;
    }
    if apply_response_policy(response, connection.response_policy) != ResponseError.None {
        report_request_failure(connection, error_destination(options), "serialization", true, 500,
            RequestFailureCodes {
            });
        build_failure(connection, buffers, options, minor);
        return;
    }
    if apply_header_rewrite(response, connection.response_policy.rewrite_final) != ResponseError.None {
        report_request_failure(connection, error_destination(options), "serialization", true, 500,
            RequestFailureCodes {
            });
        build_failure(connection, buffers, options, minor);
        return;
    }
    if select_response_identity(response, buffers.identity, buffers.date_cache) != ResponseError.None {
        build_failure(connection, buffers, options, minor);
        return;
    }
    let error = stage_reply(connection, buffers, response, ResponseWireOptions {
            http_minor: minor,
            request_method: "OPTIONS",
            close: connection.close_after_reply,
            ..
        }, options.response_head_bytes_max);
    if error != ResponseError.None {
        report_request_failure(connection, error_destination(options), "serialization", true, 500,
            RequestFailureCodes {
            });
        build_failure(connection, buffers, options, minor);
    }
}
