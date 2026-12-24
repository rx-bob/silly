namespace silly;

import std;

import src.policy.response_policy;
import src.routing.redirect.redirect_dispatch;
import src.routing.redirect.redirect_types;
import src.server.access_log.capture;
import src.server.connection.connection;
import src.server.core.server_access_log;
import src.server.core.server_observer;
import src.server.core.server_options;
import src.server.io.server_body;
import src.server.io.server_buffers;
import src.server.io.server_io;
import src.server.policy.server_policy;
import src.server.policy.server_request_errors;

struct H1ParsedHead {
    parsed: ParsedHead,
    fields: HeaderView[:],
    index: HeaderIndexEntry[:],
}

fn begin_http1_body<D, H, E, O>(connection: Connection&, buffers: ConnectionBuffers,
    options: ServerOptions, head: H1ParsedHead, driver: D&) {
        let parsed = head.parsed;
        let fields = head.fields;
        let index = head.index;
        let host = effective_host_context(parsed, connection.listener_id, connection.tls_provider != 0);
        var resolved = RedirectResolved {
        };
        var admission = if driver_redirects_enabled(driver) {
            admit_resolved_redirect(driver, parsed, options.body_limits.bytes_max, host,
                error_destination(options), resolved)
        } else {
            body_admission(driver, parsed, options.body_limits.bytes_max, host)
        };
        let eff_parsed = apply_resolved_head(parsed, resolved);
        if parsed.method == "CONNECT" && !options.tunnel.enabled && admission.status == 0 {
            admission.complete_response = true;
            admission.streamed = false;
            admission.execution_lane = -1;
            admission.route_id = -1;
            admission.route_result = RouteMatchResult.MethodNotAllowed;
            admission.selection = CompletionSelection.Generated;
        }
        let auth_denied = !client_auth_scope_allowed(connection, driver, admission);
        if auth_denied {
            connection.rewrite_failed = false;
            admission = BodyAdmission {
                status: 421,
                cap: options.body_limits.bytes_max,
                host: admission.host,
                ..
            };
        }
        if !admission.streamed {
            admission.cap = min(admission.cap, options.limits.body_bytes_max);
        } else if !driver_streaming(driver) {
            admission.status = 501;
        }
        connection.execution_lane = admission.execution_lane;
        connection.completion.listener_id = connection.listener_id;
        connection.completion.scope = admission.host.scope;
        connection.completion.route_id = admission.route_id;
        connection.completion.raw_suffix_start = admission.raw_suffix_start;
        connection.completion.selection = admission.selection;
        connection.host_selection = admission.host;
        select_access_capture(connection, driver, parsed, index, buffers, admission);
        capture_http1_request_telemetry(buffers.hooks, connection, parsed, index, fields,
            driver_canonical_host(driver, connection.host_selection));
        if begin_http1_body_select_policy(connection, driver, eff_parsed, fields, admission, auth_denied) {
            request_error(connection, buffers, options, ResponseFailure {
                kind: ResponseFailureKind.Admission,
                status: 421,
                ..
            }, default_response_error);
            return;
        }
        if admission.status != 421 && admission.status != 400 {
            if connection.timing.len > 0 && connection.response_policy.server_timing != ServerTiming.Off
                && parsed.framing != BodyFraming.Chunked && parsed.content_length <= 0 {
                    connection.timing[0].body_ms = connection.timing[0].head_ms;
            }
            if finish_policy_request(connection, buffers, options, eff_parsed, E) {
                return;
            }
        }
        continue_request_body(connection, buffers, options, AdmittedHead {
            parsed: parsed,
            fields: fields,
            admission: admission,
        }, driver, H, E, O);
    }

fn begin_http1_body_select_policy<D>(connection: Connection&, driver: D&, parsed: ParsedHead,
    fields: HeaderView[:], admission: BodyAdmission, auth_denied: bool) -> bool {
        if auth_denied {
            connection.rewrite_failed = false;
            let selected_policy = resolve_response_policy(driver, parsed, fields, admission);
            connection.rewrite_leaf = selected_policy.rewrite_leaf;
            connection.response_policy = FlatResponsePolicyState {
                emit_request_errors: global_request_errors(driver),
                server_timing: global_server_timing(driver),
                ..
            };
            return true;
        }
        connection.rewrite_failed = false;
        let policy = resolve_response_policy(driver, parsed, fields, admission);
        connection.rewrite_leaf = policy.rewrite_leaf;
        connection.response_policy = if admission.status == 421 || admission.status == 400 {
            FlatResponsePolicyState {
                emit_request_errors: policy.emit_request_errors,
                server_timing: global_server_timing(driver),
                ..
            }
        } else {
            flat_response_policy(policy)
        };
        return false;
    }
