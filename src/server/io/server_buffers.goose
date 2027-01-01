namespace silly;

import std;

import src.http.response.response_identity;
import src.http3.session.options;
import src.observability.status.counters;
import src.policy.header_rewrite.header_rewrite;
import src.routing.error_doc.error_doc_stream;
import src.routing.redirect.redirect_dispatch;
import src.routing.redirect.redirect_types;
import src.routing.reproxy.reproxy_buffered;
import src.routing.reproxy.reproxy_headers;
import src.server.access_log.response_capture;
import src.server.connection.connection;
import src.server.core.server_executor;
import src.server.core.server_loop;
import src.server.core.server_observer;
import src.server.core.server_options;
import src.server.io.server_body;
import src.server.io.server_reply_stage;
import src.server.io.server_request;
import src.server.policy.server_request_errors;
import src.streaming.stream_flow.stream_stage;
import src.tunnel.tunnel;
import src.tunnel.tunnel_types;

type BufferedContext = Context<NoState, NoStream>;

checkfree fn copy_server_bytes(target: u8[:], source: u8[:]) {
    assert(target.len >= source.len);
    for index in source.len {
        target[index] = source[index];
    }
}

fn build_reply<D, H, E, O>(connection: Connection&, buffers: ConnectionBuffers, options: ServerOptions, driver: D&) {
    if !prefix_reply_pending(driver) {
        status_reply_timing(connection, buffers.hooks.status_source);
    }
    if connection.execution_lane >= 0 {
        let outcome = queue_execution(driver, connection, buffers);
        connection.completion.execution = outcome;
        if outcome == ExecutionOutcome.Queued {
            connection.phase = ConnectionPhase.Executing;
        } else if outcome == ExecutionOutcome.Abandoned && driver_control_epoch(driver) > 0
            && runtime_control_stage(driver_control_epoch(driver)) != 0 {
                release_connection(connection);
        } else {
            request_error(connection, buffers, options, ResponseFailure {
                kind: ResponseFailureKind.Admission,
                status: execution_status(outcome),
                ..
            }, E);
        }
        return;
    }
    let input = buffers.input[..connection.scan.head_bytes];
    var fields: HeaderView[>..] = [];
    var index: HeaderIndexEntry[>..] = [];
    let parsed = parse_head(input, fields, index, options.limits);
    if parsed.result != HeadResult.Complete {
        release_driver_reproxy(driver, connection.slot, -1);
        request_head_error(connection, buffers, options, parsed.result, E);
        return;
    }
    var resolved = RedirectResolved {
    };
    let eff_parsed = resolve_h1_dispatch_head(
        driver, connection.listener_id, connection.tls_provider != 0, parsed, resolved);
    let request = build_buffered_request(connection, buffers, eff_parsed, fields, index, driver);
    let delegated_host = driver_reproxy_host(driver, connection.slot, -1, eff_parsed.host);
    let wire_options = ResponseWireOptions {
        http_minor: parsed.http_minor,
        request_method: eff_parsed.method,
        close: connection.close_after_reply,
        orig_target: parsed.target,
        orig_host: parsed.host,
        delegated_host: delegated_host,
        ..
    };
    let failure = application_reply(connection, buffers, options, request, wire_options, driver, H, O);
    if failure.error != ResponseError.None {
        release_driver_reproxy(driver, connection.slot, -1);
        render_reply(connection, buffers, options, wire_options, failure, E);
    }
}

fn status_reply_timing(connection: Connection&, source: StatusSource?) {
    if !connection.streamed_input {
        status_h1_phase(source, connection, StatusPhaseSample {
            phase: 2,
            stamp: if connection.timing.len > 0 {
                connection.timing[0].body_ms
            } else {
                -1
            },
            ..
        });
    }
    status_h1_phase(source, connection, StatusPhaseSample {
        phase: 3,
        ..
    });
}

fn prepare_application_informational(connection: Connection&, options: ServerOptions,
    wire_options: ResponseWireOptions) {
        connection.informational.policy = options.send_informational;
        connection.informational.minor = wire_options.http_minor;
        connection.informational.cap = options.response_head_bytes_max;
        connection.informational.count_max = options.limits.header_count_max;
        connection.informational.bytes_max = options.limits.header_bytes_max;
        connection.informational.line_max = options.limits.header_line_bytes_max;
    }

fn application_reply<D, H, O>(connection: Connection&, buffers: ConnectionBuffers, options: ServerOptions,
    request: Request, wire_options: ResponseWireOptions, driver: D&) -> ResponseFailure {
        return application_reply_with(connection, buffers, options, request, wire_options, driver,
            H, O, select_application_response_identity);
    }

fn select_application_response_identity<D>(driver: D&, response: Response&,
    buffers: ConnectionBuffers) -> ResponseError {
        return select_response_identity(response, buffers.identity, buffers.date_cache);
    }

fn application_reply_response(
    limits: Limits,
    fields: HeaderField[>..]&, headers: u8[>..]&, output: u8[>..]&
) -> Response {
    return Response {
        limits: limits,
        header_fields: fields,
        header_bytes: headers,
        output: output,
        ..
    };
}

fn finish_application_tunnel(connection: Connection&, buffers: ConnectionBuffers,
    tunnel_accept: TunnelAccept&) -> ResponseFailure {
        let tunnels = buffers.tunnels;
        if !tunnels || !enter_tunnel_phase(tunnels, connection, tunnel_accept,
            buffers.head[..connection.head_bytes],
            buffers.staging[connection.staged_read..connection.staged_bytes], connection.turn_ms) {
                return ResponseFailure {
                    kind: ResponseFailureKind.Admission,
                    status: 503,
                    error: ResponseError.InvalidState,
                    ..
                };
            }
        return ResponseFailure {
            ..
        };
    }

fn observe_and_check_application_reply<D, O>(connection: Connection&, buffers: ConnectionBuffers,
    response: Response&, tunnel_accept: TunnelAccept&, driver: D&) -> ResponseFailure {
        observe_application_reply(connection, buffers.hooks, response, driver, O);
        let failure = check_application_reply_failure(
            connection, buffers, response, tunnel_accept, driver_streaming(driver));
        if failure.error != ResponseError.None || buffers.hooks.failure != HookResult.Ok {
            release_driver_reproxy(driver, connection.slot, -1);
        }
        return failure;
    }

fn application_reply_with<D, H, O, Select>(connection: Connection&, buffers: ConnectionBuffers,
    options: ServerOptions, request: Request, wire_options: ResponseWireOptions, driver: D&) -> ResponseFailure {
        var fields: HeaderField[>..] = [];
        var headers: u8[>..] = [];
        var output: u8[>..] = [];
        var response = application_reply_response(options.limits, fields, headers, output);
        prepare_application_informational(connection, options, wire_options);
        var interim = build_application_informational(driver, connection, buffers, wire_options);
        var app = default<NoState>();
        var tunnel_accept = default<TunnelAccept>();
        bind_application_reply_telemetry(connection, buffers.hooks, response, tunnel_accept, interim);
        let dispatch_req = driver_resume_reproxy_or_error_doc(driver, request);
        var ctx = BufferedContext {
            status_source: buffers.hooks.status_source,
            request: dispatch_req,
            response: response,
            app: app,
            informational_output: interim,
            audit: connection.completion,
            logger: options.resolved_logger,
            endpoint_cache: connection.endpoint_cache,
        };
        if !invoke_application_handler(driver, connection, options, ctx, tunnel_accept, H) {
            return default<ResponseFailure>();
        }
        let failure = observe_and_check_application_reply(
            connection, buffers, response, tunnel_accept, driver, O);
        if failure.error != ResponseError.None || buffers.hooks.failure != HookResult.Ok {
            return failure;
        }
        var policy_error = ResponseError.None;
        if !identity_deferred(driver, response) {
            if driver_reproxy_enabled(driver) || driver_error_docs_enabled(driver) {
                var rp_f: HeaderField[>..] = [];
                var rp_h: u8[>..] = [];
                var rp_o: u8[>..] = [];
                var rp_resp = application_reply_response(options.limits, rp_f, rp_h, rp_o);
                let rp_rc = apply_buffered_reproxy_and_error_doc(driver, connection, options,
                    request, response, rp_resp, H);
                if rp_rc == 2 {
                    return default<ResponseFailure>();
                } else if rp_rc == 1 {
                    copy_reproxy_response(response, rp_resp);
                }
            }
            if !identity_deferred(driver, response) {
                capture_http1_orig_response(buffers.hooks, connection, response);
                policy_error = apply_response_policy(response, connection.response_policy);
                if policy_error == ResponseError.None {
                    policy_error = apply_application_header_rewrite(connection, buffers.rewrite_plan, response);
                }
                if policy_error == ResponseError.None {
                    policy_error = Select(driver, response, buffers);
                }
                if policy_error == ResponseError.None {
                    policy_error = maybe_compress_buffered_response(driver, request, response);
                }
                if policy_error == ResponseError.None {
                    policy_error = maybe_activate_stream_compressor(driver, request, response);
                }
            }
        }
        if policy_error != ResponseError.None {
            release_tunnel_accept(tunnel_accept);
            return policy_failure_result(policy_error, connection.rewrite_failed);
        }
        let staged_wire = prepare_staged_wire(driver, request, response, wire_options, options, tunnel_accept);
        return finish_staged_application_reply(connection, buffers, response, tunnel_accept,
            stage_application_reply(driver, connection, buffers, response, staged_wire,
            options.response_head_bytes_max));
    }

fn maybe_activate_stream_compressor<D>(driver: D&, request: const Request&,
    response: Response&) -> ResponseError {
        if response.mode != ResponseBodyMode.Stream || !driver_compression_enabled(driver) {
            return ResponseError.None;
        }
        arm_driver_stream_compressor(driver, request);
        return activate_driver_stream_compressor(driver, request, response);
    }

fn maybe_arm_deferred_stream_compressor<D>(driver: D&, request: const Request&, response: Response&) {
    if response.mode == ResponseBodyMode.Stream && driver_compression_enabled(driver)
        && identity_deferred(driver, response) {
            arm_driver_stream_compressor(driver, request);
    }
}

fn invoke_application_handler<D, H>(driver: D&, connection: Connection&, options: ServerOptions,
    ctx: BufferedContext&, tunnel_accept: TunnelAccept&) -> bool {
        if !permit_inline(driver) {
            release_driver_reproxy(driver, connection.slot, -1);
            release_connection(connection);
            return false;
        }
        H(driver, ctx);
        if park_prefix_reply(driver, connection, options) {
            release_tunnel_accept(tunnel_accept);
            return false;
        }
        return true;
    }

fn build_application_informational<D>(driver: D&, connection: Connection&, buffers: ConnectionBuffers,
    wire_options: ResponseWireOptions) -> InformationalOffer {
        var offer = InformationalOffer {
            state: connection.informational,
            bytes: buffers.informational,
            rewrite_early: header_rewrite_program(
                buffers.rewrite_plan, connection.rewrite_leaf, HeaderRewritePhase.Early),
            request_env: request_env_view(buffers.rewrite_plan, connection.rewrite_leaf),
            orig_target: wire_options.orig_target,
            orig_host: wire_options.orig_host,
            delegated_host: wire_options.delegated_host,
            skip_acl: driver_has_active_error_doc(driver),
            skip_auth: driver_has_active_error_doc(driver),
        };
        bind_dos_offer(offer, buffers.hooks, connection.turn_ms, driver_has_active_error_doc(driver));
        return offer;
    }

fn policy_failure_result(error: ResponseError, rewrite_failed: bool) -> ResponseFailure {
    return ResponseFailure {
        kind: ResponseFailureKind.Serialization,
        error: error,
        rewrite_failed: rewrite_failed,
        ..
    };
}

fn apply_application_header_rewrite(connection: Connection&, rewrite_plan: HeaderRewritePlanView,
    response: Response&) -> ResponseError {
        let prog = header_rewrite_program(rewrite_plan, connection.rewrite_leaf, HeaderRewritePhase.Final);
        let err = apply_header_rewrite(response, prog);
        connection.rewrite_failed = err != ResponseError.None;
        return err;
    }

fn check_application_reply_failure(connection: Connection&, buffers: ConnectionBuffers,
    response: Response&, tunnel_accept: TunnelAccept&, streaming: bool) -> ResponseFailure {
        if buffers.hooks.failure != HookResult.Ok {
            release_tunnel_accept(tunnel_accept);
            return ResponseFailure {
                ..
            };
        }
        let failure = response_failure(response, streaming);
        if failure.error != ResponseError.None {
            release_tunnel_accept(tunnel_accept);
        }
        return failure;
    }

fn bind_application_reply_telemetry(connection: Connection&, hooks: HookState&,
    response: Response&, tunnel_accept: TunnelAccept&, interim: InformationalOffer&) {
        response.tunnel_accept .= tunnel_accept;
        response.access_telemetry_mask = connection.access_selection.fields;
        if connection.slot >= 0 && connection.slot < hooks.access_telemetry.len {
            interim.access_env .= hooks.access_telemetry[connection.slot].env;
            interim.access_telemetry_ref .= hooks.access_telemetry[connection.slot];
        }
    }

fn finish_staged_application_reply(connection: Connection&, buffers: ConnectionBuffers,
    response: Response&, tunnel_accept: TunnelAccept&, error: ResponseError) -> ResponseFailure {
        if error != ResponseError.None {
            release_tunnel_accept(tunnel_accept);
            return serialization_failure(error);
        }
        if connection.completion.selection == CompletionSelection.Generated {
            status_generated(buffers.hooks.status_source, response.status);
        }
        if tunnel_accept.selected {
            return finish_application_tunnel(connection, buffers, tunnel_accept);
        }
        return serialization_failure(error);
    }

fn serialization_failure(error: ResponseError) -> ResponseFailure {
    return ResponseFailure {
        kind: if error == ResponseError.None {
            ResponseFailureKind.None
        } else {
            ResponseFailureKind.Serialization
        },
        error: error,
        ..
    };
}

fn observe_application_reply<D, O>(connection: Connection&, hooks: HookState&, response: Response&, driver: D&) {
    connection.completion.status = response.status;
    connection.completion.handler_outcome = handler_outcome(response, RouteSelection.Matched);
    if connection.completion.selection == CompletionSelection.Matched || connection.completion.handler_ran {
        connection.completion.handler_ran = true;
        observe_server(driver, hooks, ServerEvent.HandlerFinished {
            completion: connection.completion,
        }, O);
    }
}

fn render_reply<E>(connection: Connection&, buffers: ConnectionBuffers, options: ServerOptions,
    wire_options: ResponseWireOptions, failure: ResponseFailure) {
        status_generated(buffers.hooks.status_source, failure.status);
        report_response_failure(connection, error_destination(options), failure);
        var fields: HeaderField[>..] = [];
        var headers: u8[>..] = [];
        var output: u8[>..] = [];
        var response = application_reply_response(options.limits, fields, headers, output);
        E(response, scoped_response_failure(connection, buffers.input, failure));
        if response_failure(response).error != ResponseError.None {
            build_failure(connection, buffers, options, wire_options.http_minor);
            return;
        }
        let minor = wire_options.http_minor;
        capture_http1_orig_response(buffers.hooks, connection, response);
        if apply_response_policy(response, connection.response_policy) != ResponseError.None
            || (!failure.rewrite_failed && !connection.rewrite_failed
            && apply_header_rewrite(response, header_rewrite_program(buffers.rewrite_plan,
            connection.rewrite_leaf, HeaderRewritePhase.Final)) != ResponseError.None)
            || select_response_identity(response, buffers.identity, buffers.date_cache) != ResponseError.None {
                build_failure(connection, buffers, options, minor);
                return;
        }
        var staged_wire = wire_options;
        staged_wire.http3_config = options.http3_config;
        let error = stage_reply(connection, buffers, response, staged_wire, options.response_head_bytes_max);
        if error != ResponseError.None {
            build_failure(connection, buffers, options, minor);
        }
    }

fn build_failure(connection: Connection&, buffers: ConnectionBuffers, options: ServerOptions,
    http_minor: i32 = 1) {
        connection.completion.status = 500;
        connection.close_after_reply = true;
        connection.head_bytes = 0;
        connection.terminal_bytes = 0;
        connection.terminal_sent = 0;
        connection.timing_pending = false;
        connection.body_bytes = 0;
        connection.head_sent = 0;
        connection.body_sent = 0;
        var fields: HeaderField[>..] = [];
        var headers: u8[>..] = [];
        var output: u8[>..] = [];
        var response = application_reply_response(options.limits, fields, headers, output);
        response.phase = ResponsePhase.Prepared;
        response.status = 500;
        var wire: u8[>..] = [];
        let cap = min(options.response_head_bytes_max, buffers.head.len);
        let wire_options = ResponseWireOptions {
            http_minor: http_minor,
            ..
        };
        if select_response_identity(response, buffers.identity, buffers.date_cache) == ResponseError.None {
            let plan = prepare_response_head(wire, response, wire_options, cap);
            if plan.error == ResponseError.None {
                copy_server_bytes(buffers.head, wire);
                connection.head_bytes = wire.len;
                connection.phase = ConnectionPhase.Writing;
                return;
            }
        }
        let minimal = str("HTTP/1.", http_minor,
            " 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        if minimal.len > cap {
            release_connection(connection);
            return;
        }
        copy_server_bytes(buffers.head, minimal);
        connection.head_bytes = minimal.len;
        connection.phase = ConnectionPhase.Writing;
    }

fn empty_reply(ctx: BufferedContext&, status: i32) {
    if begin_response(ctx.response, status) == ResponseError.None {
        prepare_response(ctx.response);
    }
}

fn scoped_response_failure(connection: Connection&, input: u8[:], failure: ResponseFailure) -> ResponseFailure {
    var scoped = failure;
    scoped.error_policy = connection.response_policy.error_policy;
    scoped.audit = connection.completion.audit;
    scoped.method.clear();
    scoped.target.clear();
    scoped.method_truncated = false;
    scoped.target_truncated = false;
    if connection.scan.request_line_end >= 0 {
        let parsed = parse_request_line(input[..connection.scan.request_line_end]);
        if parsed.result == HeadResult.Complete {
            scoped.method.append(parsed.method[..min(parsed.method.len, scoped.method.cap)]);
            scoped.target.append(parsed.target[..min(parsed.target.len, scoped.target.cap)]);
            scoped.method_truncated = parsed.method.len > scoped.method.cap;
            scoped.target_truncated = parsed.target.len > scoped.target.cap;
        }
    }
    return scoped;
}

fn connection_buffers(storage: ServerStorage&, options: ServerOptions, index: i64,
    rewrite_plan: HeaderRewritePlanView = HeaderRewritePlanView {
    }) -> ConnectionBuffers {
        let input_start = index * options.limits.head_bytes_max;
        let head_start = index * options.response_head_bytes_max;
        let body_start = index * options.limits.output_bytes_max;
        let request_start = index * options.limits.body_bytes_max;
        let staging_start = index * server_read_bytes(options);
        let access_start = index * storage.access_header_slots;
        let informational = storage.informational[min(storage.informational.len,
            index * server_h1_informational_capacity(options))..min(storage.informational.len, (index
            + 1) * server_h1_informational_capacity(options))];
        storage.connections[index].informational_bytes = informational;
        return ConnectionBuffers {
            input: storage.input[input_start..input_start + options.limits.head_bytes_max],
            head: storage.head[head_start..head_start + options.response_head_bytes_max],
            body: storage.body[body_start..body_start + options.limits.output_bytes_max],
            request: storage.request[request_start..request_start + options.limits.body_bytes_max],
            staging: storage.staging[staging_start..staging_start + server_read_bytes(options)],
            hooks: storage.hooks,
            identity: storage.http2.identity,
            date_cache: storage.http2.date_cache,
            informational: informational,
            access_headers: storage.access_headers[access_start..access_start + storage.access_header_slots],
            rewrite_plan: rewrite_plan,
            tunnels: storage.tunnels,
        };
    }
