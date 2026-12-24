namespace silly;

import std;

import src.handlers.state;
import src.http.parser.http_head_types;
import src.http.parser.http_request_line;
import src.http.response.wire_transfer;
import src.observability.access_log.format;
import src.observability.access_log.telemetry;
import src.observability.access_log.types;
import src.request.headers.header_index;
import src.request.headers.headers;
import src.routing.server.route_driver;
import src.routing.types.access_log_plan;
import src.routing.types.route_types;
import src.runtime.core.runtime_routes;
import src.runtime.lifecycle.lifecycle_driver;
import src.runtime.lifecycle.lifecycle_types;
import src.server.access_log.capture;
import src.server.access_log.tls_capture;
import src.server.connection.connection;
import src.server.connection.server_errors;
import src.server.core.server_options;
import src.server.io.server_body;
import src.server.proxy_protocol.types;
import src.streaming.core.stream_driver;

fn driver_access_plan(driver: NoState&) -> AccessLogPlan {
    return AccessLogPlan {
    };
}

fn driver_access_plan<R>(driver: RoutePlan<R>&) -> AccessLogPlan {
    return driver.access_log;
}

fn driver_access_plan<R, A>(driver: RouteDriver<R, A> & ) -> AccessLogPlan {
    return driver_access_plan(driver.plan);
}

fn driver_access_plan<R, A>(driver: LifecycleDriver<R, A> & ) -> AccessLogPlan {
    return driver_access_plan(driver.plan);
}

fn driver_access_plan<R, A, S>(driver: StreamDriver<R, A, S> & ) -> AccessLogPlan {
    return driver_access_plan(driver.lifecycle);
}

fn driver_canonical_host(driver: NoState&, selection: HostSelection) -> const u8[:] {
    return "";
}

fn driver_canonical_host<R>(driver: RoutePlan<R>&, selection: HostSelection) -> const u8[:] {
    if selection.binding_id >= 0 && selection.binding_id < driver.host_bindings.len {
        let binding = driver.host_bindings[selection.binding_id];
        return driver.bytes[binding.key_start..binding.key_start + binding.key_bytes];
    }
    return "";
}

fn driver_canonical_host<R, A>(driver: RouteDriver<R, A> & , selection: HostSelection) -> const u8[:] {
    return driver_canonical_host(driver.plan, selection);
}

fn driver_canonical_host<R, A>(driver: LifecycleDriver<R, A> & , selection: HostSelection) -> const u8[:] {
    return driver_canonical_host(driver.plan, selection);
}

fn driver_canonical_host<R, A, S>(driver: StreamDriver<R, A, S> & , selection: HostSelection) -> const u8[:] {
    return driver_canonical_host(driver.lifecycle, selection);
}

fn start_access_capture<D>(connection: Connection&, driver: D&) {
    start_access_capture_with(connection, driver, silly_transport::silly_native_access_clock,
        silly_transport::silly_native_access_timestamp, silly_transport::silly_native_access_peer);
}

fn start_access_capture_with<D, Clock, Timestamp, Peer>(connection: Connection&, driver: D&) {
    let plan = driver_access_plan(driver);
    if plan.declarations.len == 0 {
        return;
    }
    connection.access_selection = effective_access_logs(plan, connection.host_selection, "");
    if (plan.fields & ACCESS_FIELD_DURATION) != 0 {
        connection.access_started_us = Clock();
    }
    if (plan.fields & ACCESS_FIELD_T) != 0 {
        var timestamp: u8[64] = [0; 64];
        let count = Timestamp(timestamp);
        connection.access_timestamp.append(timestamp[..count]);
    }
    if (connection.access_selection.fields & ACCESS_FIELD_H) != 0 {
        if connection.client_addr.origin != PeerOrigin.None {
            if connection.client_addr.text.len > 0 {
                connection.access_peer.append(connection.client_addr.text);
            }
        } else {
            var peer: u8[64] = [0; 64];
            let count = Peer(connection.socket.fd, peer);
            connection.access_peer.append(peer[..count]);
        }
    }
}

fn snapshot_access_line(connection: Connection&, input: u8[:]) {
    if connection.access_selection.ids.len == 0 || connection.scan.request_line_end < 0
        || connection.access_method_bytes > 0 || connection.access_line_bytes > 0 {
            return;
    }
    if (connection.access_selection.fields & (ACCESS_FIELD_M | ACCESS_FIELD_R)) == 0 {
        return;
    }
    let line = parse_request_line(input[..connection.scan.request_line_end]);
    if line.result == HeadResult.Complete {
        if (connection.access_selection.fields & ACCESS_FIELD_M) != 0 {
            connection.access_method_bytes = line.method.len;
        }
        if (connection.access_selection.fields & ACCESS_FIELD_R) != 0 {
            connection.access_line_bytes = connection.scan.request_line_end;
        }
    }
}

fn select_access_capture<D>(connection: Connection&, driver: D&, parsed: const ParsedHead&,
    index: HeaderIndexEntry[:], buffers: const ConnectionBuffers&, admission: BodyAdmission) {
        let plan = driver_access_plan(driver);
        if plan.declarations.len == 0 {
            if status_prometheus_active(buffers.hooks.status_source) {
                capture_access_authority(connection, parsed, index, buffers.input);
            }
            return;
        }
        let route_id = if admission.selection == CompletionSelection.Generated {
            admission.policy_route_id
        } else {
            admission.route_id
        };
        let path_valid = admission.route_result == RouteMatchResult.Matched
            || admission.route_result == RouteMatchResult.GeneratedOptions
            || admission.route_result == RouteMatchResult.MethodNotAllowed
            || admission.route_result == RouteMatchResult.NotFound;
        let target = if path_valid {
            parsed.target
        } else {
            ""
        };
        connection.access_selection = effective_access_logs(plan, connection.host_selection, target, route_id);
        if (connection.access_selection.fields & ACCESS_FIELD_M) != 0 {
            connection.access_method_bytes = parsed.method.len;
        }
        if (connection.access_selection.fields & ACCESS_FIELD_R) != 0 {
            connection.access_line_bytes = connection.scan.request_line_end;
        }
        if (connection.access_selection.fields & ACCESS_FIELD_H) != 0 && connection.access_peer.len == 0 {
            if connection.client_addr.origin != PeerOrigin.None {
                if connection.client_addr.text.len > 0 {
                    connection.access_peer.append(connection.client_addr.text);
                }
            } else {
                var peer: u8[64] = [0; 64];
                let count = silly_transport::silly_native_access_peer(connection.socket.fd, peer);
                connection.access_peer.append(peer[..count]);
            }
        }
        if (connection.access_selection.fields & ACCESS_FIELD_V) != 0
            || status_prometheus_active(buffers.hooks.status_source) {
                capture_access_authority(connection, parsed, index, buffers.input);
        }
        if (connection.access_selection.fields & ACCESS_FIELD_HEADERS) != 0 {
            let retained = buffers.access_headers;
            assert(retained.len >= index.len);
            for entry in index {
                retained[entry.field_index] = entry.source;
            }
            connection.access_header_count = index.len;
        }
    }

fn enqueue_access_record(registry: i64, sink_id: i64, data: const u8[:]) -> bool {
    return silly_transport::access_log_sink_enqueue(registry, sink_id, data);
}

fn emit_access_records<D, Q>(connection: Connection&, driver: D&, hooks: HookState&) {
    emit_access_records_with(connection, driver, hooks, Q, render_access_log_into);
}

fn emit_access_records_with<D, Q, Render>(connection: Connection&, driver: D&, hooks: HookState&) {
    emit_access_records_with_clock(connection, driver, hooks, Q, Render, silly_transport::silly_native_access_clock);
}

fn emit_access_records_with_clock<D, Q, Render, Clock>(connection: Connection&, driver: D&, hooks: HookState&) {
    let plan = driver_access_plan(driver);
    if connection.access_selection.ids.len == 0 || hooks.access_log_registry == 0 {
        return;
    }
    capture_http1_completion_telemetry(hooks, connection);
    capture_tls_telemetry(hooks, connection, connection.access_selection.fields);
    var duration: i64 = -1;
    if (connection.access_selection.fields & ACCESS_FIELD_DURATION) != 0 && connection.access_started_us >= 0 {
        duration = access_duration_us(connection.access_started_us, Clock());
    }
    let req_env = resolve_access_request_env(driver, connection.rewrite_leaf, connection.access_selection.fields);
    var lengths: i64[ACCESS_LOG_SELECTION_MAX] = [-2; ACCESS_LOG_SELECTION_MAX];
    for id in connection.access_selection.ids {
        let declaration = plan.declarations[id];
        let format_id = declaration.format_id;
        let start = format_id * ACCESS_LOG_RECORD_MAX;
        let scratch = hooks.access_render_bytes[start..start + ACCESS_LOG_RECORD_MAX];
        if lengths[format_id] == -2 {
            lengths[format_id] = render_access_record(scratch, connection, hooks,
                access_record_spec(plan, id, duration, req_env), Render);
        }
        if lengths[format_id] >= 0 {
            Q(hooks.access_log_registry, hooks.access_sink_ids[id], scratch[..lengths[format_id]]);
        } else {
            Q(hooks.access_log_registry, hooks.access_sink_ids[id], "");
        }
    }
}

fn account_access_payload(connection: Connection&, prior: WireCursor, next: WireCursor) {
    let delta = next.payload_sent - prior.payload_sent;
    if (connection.access_selection.fields & ACCESS_FIELD_B) != 0 && delta > 0 {
        connection.access_payload_bytes += delta;
    }
}

fn close_local_access_registry(owned: bool, registry: i64) {
    if owned {
        silly_transport::access_log_registry_close(registry);
    }
}

fn access_duration_us(start: i64, end: i64) -> i64 {
    return if start < 0 || end < start {
        -1
    } else {
        end - start
    };
}

fn render_access_record<Render>(scratch: u8[:], connection: Connection&, hooks: HookState&,
    spec: AccessRecordSpec) -> i64 {
        let head = access_head(connection, hooks);
        var fields: HeaderView[>..] = [];
        capture_access_header_views(connection, hooks, head, fields);
        let authority_start = connection.access_authority_start;
        let authority_end = authority_start + connection.access_authority_bytes;
        let telemetry: const AccessTelemetry? = if connection.slot >= 0
            && connection.slot < hooks.access_telemetry.len {
                hooks.access_telemetry[connection.slot]
        } else {
            null
        };
        let data = AccessLogData {
            peer: connection.access_peer,
            authority: head[authority_start..authority_end],
            method: head[..connection.access_method_bytes],
            request_line: head[..connection.access_line_bytes],
            timestamp: connection.access_timestamp,
            status: connection.completion.status,
            payload_bytes: connection.access_payload_bytes,
            duration_us: spec.duration,
            error: connection.first_request_failure,
            headers: fields,
            telemetry: telemetry,
            request_env: spec.request_env,
            ..
        };
        return Render(scratch, access_log_format_text(spec.plan, spec.id),
            spec.plan.formats[spec.plan.declarations[spec.id].format_id], data);
    }

fn access_head(connection: Connection&, hooks: HookState&) -> const u8[:] {
    if connection.slot < 0 || hooks.access_head_stride == 0 {
        return "";
    }
    let start = connection.slot * hooks.access_head_stride;
    return hooks.access_input[start..start + hooks.access_head_stride];
}

fn capture_access_header_views(connection: Connection&, hooks: HookState&, input: const u8[:],
    fields: HeaderView[>..]&) {
        if connection.access_header_count == 0 {
            return;
        }
        let start = connection.slot * hooks.access_header_stride;
        let retained = hooks.access_header_fields[start..start + connection.access_header_count];
        for entry in retained {
            fields.push(HeaderView {
                name: input[entry.name_start..entry.name_start + entry.name_bytes],
                value: input[entry.value_start..entry.value_start + entry.value_bytes],
            });
        }
    }

fn capture_access_authority(connection: Connection&, parsed: const ParsedHead&,
    index: HeaderIndexEntry[:], input: const u8[:]) {
        if parsed.target_form == TargetForm.Absolute {
            connection.access_authority_start = parsed.method.len + 1 + (if parsed.target_scheme == TargetScheme.Https {
                8
            } else {
                7
            });
            connection.access_authority_bytes = parsed.authority.len;
            return;
        }
        if parsed.target_form == TargetForm.Authority {
            connection.access_authority_start = parsed.method.len + 1;
            connection.access_authority_bytes = parsed.authority.len;
            return;
        }
        for entry in index {
            let field = entry.source;
            if header_name_equal(input[field.name_start..field.name_start + field.name_bytes], "Host") {
                var start = field.value_start;
                let end = field.value_start + field.value_bytes;
                while start < end && (input[start] == ' ' || input[start] == '\t') {
                    start += 1;
                }
                connection.access_authority_start = start;
                connection.access_authority_bytes = parsed.host.len;
                return;
            }
        }
    }

const ACCESS_HEADER_STORAGE_MAX = 16 * 1024 * 1024;

fn access_header_slots(options: ServerOptions, fields: i64) -> i64 {
    if (fields & ACCESS_FIELD_HEADERS) == 0 {
        return 0;
    }
    return min(options.limits.header_count_max, options.limits.head_bytes_max / 3);
}

fn access_owner_storage_valid(options: ServerOptions, access: AccessLogPlan) -> bool {
    if options.connections_max <= 0 {
        return false;
    }
    return access_header_slots(options, access.fields)
        <= ACCESS_HEADER_STORAGE_MAX / 32 / options.connections_max;
}

fn prepare_direct_access<D>(options: ServerOptions&, driver: D&) -> ServerResult {
    var access = driver_access_plan(driver);
    if access.declarations.len == 0 {
        return ServerResult {
            ok: true,
            ..
        };
    }
    if !access_owner_storage_valid(options, access) {
        return ServerResult {
            ok: false,
            error: ServerError.InvalidOptions,
            stage: ServerStage.Startup,
            message: "access header storage limit exceeded",
            ..
        };
    }
    if !ensure_access_log_registry(options) {
        return ServerResult {
            ok: false,
            error: ServerError.AccessLogSink,
            stage: ServerStage.Startup,
            message: "access log registry allocation failed",
            system_error: options.error_log_system_error,
            ..
        };
    }
    return open_access_log_sinks(access, options);
}

fn startup_server_options_failure(options: ServerOptions) -> ServerResult {
    return ServerResult {
        ok: false,
        error: if options.error_log_system_error != 0 {
            ServerError.AccessLogSink
        } else {
            ServerError.InvalidOptions
        },
        stage: ServerStage.Startup,
        message: if options.error_log_system_error != 0 {
            "cannot initialize error log pipe"
        } else {
            "invalid server options"
        },
        system_error: options.error_log_system_error,
        ..
    };
}

fn h2_capture_access<D>(request: H2RequestSlot&, connection: Connection&, driver: D&, parsed: ParsedHead,
    admission: BodyAdmission) {
        let plan = driver_access_plan(driver);
        if plan.declarations.len == 0 {
            return;
        }
        let route_id = if admission.selection == CompletionSelection.Generated {
            admission.policy_route_id
        } else {
            admission.route_id
        };
        let path_valid = admission.route_result == RouteMatchResult.Matched
            || admission.route_result == RouteMatchResult.GeneratedOptions
            || admission.route_result == RouteMatchResult.MethodNotAllowed
            || admission.route_result == RouteMatchResult.NotFound;
        request.access_selection = effective_access_logs(plan, admission.host,
            if path_valid {
                parsed.target
            } else {
                ""
            }, route_id);
        if (request.access_selection.fields & ACCESS_FIELD_DURATION) != 0 {
            request.access_started_us = silly_transport::silly_native_access_clock();
        }
        if (request.access_selection.fields & ACCESS_FIELD_T) != 0 {
            var timestamp: u8[64] = [0; 64];
            let count = silly_transport::silly_native_access_timestamp(timestamp);
            request.access_timestamp.append(timestamp[..count]);
        }
        if (request.access_selection.fields & ACCESS_FIELD_H) != 0 {
            if request.client_addr.origin != PeerOrigin.None {
                if request.client_addr.text.len > 0 {
                    request.access_peer.append(request.client_addr.text);
                }
            } else {
                var peer: u8[64] = [0; 64];
                let count = silly_transport::silly_native_access_peer(connection.socket.fd, peer);
                request.access_peer.append(peer[..count]);
            }
        }
    }

fn h2_emit_access_records<D>(request: H2RequestSlot&, request_slot: i64, connection_slot: i64,
    driver: D&, hooks: HookState&) {
        if request.access_selection.ids.len == 0 || hooks.access_log_registry == 0 {
            return;
        }
        let plan = driver_access_plan(driver);
        h2_capture_emit_telemetry(hooks, request_slot, connection_slot, request, request.access_selection.fields);
        let parsed = h2_request_head(request.headers).parsed;
        var cookie: u8[>..] = [];
        var fields: HeaderView[>..] = [];
        h2_request_views(request.headers, parsed, cookie, fields);
        let line = str(parsed.method, " ", parsed.target, " HTTP/2");
        let duration = access_duration_us(request.access_started_us, silly_transport::silly_native_access_clock());
        let telemetry: const AccessTelemetry? = if request_slot >= 0
            && request_slot < hooks.h2_access_telemetry.len {
                hooks.h2_access_telemetry[request_slot]
        } else if connection_slot >= 0 && connection_slot < hooks.access_telemetry.len {
            hooks.access_telemetry[connection_slot]
        } else {
            null
        };
        let data = AccessLogData {
            peer: request.access_peer,
            authority: parsed.host,
            method: parsed.method,
            request_line: line,
            timestamp: request.access_timestamp,
            status: if request.response_started {
                request.completion.status as i64
            } else {
                0
            },
            payload_bytes: request.response_sent,
            duration_us: duration,
            error: if request.cancelled {
                "reset"
            } else {
                ""
            },
            headers: fields,
            telemetry: telemetry,
            request_env: resolve_access_request_env(driver, request.rewrite_leaf, request.access_selection.fields),
        };
        var lengths: i64[ACCESS_LOG_SELECTION_MAX] = [-2; ACCESS_LOG_SELECTION_MAX];
        for id in request.access_selection.ids {
            let format_id = plan.declarations[id].format_id;
            let start = format_id * ACCESS_LOG_RECORD_MAX;
            let scratch = hooks.access_render_bytes[start..start + ACCESS_LOG_RECORD_MAX];
            if lengths[format_id] == -2 {
                lengths[format_id] = render_access_log_into(scratch, access_log_format_text(plan, id),
                    plan.formats[format_id], data);
            }
            if lengths[format_id] >= 0 {
                enqueue_access_record(hooks.access_log_registry, hooks.access_sink_ids[id],
                    scratch[..lengths[format_id]]);
            } else {
                enqueue_access_record(hooks.access_log_registry, hooks.access_sink_ids[id], "");
            }
        }
    }
