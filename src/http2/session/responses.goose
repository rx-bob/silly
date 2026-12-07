namespace silly;

import std;

import src.http.response.response_wire_plan;
import src.http2.hpack.hpack;
import src.http2.session.requests;
import src.request.headers.headers;
import src.response.response;

fn h2_add_response_field(fields: hpack::HpackFields&, name: u8[:], value: u8[:]) -> bool {
    if fields.fields.len >= fields.fields.cap || name.len + value.len > fields.bytes.cap - fields.bytes.len {
        return false;
    }
    fields.fields.push(hpack::HpackField {
            name_offset: fields.bytes.len,
            name_length: name.len,
            value_offset: fields.bytes.len + name.len,
            value_length: value.len,
        });
    for byte in name {
        fields.bytes.push(header_lower(byte));
    }
    fields.bytes.append(value);
    return true;
}

struct H2ResponsePlan {
    error: ResponseError = ResponseError.None,
    body_bytes: i64 = 0,
    header_list_bytes: i64 = 0,
}

fn h2_encode_response(response: Response&, wire_options: ResponseWireOptions, peer_header_limit: i64,
    output: u8[..H2_HEADER_BLOCK_MAX]&) -> H2ResponsePlan {
    let wire = plan_response_wire(response, wire_options);
    var plan = H2ResponsePlan {
        error: wire.error,
        body_bytes: wire.body_bytes,
        ..
    };
    if plan.error != ResponseError.None {
        return plan;
    }
    var fields = hpack::HpackFields {
    };
    if !h2_add_response_field(fields, ":status", str(response.status)) {
        plan.error = ResponseError.HeaderBytesLimit;
        return plan;
    }
    if wire.content_length >= 0 && !h2_add_response_field(fields, "content-length", str(wire.content_length)) {
        plan.error = ResponseError.HeaderBytesLimit;
        return plan;
    }
    for field in response.header_fields {
        if !valid_response_offsets(field, response.header_bytes.len) {
            plan.error = ResponseError.InvalidHeader;
            return plan;
        }
    }
    for index in response.header_fields.len {
        let view = header_view(response.header_fields, response.header_bytes, index);
        var lowered: u8[..16384] = [];
        if view.name.len > lowered.cap {
            plan.error = ResponseError.HeaderBytesLimit;
            return plan;
        }
        for byte in view.name {
            lowered.push(header_lower(byte));
        }
        if !valid_header_name(view.name) || !valid_header_value(view.value) {
            plan.error = ResponseError.InvalidHeader;
            return plan;
        }
        if h2_forbidden_field(lowered) || lowered == "content-length" || lowered == "te"
            || h2_connection_named_field(response, lowered) {
            continue;
        }
        if !h2_add_response_field(fields, lowered, trim_http_space(view.value)) {
            plan.error = ResponseError.HeaderBytesLimit;
            return plan;
        }
    }
    plan.header_list_bytes = fields.bytes.len + fields.fields.len * 32;
    if hpack::encode(fields, output, peer_header_limit) != hpack::HpackResult.Ok {
        plan.error = ResponseError.HeaderBytesLimit;
    }
    return plan;
}

fn h2_connection_named_field(response: Response&, name: u8[:]) -> bool {
    for index in response.header_fields.len {
        let field = header_view(response.header_fields, response.header_bytes, index);
        if !header_name_equal(field.name, "Connection") {
            continue;
        }
        var start = 0;
        for end in field.value.len + 1 {
            if end < field.value.len && field.value[end] != ',' {
                continue;
            }
            if header_name_equal(name, trim_http_space(field.value[start..end])) {
                return true;
            }
            start = end + 1;
        }
    }
    return false;
}

fn h2_prepare_request<D>(request: H2RequestSlot&, connection: Connection&, options: ServerOptions, driver: D&) -> bool {
    let head = h2_request_head(request.headers);
    if head.parsed.result != HeadResult.Complete {
        return false;
    }
    let parsed = head.parsed;
    let admission, auth_denied = h2_admit_request(request, connection, options, driver, head);
    request.admission = admission;
    request.completion.listener_id = connection.listener_id;
    request.completion.http2 = true;
    request.completion.scope = admission.host.scope;
    request.completion.route_id = admission.route_id;
    request.completion.selection = admission.selection;
    request.completion.method.append(parsed.method[..min(request.completion.method.cap, parsed.method.len)]);
    request.completion.target.append(parsed.target[..min(request.completion.target.cap, parsed.target.len)]);
    request.completion.method_truncated = parsed.method.len > request.completion.method.cap;
    request.completion.target_truncated = parsed.target.len > request.completion.target.cap;
    var cookie: u8[>..] = [];
    var views: HeaderView[>..] = [];
    h2_request_views(request.headers, parsed, cookie, views);
    request.expectation = request_expectation(views);
    if request.admission.status == 0 && request.expectation == 417 {
        request.admission.status = 417;
    }
    request.policy = if auth_denied {
        ResponsePolicyState {
            emit_request_errors: global_request_errors(driver),
            ..
        }
    } else {
        resolve_response_policy(driver, parsed, views, admission)
    };
    h2_capture_access(request, connection, driver, parsed, admission);
    request.head_valid = true;
    return true;
}

fn h2_admit_request<D>(request: H2RequestSlot&, connection: Connection&, options: ServerOptions,
    driver: D&, head: H2RequestHead) -> BodyAdmission, bool {
    var limit_status: i32 = 0;
    if request.headers.fields.len > options.limits.header_count_max
        || request.headers.bytes.len > options.limits.header_bytes_max
        || request.headers.bytes.len > options.limits.head_bytes_max {
        limit_status = 431;
    }
    let parsed = head.parsed;
    if parsed.method.len + parsed.target.len + 1 > options.limits.request_line_bytes_max {
        limit_status = 414;
    }
    for field in request.headers.fields {
        if field.name_length + field.value_length + 2 > options.limits.header_line_bytes_max {
            limit_status = 431;
        }
    }
    let secure = parsed.target_scheme == TargetScheme.Https
        || (parsed.method == "CONNECT" && connection.tls_session != 0);
    let host = effective_host_context(parsed, connection.listener_id, secure);
    var admission = body_admission(driver, parsed, options.body_limits.bytes_max, host);
    let auth_denied = !client_auth_scope_allowed(connection, driver, admission);
    if auth_denied {
        admission = BodyAdmission {
            status: 421,
            cap: options.body_limits.bytes_max,
            host: admission.host,
            ..
        };
    } else if head.unsupported {
        admission = BodyAdmission {
            status: 501,
            cap: options.body_limits.bytes_max,
            host: admission.host,
            ..
        };
    } else if limit_status != 0 {
        admission.status = limit_status;
        admission.streamed = false;
    }
    if !admission.streamed {
        admission.cap = min(admission.cap, options.limits.body_bytes_max);
    }
    if admission.status == 0 && head.has_length && parsed.content_length > admission.cap {
        admission.status = 413;
    }
    return admission, auth_denied;
}

fn h2_continue_response(session: H2ConnectionState&, key: H2StreamKey) -> bool {
    var fields = hpack::HpackFields {
    };
    if !h2_add_response_field(fields, ":status", "100") {
        return false;
    }
    var encoded: u8[..H2_HEADER_BLOCK_MAX] = [];
    return hpack::encode(fields, encoded, session.settings.max_header_list_size) == hpack::HpackResult.Ok
        && h2_control(session, 1, 4, key.stream_id, encoded, key);
}

fn h2_complete_request<D, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey,
    driver: D&, hooks: HookState&, outcome: TransferOutcome) {
    if !h2_stream_current(owner.streams, key) {
        return;
    }
    let request .= owner.requests[key.slot];
    if outcome == TransferOutcome.Cancelled {
        request.cancelled = true;
        h2_remove_key(session.ready_keys, key);
        if (!h2_offer_empty(session.offer) && h2_stream_key_equal(session.offer.stream, key))
            || h2_stream_key_equal(session.output_continuation, key) {
            return;
        }
    }
    h2_force_complete_request(owner, session, key, driver, hooks, outcome, O);
}

fn h2_force_complete_request<D, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey,
    driver: D&, hooks: HookState&, outcome: TransferOutcome) {
    if !h2_stream_current(owner.streams, key) {
        return;
    }
    let request .= owner.requests[key.slot];
    request.cancelled = outcome == TransferOutcome.Cancelled;
    if request.head_valid {
        if outcome == TransferOutcome.Cancelled && request.completion.execution == ExecutionOutcome.Queued {
            request.completion.execution = ExecutionOutcome.Abandoned;
        }
        request.completion.transfer = outcome;
        request.completion.wire_bytes = request.response_sent;
        h2_observe_terminal(owner, key, request, hooks);
        h2_emit_access_records(request, driver, hooks);
        access_record(hooks.logger, request.completion, hooks.log_owner, request.response_started);
        observe_server(driver, hooks, ServerEvent.TransferFinished {
                completion: request.completion
            }, O);
    }
    h2_release_permits(session, request);
    h2_untrack(session, key);
    h2_stream_release(owner.streams, session.streams, key);
    request.response_ready = false;
}

struct H2ApplicationRequest {
    key: H2StreamKey,
    request: Request,
    streaming_input: bool,
    queued_outcome: ExecutionOutcome,
}


fn h2_acquire_permits(session: H2ConnectionState&, request: H2RequestSlot&, streaming: bool) -> bool {
    if request.running_permit || request.streaming_permit || session.running_requests >= session.limits.max_running_requests
        || (streaming && session.streaming_requests >= session.limits.max_streaming_requests) {
        return false;
    }
    request.running_permit = true;
    session.running_requests += 1;
    if streaming {
        request.streaming_permit = true;
        session.streaming_requests += 1;
    }
    return true;
}

fn h2_release_streaming_permit(session: H2ConnectionState&, request: H2RequestSlot&) {
    if request.streaming_permit {
        request.streaming_permit = false;
        session.streaming_requests -= 1;
    }
}

fn h2_release_permits(session: H2ConnectionState&, request: H2RequestSlot&) {
    h2_release_streaming_permit(session, request);
    if request.running_permit {
        request.running_permit = false;
        session.running_requests -= 1;
    }
    request.pending = false;
    request.pending_streaming = false;
}

fn h2_dispatch_pending<D, H, E, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, turn: H2Turn&,
    driver: D&) {
    while turn.dispatched < turn.options.dispatches_per_turn && owner.dispatches_left != 0 {
        let next = h2_next_pending(owner, session);
        if next.slot < 0 {
            return;
        }
        if !h2_dispatch_request(owner, session, next, turn, driver, owner.requests[next.slot].pending_streaming, H, E, O) {
            h2_reset_request(owner, session, next.stream_id, 1, driver, turn.hooks, O);
        }
    }
}

fn h2_enqueue_pending(session: H2ConnectionState&, request: H2RequestSlot&, key: H2StreamKey,
    streaming: bool) {
    if !request.pending {
        assert(session.pending_keys.len < session.pending_keys.cap);
        session.pending_keys.push(key);
    }
    request.pending = true;
    request.pending_streaming = streaming;
}

fn h2_dequeue_pending(session: H2ConnectionState&, request: H2RequestSlot&, key: H2StreamKey) {
    h2_remove_key(session.pending_keys, key);
    request.pending = false;
    request.pending_streaming = false;
}

fn h2_dispatch_request<D, H, E, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey,
    turn: H2Turn&, driver: D&, streaming_input: bool = false) -> bool {
    let request .= owner.requests[key.slot];
    if request.stream_dispatched {
        return true;
    }
    if !request.pending && h2_pending_ready(owner, session) {
        h2_enqueue_pending(session, request, key, streaming_input);
        return true;
    }
    if turn.dispatched >= turn.options.dispatches_per_turn || owner.dispatches_left == 0 || !h2_acquire_permits(session, request, streaming_input) {
        h2_enqueue_pending(session, request, key, streaming_input);
        return true;
    }
    h2_dequeue_pending(session, request, key);
    turn.dispatched += 1;
    if owner.dispatches_left > 0 {
        owner.dispatches_left -= 1;
    }
    h2_observe_admission(owner, session, key, turn.hooks);
    let head = h2_request_head(request.headers);
    let parsed = head.parsed;
    if !streaming_input && !request.discard_body && head.has_length && parsed.content_length != request.request_received {
        return false;
    }
    var cookie: u8[>..] = [];
    var views: HeaderView[>..] = [];
    h2_request_views(request.headers, parsed, cookie, views);
    let index = h2_request_index(views);
    let body = h2_request_payload(owner, key.slot);
    let app_request = Request {
        listener_id: request.completion.listener_id,
        host: driver_selected_host(driver, request.admission.host),
        host_selection: request.admission.host,
        route_id: request.admission.route_id,
        method: parsed.method,
        target: parsed.target,
        headers: views,
        header_index: index,
        body_framing: parsed.framing,
        body_state: if streaming_input {
            RequestBody.Streamed
        } else {
            RequestBody.Buffered {
                bytes: body[..request.request_count]
            }
        },
    };
    var queued_outcome = ExecutionOutcome.None;
    if request.admission.status == 0 && request.policy.error == ResponseError.None
        && !request.policy.method_not_allowed && request.policy.cors.early_status == 0
        && request.admission.execution_lane >= 0 {
        queued_outcome = h2_queue_execution(driver, owner, session, key);
        request.completion.execution = queued_outcome;
        if queued_outcome == ExecutionOutcome.Queued {
            request.stream_dispatched = true;
            return true;
        }
    }
    let applied = h2_application_reply(owner, session, turn, driver, H2ApplicationRequest {
            key: key,
            request: app_request,
            streaming_input: streaming_input,
            queued_outcome: queued_outcome,
        }, H, E, O);
    if !request.stream_input {
        h2_release_streaming_permit(session, request);
        if streaming_input {
            request.discard_body = true;
        }
    }
    h2_update_stream_credit(session, owner.streams.slots[key.slot], request);
    return applied;
}

fn h2_application_reply<D, H, E, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, turn: H2Turn&,
    driver: D&, app: H2ApplicationRequest) -> bool {
    let request .= owner.requests[app.key.slot];
    var fields: HeaderField[>..] = [];
    var headers: u8[>..] = [];
    var output: u8[>..] = [];
    var response = Response {
        limits: turn.options.limits,
        header_fields: fields,
        header_bytes: headers,
        output: output,
    };
    let allowed, result = h2_invoke_response(request, response, turn, driver, app, H, O);
    if !allowed {
        return false;
    }
    var failure = result;
    if failure.kind != ResponseFailureKind.None {
        response.phase = ResponsePhase.Empty;
        response.error = ResponseError.None;
        fields.clear();
        headers.clear();
        output.clear();
        failure.method = request.completion.method;
        failure.target.append(request.completion.target);
        E(response, failure);
    }
    if response_failure(response, driver_streaming(driver)).error != ResponseError.None
        || apply_response_policy(response, request.policy) != ResponseError.None {
        return false;
    }
    if response.mode == ResponseBodyMode.Stream {
        return h2_stage_stream_response(driver, owner, session, response, H2StreamStage {
                key: app.key,
                slot: turn.options.connections_max + app.key.slot,
                header_limit: turn.options.response_head_bytes_max,
                method: app.request.method,
                input: app.streaming_input,
            });
    }
    return h2_stage_buffered_response(owner, session, app.key, response, app.request.method);
}

fn h2_invoke_response<D, H, O>(request: H2RequestSlot&, response: Response&, turn: H2Turn&, driver: D&,
    app: H2ApplicationRequest) -> bool, ResponseFailure {
    var failure = ResponseFailure {
    };
    if request.admission.status != 0 {
        failure.kind = ResponseFailureKind.Admission;
        failure.status = request.admission.status;
    } else if request.policy.error != ResponseError.None {
        failure.kind = ResponseFailureKind.Serialization;
        failure.status = 500;
    } else if request.policy.method_not_allowed {
        failure.kind = ResponseFailureKind.Admission;
        failure.status = 405;
    } else if request.policy.cors.early_status != 0 {
        begin_response(response, request.policy.cors.early_status);
        prepare_response(response);
    } else if app.queued_outcome != ExecutionOutcome.None {
        failure.kind = ResponseFailureKind.Admission;
        failure.status = execution_status(app.queued_outcome);
    } else if request.admission.streamed && !driver_streaming(driver) {
        failure.kind = ResponseFailureKind.Admission;
        failure.status = 501;
    } else {
        var state = NoState {
        };
        var ctx = BufferedContext {
            request: app.request,
            response: response,
            app: state,
            audit: request.completion,
            logger: turn.options.resolved_logger,
        };
        if !permit_inline(driver) {
            return false, failure;
        }
        h2_select_stream_slot(driver, turn.options, app.key);
        H(driver, ctx);
        request.completion.status = response.status;
        request.completion.handler_outcome = handler_outcome(response, RouteSelection.Matched);
        if request.completion.selection == CompletionSelection.Matched {
            request.completion.handler_ran = true;
            observe_server(driver, turn.hooks, ServerEvent.HandlerFinished {
                    completion: request.completion
                }, O);
        }
        failure = response_failure(response, driver_streaming(driver));
    }
    return true, failure;
}

fn h2_stage_buffered_response(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey,
    response: Response&, method: u8[:]) -> bool {
    let request .= owner.requests[key.slot];
    request.stream_dispatched = true;
    let plan = h2_encode_response(response, ResponseWireOptions {
            request_method: method,
            ..
        },
        session.settings.max_header_list_size, request.header_block);
    if plan.error != ResponseError.None || plan.body_bytes < 0 {
        return false;
    }
    let target = h2_response_payload(owner, key.slot);
    if plan.body_bytes > target.len {
        return false;
    }
    copy_server_bytes(target, response.output[..plan.body_bytes]);
    request.response_count = plan.body_bytes;
    request.response_header_list = plan.header_list_bytes;
    request.completion.status = response.status;
    request.response_ready = true;
    h2_mark_ready(owner, session, key);
    return true;
}
