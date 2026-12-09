namespace silly;

import std;

import src.http.response.response_identity;
import src.http.response.response_wire_plan;
import src.http2.hpack.hpack;
import src.http2.session.admission.delay;
import src.http2.session.admission.permits;
import src.http2.session.requests;
import src.http2.session.response.encoding;
import src.observability.status.counters;
import src.policy.header_rewrite;
import src.policy.response_policy;
import src.request.headers.headers;
import src.response.response;
import src.runtime.core.runtime_control;
import src.streaming.core.stream_driver;
import src.streaming.stream_flow.stream_stage;

fn full_response_policy<R, A, S>(policy: FlatResponsePolicyState, driver: StreamDriver<R, A, S> & ,
    leaf: i64) -> ResponsePolicyState {
    return full_response_policy(policy, driver.lifecycle.plan, leaf);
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
    request.completion.raw_suffix_start = admission.raw_suffix_start;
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
    let response_policy = if auth_denied {
        let selected_policy = resolve_response_policy(driver, parsed, views, admission);
        ResponsePolicyState {
            rewrite_leaf: selected_policy.rewrite_leaf,
            rewrite_final: selected_policy.rewrite_final,
            rewrite_early: selected_policy.rewrite_early,
            emit_request_errors: global_request_errors(driver),
            server_timing: global_server_timing(driver),
            ..
        }
    } else {
        resolve_response_policy(driver, parsed, views, admission)
    };
    request.rewrite_leaf = response_policy.rewrite_leaf;
    request.policy = flat_response_policy(response_policy);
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
    if request.cancelled {
        cancel_h2_prefix_reply(owner, key, driver, hooks, O);
    }
    if outcome == TransferOutcome.Delivered && request.head_valid {
        h2_delay_note_delivery(session);
    }
    if request.head_valid {
        if outcome == TransferOutcome.Cancelled && request.completion.execution == ExecutionOutcome.Queued {
            request.completion.execution = ExecutionOutcome.Abandoned;
        }
        request.completion.transfer = outcome;
        status_transfer(hooks, outcome);
        status_timing_finish(hooks.status_source, key.slot, true, key.slot_generation, key.stream_id as u64, outcome);
        h2_observe_terminal(owner, key, request, hooks);
        h2_emit_access_records(request, driver, hooks);
        access_record(hooks.logger, request.completion, hooks.log_owner, request.response_started);
        observe_server(driver, hooks, ServerEvent.TransferFinished {
                completion: request.completion,
            }, O);
    }
    h2_release_permits(session, request);
    h2_untrack(session, key);
    h2_stream_release(owner.streams, session.streams, key);
    request.response_ready = false;
    if request.terminal_bytes > 0 {
        request.terminal_bytes = 0;
        request.terminal_header_list = 0;
        request.header_block.clear();
    }
}

struct H2ApplicationRequest {
    key: H2StreamKey,
    request: Request,
    streaming_input: bool,
    queued_outcome: ExecutionOutcome,
}

fn h2_dispatch_request<D, H, E, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey,
    turn: H2Turn&, driver: D&, streaming_input: bool = false) -> bool {
    let request .= owner.requests[key.slot];
    if request.stream_dispatched {
        return true;
    }
    status_h2_phase(turn.hooks.status_source, key, StatusPhaseSample {
            phase: 3,
            ..
        });
    if !h2_reserve_dispatch(owner, session, key, turn, streaming_input) {
        return true;
    }
    let head = h2_request_head(request.headers);
    let parsed = head.parsed;
    if !streaming_input && !request.discard_body && head.has_length
        && parsed.content_length != request.request_received {
        return false;
    }
    var cookie: u8[>..] = [];
    var views: HeaderView[>..] = [];
    h2_request_views(request.headers, parsed, cookie, views);
    let index = h2_request_index(views);
    let body = h2_request_payload(owner, key.slot);
    let app_request = Request {
        server_timing: request.policy.server_timing,
        listener_id: request.completion.listener_id,
        host: driver_selected_host(driver, request.admission.host),
        host_selection: request.admission.host,
        route_id: request.admission.route_id,
        raw_suffix_start: request.admission.raw_suffix_start,
        method: parsed.method,
        target: parsed.target,
        headers: views,
        header_index: index,
        body_framing: parsed.framing,
        body_state: if streaming_input {
            RequestBody.Streamed
        } else {
            RequestBody.Buffered {
                bytes: body[..request.request_count],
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
    request.informational.policy = turn.options.send_informational;
    request.informational.http2 = true;
    request.informational.cap = turn.options.response_head_bytes_max;
    request.informational.count_max = turn.options.limits.header_count_max;
    request.informational.bytes_max = turn.options.limits.header_bytes_max;
    request.informational.line_max = turn.options.limits.header_line_bytes_max;
    request.informational.peer_limit = session.settings.max_header_list_size;
    let response_policy = full_response_policy(request.policy, driver, request.rewrite_leaf);
    var interim = InformationalOffer {
        state: request.informational,
        bytes: h2_informational_payload(owner, app.key.slot),
        rewrite_early: response_policy.rewrite_early,
    };
    let allowed, result = h2_invoke_response(request, response, turn, driver, app, interim, H, O);
    if !allowed {
        return false;
    }
    if park_h2_prefix_reply(driver, owner, app.key, turn) {
        return true;
    }
    var failure = result;
    if failure.kind != ResponseFailureKind.None {
        status_generated(turn.hooks.status_source, failure.status);
        response.phase = ResponsePhase.Empty;
        response.error = ResponseError.None;
        fields.clear();
        response.trailer_count = 0;
        headers.clear();
        output.clear();
        failure.method = request.completion.method;
        failure.target.append(request.completion.target);
        E(response, failure);
    }
    let cap = turn.options.response_head_bytes_max;
    let deferred_identity = identity_deferred(driver, response);
    if response_failure(response, driver_streaming(driver)).error != ResponseError.None {
        return h2_minimal_error(owner, session, app.key, turn.options, 500);
    }
    if !deferred_identity && apply_response_policy(response, response_policy) != ResponseError.None {
        return h2_minimal_error(owner, session, app.key, turn.options, 500);
    }
    if !deferred_identity && apply_header_rewrite(response, response_policy.rewrite_final) != ResponseError.None {
        return h2_minimal_error(owner, session, app.key, turn.options, 500);
    }
    if !deferred_identity
        && select_response_identity(response, owner.identity, owner.date_cache) != ResponseError.None {
        return h2_minimal_error(owner, session, app.key, turn.options, 500);
    }
    let staged = if response.mode == ResponseBodyMode.Stream {
        h2_stage_stream_response(driver, owner, session, response, H2StreamStage {
                key: app.key,
                slot: turn.options.connections_max + app.key.slot,
                header_limit: cap,
                method: app.request.method,
                input: app.streaming_input,
            })
    } else {
        h2_stage_buffered_response(owner, session, app.key, response, app.request.method, H2StageTiming {
                cap: cap,
                ..
            })
    };
    if staged {
        return true;
    }
    return h2_minimal_error(owner, session, app.key, turn.options, 500);
}

fn h2_invoke_response<D, H, O>(request: H2RequestSlot&, response: Response&, turn: H2Turn&, driver: D&,
    app: H2ApplicationRequest, interim: InformationalOffer&) -> bool, ResponseFailure {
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
            informational_output: interim,
            audit: request.completion,
            logger: turn.options.resolved_logger,
            status_source: turn.hooks.status_source,
        };
        let stage = runtime_control_stage(driver_control_epoch(driver));
        if stage < 0 || stage >= 2 {
            return false, failure;
        }
        h2_select_stream_slot(driver, turn.options, app.key);
        H(driver, ctx);
        if prefix_reply_pending(driver) {
            return true, failure;
        }
        request.completion.status = response.status;
        request.completion.handler_outcome = handler_outcome(response, RouteSelection.Matched);
        if request.completion.selection == CompletionSelection.Matched || request.completion.handler_ran {
            request.completion.handler_ran = true;
            observe_server(driver, turn.hooks, ServerEvent.HandlerFinished {
                    completion: request.completion,
                }, O);
        }
        failure = response_failure(response, driver_streaming(driver));
    }
    return true, failure;
}

struct H2StageTiming {
    cap: i64 = H2_HEADER_BLOCK_MAX,
    stamp: i64 = -1,
}

fn h2_stage_buffered_response(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey,
    response: Response&, method: u8[:], timing: H2StageTiming = H2StageTiming {
        ..
    }) -> bool {
    let cap = timing.cap;
    let stamp = timing.stamp;
    let request .= owner.requests[key.slot];
    request.stream_dispatched = true;
    let plan = h2_encode_timed_response(response, ResponseWireOptions {
            request_method: method,
            ..
        }, request.header_block, request.timing, H2TimingOptions {
            peer_limit: session.settings.max_header_list_size,
            mode: request.policy.server_timing,
            cap: cap,
            stamp: stamp,
            ..
        });
    if plan.error != ResponseError.None || plan.body_bytes < 0
        || request.header_block.len > cap {
        return false;
    }
    let target = h2_response_payload(owner, key.slot);
    if plan.body_bytes > target.len {
        return false;
    }
    copy_server_bytes(target, response.output[..plan.body_bytes]);
    request.response_count = plan.body_bytes;
    request.response_header_list = plan.header_list_bytes;
    request.timing_pending = plan.timing_pending;
    request.timing_cap = cap;
    request.terminal_bytes = plan.terminal_bytes;
    request.terminal_header_list = plan.terminal_header_list;
    request.completion.status = response.status;
    request.response_ready = true;
    h2_mark_ready(owner, session, key);
    return true;
}

fn h2_minimal_error(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey,
    options: ServerOptions, status: i32) -> bool {
    let request .= owner.requests[key.slot];
    if request.response_started || request.header_started {
        return false;
    }
    request.header_block.clear();
    request.response_ready = false;
    request.timing_pending = false;
    request.output_finished = true;
    request.stream_output = false;
    var fields: HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var body: u8[>..] = [];
    var response = Response {
        limits: options.limits,
        header_fields: fields,
        header_bytes: bytes,
        output: body,
        phase: ResponsePhase.Prepared,
        status: status,
        ..
    };
    let cap = options.response_head_bytes_max;
    let timing = H2StageTiming {
        cap: cap,
        ..
    };
    if select_response_identity(response, owner.identity, owner.date_cache) == ResponseError.None {
        if h2_stage_buffered_response(owner, session, key, response, "GET", timing) {
            return true;
        }
    }
    return h2_status_only_error(owner, session, key, status, cap);
}

fn h2_status_only_error(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey,
    status: i32, cap: i64) -> bool {
    var fields = hpack::HpackFields {
    };
    if !h2_add_response_field(fields, ":status", str(status)) {
        return false;
    }
    var head: u8[..H2_HEADER_BLOCK_MAX] = [];
    if hpack::encode(fields, head, session.settings.max_header_list_size) != hpack::HpackResult.Ok
        || head.len > cap {
        return false;
    }
    let request .= owner.requests[key.slot];
    request.header_block.clear();
    request.header_block.append(head);
    request.response_count = 0;
    request.response_header_list = fields.bytes.len + fields.fields.len * 32;
    request.terminal_bytes = 0;
    request.terminal_header_list = 0;
    request.timing_pending = false;
    request.completion.status = status;
    request.response_ready = true;
    request.stream_dispatched = true;
    h2_mark_ready(owner, session, key);
    return true;
}
