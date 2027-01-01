namespace silly;

import std;

import src.http.response.response_identity;
import src.http.response.response_wire_plan;
import src.http2.hpack.hpack;
import src.http2.session.admission.delay;
import src.http2.session.admission.permits;
import src.http2.session.requests;
import src.http2.session.response.application;
import src.http2.session.response.encoding;
import src.observability.status.counters;
import src.policy.header_rewrite.header_rewrite;
import src.policy.response_policy;
import src.policy.throttle_response.throttle_h2;
import src.request.headers.headers;
import src.response.response;
import src.routing.redirect.redirect_dispatch;
import src.routing.redirect.redirect_types;
import src.runtime.core.runtime_control;
import src.streaming.core.stream_driver;
import src.streaming.stream_flow.stream_stage;
import src.tunnel.tunnel_h2;

fn full_response_policy<R, A, S>(policy: FlatResponsePolicyState, driver: StreamDriver<R, A, S> & ,
    leaf: i64) -> ResponsePolicyState {
        return full_response_policy(policy, driver.lifecycle.plan, leaf);
    }

fn h2_prepare_request<D>(request: H2RequestSlot&, connection: Connection&, options: ServerOptions, driver: D&) -> bool {
    let head = h2_request_head(request.headers, connection.http2_limits.enable_connect_protocol);
    if head.parsed.result != HeadResult.Complete {
        return false;
    }
    let parsed = head.parsed;
    var resolved = RedirectResolved {
    };
    let admission, auth_denied = h2_admit_request(request, connection, options, driver, head, resolved);
    let eff_parsed = apply_resolved_head(parsed, resolved);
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
        let selected_policy = resolve_response_policy(driver, eff_parsed, views, admission);
        ResponsePolicyState {
            rewrite_leaf: selected_policy.rewrite_leaf,
            rewrite_final: selected_policy.rewrite_final,
            rewrite_early: selected_policy.rewrite_early,
            emit_request_errors: global_request_errors(driver),
            server_timing: global_server_timing(driver),
            ..
        }
    } else {
        resolve_response_policy(driver, eff_parsed, views, admission)
    };
    request.rewrite_leaf = response_policy.rewrite_leaf;
    request.policy = flat_response_policy(response_policy);
    request.client_addr = connection.client_addr;
    request.actual_peer_addr = connection.actual_peer_addr;
    request.dst_addr = connection.dst_addr;
    request.tls = connection.tls_provider != 0;
    h2_capture_access(request, connection, driver, parsed, admission);
    request.head_valid = true;
    return true;
}

fn h2_admit_request<D>(request: H2RequestSlot&, connection: Connection&, options: ServerOptions,
    driver: D&, head: H2RequestHead, resolved: RedirectResolved&) -> BodyAdmission, bool {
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
        var admission = if driver_redirects_enabled(driver) {
            admit_resolved_redirect(driver, parsed, options.body_limits.bytes_max, host,
                error_destination(options), resolved)
        } else {
            body_admission(driver, parsed, options.body_limits.bytes_max, host)
        };
        let auth_denied = !client_auth_scope_allowed(connection, driver, admission);
        if auth_denied {
            admission = BodyAdmission {
                status: 421,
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
        h2_release_throttle(hooks, key.slot);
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
            status_timing_finish(hooks.status_source, key.slot, true, key.slot_generation, key.stream_id as u64,
                outcome);
            if status_prometheus_active(hooks.status_source) {
                var backend = PromBackendProto.None;
                if key.slot >= 0 && key.slot < hooks.h2_access_telemetry.len {
                    let p .= hooks.h2_access_telemetry[key.slot].proxy;
                    if p.active && p.upstream_protocol_bytes > 0 {
                        backend = prom_backend_from_text(p.upstream_protocol[..p.upstream_protocol_bytes]);
                    }
                }
                let h2_host = h2_request_head(request.headers).parsed.host;
                let matched = request.completion.selection == CompletionSelection.Matched;
                status_record_prometheus_request(hooks.status_source, PromRequestSample {
                    host: h2_host,
                    route_template: if matched {
                        request.completion.target
                    } else {
                        ""
                    },
                    matched: matched,
                    frontend: PromFrontendProto.Http2,
                    backend: backend,
                    status_code: request.completion.status as i64,
                });
            }
            h2_observe_terminal(owner, key, request, hooks);
            h2_emit_access_records(request, key.slot, key.connection_slot, driver, hooks);
            h2_reset_access_telemetry(hooks, key.slot);
            access_record(hooks.logger, request.completion, hooks.log_owner, request.response_started);
            observe_server(driver, hooks, ServerEvent.TransferFinished {
                completion: request.completion,
            }, O);
        }
        h2_release_permits(session, request);
        h2_untrack(session, key);
        h2_tunnel_release(owner, session, owner.streams.slots[key.slot]);
        h2_stream_release(owner.streams, session.streams, key);
        request.response_ready = false;
        if request.terminal_bytes > 0 {
            request.terminal_bytes = 0;
            request.terminal_header_list = 0;
            request.header_block.clear();
        }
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
