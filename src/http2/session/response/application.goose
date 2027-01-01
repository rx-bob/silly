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
import src.policy.header_rewrite.header_rewrite;
import src.policy.response_policy;
import src.policy.throttle_response.throttle_h2;
import src.policy.throttle_response.throttle_router;
import src.request.headers.headers;
import src.response.response;
import src.routing.error_doc.error_doc_merge;
import src.routing.error_doc.error_doc_stream;
import src.routing.redirect.redirect_dispatch;
import src.routing.redirect.redirect_types;
import src.routing.reproxy.reproxy_buffered;
import src.routing.reproxy.reproxy_headers;
import src.runtime.core.runtime_control;
import src.streaming.core.stream_driver;
import src.streaming.stream_flow.stream_stage;
import src.tunnel.connect.connect_handler;
import src.tunnel.tunnel;
import src.tunnel.tunnel_h2;
import src.tunnel.tunnel_types;

struct H2ApplicationRequest {
    key: H2StreamKey,
    request: Request,
    streaming_input: bool,
    queued_outcome: ExecutionOutcome,
    endpoint_cache: EndpointCache? = null,
    orig_target: const u8[:] = "",
    orig_host: const u8[:] = "",
    delegated_host: const u8[:] = "",
}

struct H2AppRequestInputs {
    parsed: ParsedHead,
    views: HeaderView[:],
    index: HeaderIndexEntry[:],
    body_state: RequestBody,
}

fn h2_build_app_request<D>(request: H2Request&, session: H2ConnectionState&,
    inputs: H2AppRequestInputs, driver: D&) -> Request {
        return Request {
            server_timing: request.policy.server_timing,
            listener_id: request.completion.listener_id,
            client_addr: if request.client_addr.origin != PeerOrigin.None {
                request.client_addr
            } else {
                session.endpoint_cache.client_addr
            },
            actual_peer_addr: if request.actual_peer_addr.origin != PeerOrigin.None {
                request.actual_peer_addr
            } else {
                session.endpoint_cache.actual_peer_addr
            },
            dst_addr: if request.dst_addr.family != PeerFamily.Unspecified {
                request.dst_addr
            } else {
                session.endpoint_cache.dst_addr
            },
            http_version: HttpVersion.Http2,
            tls: request.tls,
            host: driver_selected_host(driver, request.admission.host),
            host_selection: request.admission.host,
            route_id: request.admission.route_id,
            raw_suffix_start: request.admission.raw_suffix_start,
            method: inputs.parsed.method,
            target: inputs.parsed.target,
            headers: inputs.views,
            header_index: inputs.index,
            body_framing: inputs.parsed.framing,
            body_state: inputs.body_state,
        };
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
        let head = h2_request_head(request.headers, session.limits.enable_connect_protocol);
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
        let body_state: RequestBody = if streaming_input {
            RequestBody.Streamed
        } else {
            RequestBody.Buffered {
                bytes: body[..request.request_count],
            }
        };
        var resolved = RedirectResolved {
        };
        let eff_parsed = resolve_h1_dispatch_head(
            driver, request.completion.listener_id, request.tls, parsed, resolved);
        let app_request = h2_build_app_request(request, session, H2AppRequestInputs {
            parsed: eff_parsed,
            views: views,
            index: index,
            body_state: body_state,
        }, driver);
        var queued_outcome = ExecutionOutcome.None;
        if request.admission.status == 0 && request.policy.error == ResponseError.None
            && !request.policy.method_not_allowed && request.policy.cors.early_status == 0
            && request.admission.execution_lane >= 0 && parsed.method != "CONNECT" {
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
            endpoint_cache: session.endpoint_cache,
            orig_target: parsed.target,
            orig_host: parsed.host,
            delegated_host: eff_parsed.host,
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

fn h2_application_init_informational(request: H2RequestSlot&, session: H2ConnectionState&,
    turn: H2Turn&) {
        request.informational.policy = turn.options.send_informational;
        request.informational.http2 = true;
        request.informational.cap = turn.options.response_head_bytes_max;
        request.informational.count_max = turn.options.limits.header_count_max;
        request.informational.bytes_max = turn.options.limits.header_bytes_max;
        request.informational.line_max = turn.options.limits.header_line_bytes_max;
        request.informational.peer_limit = session.settings.max_header_list_size;
    }

fn h2_application_tunnel_reply(owner: H2OwnerStorage&, session: H2ConnectionState&,
    app: H2ApplicationRequest, response: Response&, tunnel_accept: TunnelAccept&,
    turn: H2Turn&) -> bool {
        let request .= owner.requests[app.key.slot];
        if !h2_stage_buffered_response(owner, session, app.key, response, app.request.method, H2StageTiming {
            cap: turn.options.response_head_bytes_max,
            ..
        }) {
            release_tunnel_accept(tunnel_accept);
            return h2_minimal_error(owner, session, app.key, turn.options, 500);
        }
        if !h2_tunnel_enter(owner, session, app.key, tunnel_accept, turn.now) {
            release_tunnel_accept(tunnel_accept);
            request.header_block.clear();
            request.response_ready = false;
            return h2_minimal_error(owner, session, app.key, turn.options, 503);
        }
        return true;
    }

fn h2_bind_response_telemetry(request: H2RequestSlot&, turn: H2Turn&, slot: i64, response: Response&,
    tunnel_accept: TunnelAccept&, interim: InformationalOffer&) {
        response.tunnel_accept .= tunnel_accept;
        response.access_telemetry_mask = request.access_selection.fields;
        if slot >= 0 && slot < turn.hooks.h2_access_telemetry.len {
            interim.access_env .= turn.hooks.h2_access_telemetry[slot].env;
            interim.access_telemetry_ref .= turn.hooks.h2_access_telemetry[slot];
        }
    }

fn h2_fetch_buffered_reproxy<D, H>(owner: H2OwnerStorage&, turn: H2Turn&, driver: D&,
    app: H2ApplicationRequest, response: const Response&, rp_resp: Response&) -> i64 {
        let h2_owner_slot = turn.options.connections_max + app.key.slot;
        let rp_rc = apply_buffered_reproxy_h2(driver, ReproxyH2Context {
            owner_slot: h2_owner_slot,
            stream_id: app.key.stream_id,
            options: turn.options,
        }, app.request, response, rp_resp, H);
        if rp_rc == 2 {
            if park_h2_prefix_reply(driver, owner, app.key, turn) {
                return 2;
            }
            release_driver_reproxy(driver, h2_owner_slot, app.key.stream_id);
            return 0;
        }
        return rp_rc;
    }

fn h2_fetch_buffered_error_doc<D, H>(driver: D&, app: H2ApplicationRequest,
    response: const Response&, ed_resp: Response&) -> bool {
        if !driver_error_docs_enabled(driver) || !is_buffered_error_doc_candidate(response) {
            return false;
        }
        var ed_target = default<ErrorDocTarget>();
        if fetch_buffered_error_doc(driver, app.request, response.status, 0, ed_resp, ed_target, H) {
            return true;
        }
        finish_buffered_error_doc(driver, ed_resp);
        return ed_resp.phase == ResponsePhase.Prepared
            && ed_resp.mode == ResponseBodyMode.Buffered
            && ed_resp.status == 200;
    }

fn h2_init_informational_offer<D>(owner: H2OwnerStorage&, session: H2ConnectionState&,
    turn: H2Turn&, app: H2ApplicationRequest, response_policy: ResponsePolicy,
    driver: D&) -> InformationalOffer {
        let request .= owner.requests[app.key.slot];
        h2_application_init_informational(request, session, turn);
        var offer = InformationalOffer {
            state: request.informational,
            bytes: h2_informational_payload(owner, app.key.slot),
            rewrite_early: response_policy.rewrite_early,
            request_env: request_env_view(driver, request.rewrite_leaf),
            orig_target: app.orig_target,
            orig_host: app.orig_host,
            delegated_host: app.delegated_host,
            skip_acl: driver_has_active_error_doc(driver),
            skip_auth: driver_has_active_error_doc(driver),
        };
        bind_dos_offer(offer, turn.hooks, turn.now, driver_has_active_error_doc(driver));
        bind_connect_offer_h2(offer, owner.tunnels, app.key, turn.now);
        return offer;
    }

fn h2_fail_policy_500<D>(owner: H2OwnerStorage&, session: H2ConnectionState&, turn: H2Turn&,
    driver: D&, key: H2StreamKey, tunnel_accept: TunnelAccept&) -> bool {
        release_driver_reproxy(driver, turn.options.connections_max + key.slot, key.stream_id);
        release_tunnel_accept(tunnel_accept);
        return h2_minimal_error(owner, session, key, turn.options, 500);
    }

fn h2_application_reply<D, H, E, O>(owner: H2OwnerStorage&, session: H2ConnectionState&, turn: H2Turn&,
    driver: D&, app: H2ApplicationRequest) -> bool {
        let request .= owner.requests[app.key.slot];
        let h2_owner_slot = turn.options.connections_max + app.key.slot;
        var fields: HeaderField[>..] = [];
        var headers: u8[>..] = [];
        var output: u8[>..] = [];
        var response = application_reply_response(turn.options.limits, fields, headers, output);
        let response_policy = full_response_policy(request.policy, driver, request.rewrite_leaf);
        var interim = h2_init_informational_offer(owner, session, turn, app, response_policy, driver);
        var tunnel_accept = default<TunnelAccept>();
        h2_bind_response_telemetry(request, turn, app.key.slot, response, tunnel_accept, interim);
        let allowed, result = h2_invoke_response(request, response, turn, driver, app, interim, H, O);
        if !allowed {
            release_driver_reproxy(driver, h2_owner_slot, app.key.stream_id);
            release_tunnel_accept(tunnel_accept);
            return false;
        }
        if park_h2_prefix_reply(driver, owner, app.key, turn) {
            release_tunnel_accept(tunnel_accept);
            return true;
        }
        if result.kind != ResponseFailureKind.None {
            release_tunnel_accept(tunnel_accept);
            E(response, h2_application_reply_prepare_recovery(response, request, turn, result));
        }
        if !identity_deferred(driver, response) && driver_reproxy_enabled(driver) {
            var rp_f: HeaderField[>..] = [];
            var rp_h: u8[>..] = [];
            var rp_o: u8[>..] = [];
            var rp_resp = application_reply_response(turn.options.limits, rp_f, rp_h, rp_o);
            let rp_rc = h2_fetch_buffered_reproxy(owner, turn, driver, app, response, rp_resp, H);
            if rp_rc == 2 {
                release_tunnel_accept(tunnel_accept);
                return true;
            } else if rp_rc == 1 {
                copy_reproxy_response(response, rp_resp);
            }
        }
        let deferred_identity = identity_deferred(driver, response);
        if !deferred_identity && driver_error_docs_enabled(driver) {
            var ed_f: HeaderField[>..] = [];
            var ed_h: u8[>..] = [];
            var ed_o: u8[>..] = [];
            var ed_resp = application_reply_response(turn.options.limits, ed_f, ed_h, ed_o);
            if h2_fetch_buffered_error_doc(driver, app, response, ed_resp, H) {
                let _ = merge_error_doc_buffered(response, ed_resp);
            }
        }
        let policy_ok = response_failure(response, driver_streaming(driver)).error == ResponseError.None
            && (deferred_identity || (apply_response_policy(response, response_policy) == ResponseError.None
            && apply_header_rewrite(response, response_policy.rewrite_final) == ResponseError.None
            && select_response_identity(response, owner.identity, owner.date_cache) == ResponseError.None
            && maybe_compress_buffered_response(driver, app.request, response) == ResponseError.None));
        if !policy_ok {
            return h2_fail_policy_500(owner, session, turn, driver, app.key, tunnel_accept);
        }
        if tunnel_accept.selected && response.status < 300 && app.request.method == "CONNECT" {
            release_driver_reproxy(driver, h2_owner_slot, app.key.stream_id);
            return h2_application_tunnel_reply(owner, session, app, response, tunnel_accept, turn);
        }
        release_tunnel_accept(tunnel_accept);
        if response.mode == ResponseBodyMode.Stream && driver_compression_enabled(driver) {
            h2_arm_stream_compressor(driver, h2_owner_slot, app.request);
            if !h2_activate_non_deferred_compressor(driver, h2_owner_slot, response, app.request.method == "HEAD") {
                release_driver_reproxy(driver, h2_owner_slot, app.key.stream_id);
                return h2_minimal_error(owner, session, app.key, turn.options, 500);
            }
        }
        return h2_application_stage_reply(owner, session, turn, driver, app, response);
    }

fn h2_apply_app_throttle<D>(turn: H2Turn&, driver: D&, app: H2ApplicationRequest, leaf: i64, response: Response&,
    enabled: bool) {
        if !enabled {
            return;
        }
        let throttle_on = throttle_response_leaf_enabled(header_rewrite_view(driver), leaf);
        h2_apply_response_throttle(turn.hooks, throttle_on, H2ThrottleArm {
            slot_index: app.key.slot,
            conn_gen: app.key.connection_generation,
            stream_gen: app.key.slot_generation,
            method: app.request.method,
            now_ms: turn.now,
        }, response);
    }

fn h2_application_stage_reply<D>(owner: H2OwnerStorage&, session: H2ConnectionState&, turn: H2Turn&,
    driver: D&, app: H2ApplicationRequest, response: Response&) -> bool {
        let leaf = owner.requests[app.key.slot].rewrite_leaf;
        h2_apply_app_throttle(turn, driver, app, leaf, response, !identity_deferred(driver, response));
        let cap = turn.options.response_head_bytes_max;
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
        release_driver_reproxy(driver, turn.options.connections_max + app.key.slot, app.key.stream_id);
        return h2_minimal_error(owner, session, app.key, turn.options, 500);
    }

fn h2_application_reply_prepare_recovery(response: Response&, request: H2RequestSlot&, turn: H2Turn&,
    failure: ResponseFailure) -> ResponseFailure {
        status_generated(turn.hooks.status_source, failure.status);
        response.phase = ResponsePhase.Empty;
        response.error = ResponseError.None;
        response.header_fields.clear();
        response.trailer_count = 0;
        response.header_bytes.clear();
        response.output.clear();
        failure.method = request.completion.method;
        failure.target.append(request.completion.target);
        return failure;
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
            let dispatch_req = driver_resume_h2_reproxy_request(
                driver, turn.options.connections_max + app.key.slot, app.key.stream_id, app.request);
            var ctx = BufferedContext {
                request: dispatch_req,
                response: response,
                app: state,
                informational_output: interim,
                audit: request.completion,
                logger: turn.options.resolved_logger,
                status_source: turn.hooks.status_source,
                endpoint_cache: app.endpoint_cache,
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
