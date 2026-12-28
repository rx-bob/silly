namespace silly;

import src.http.core.http_headers;
import src.http.response.response_identity;
import src.http.response.response_wire_plan;
import src.http2.session.connection;
import src.http2.session.requests;
import src.http2.session.response.application;
import src.http2.session.responses;
import src.http2.session.streaming;
import src.policy.header_rewrite.header_rewrite;
import src.request.forms.request;
import src.response.response;
import src.routing.redirect.redirect_dispatch;
import src.routing.redirect.redirect_resolve;
import src.routing.redirect.redirect_types;
import src.routing.reproxy.reproxy_buffered;
import src.routing.reproxy.reproxy_headers;
import src.routing.reproxy.reproxy_lookup;
import src.routing.reproxy.reproxy_types;
import src.routing.types.route_types;
import src.server.connection.connection;
import src.server.core.server_options;
import src.server.io.server_buffers;
import src.server.io.server_reply_stage;
import src.streaming.core.stream_driver;
import src.streaming.stream_flow.stream_transport;

fn maybe_merge_reproxy_stream_head<R, A, S>(driver: StreamDriver<R, A, S> & , owner_slot: i64,
    stream_id: i64, response: Response&) {
        if driver.reproxy_active_count == 0 {
            return;
        }
        let idx = reproxy_pool_find(driver.reproxies, owner_slot, stream_id);
        if idx < 0 {
            return;
        }
        if driver.reproxies[idx].is_remote {
            var discard_buf: u8[1] = [0; 1];
            var discard_len: i64 = 0;
            let _ = find_and_strip_reproxy_url(response, discard_buf, discard_len);
        }
        merge_reproxy_set_cookies(driver.reproxies[idx], response);
        reproxy_pool_release(driver.reproxies, driver.reproxy_active_count, owner_slot, stream_id);
    }

fn render_h1_reproxy_502(connection: Connection&, buffers: ConnectionBuffers,
    options: ServerOptions, slot: ReproxySlot&) {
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
        build_reproxy_502_response(response);
        merge_reproxy_set_cookies(slot, response);
        let _ = select_response_identity(response, buffers.identity, buffers.date_cache);
        let req_method: const u8[:] = if slot.orig_client_method_len > 0 {
            slot.orig_client_method_buf[..slot.orig_client_method_len]
        } else {
            "GET"
        };
        let wire_options = ResponseWireOptions {
            http_minor: connection.http_minor,
            request_method: req_method,
            close: connection.close_after_reply,
            ..
        };
        connection.completion.status = 502;
        if stage_reply(connection, buffers, response, wire_options, options.response_head_bytes_max)
            != ResponseError.None {
                build_failure(connection, buffers, options, connection.http_minor);
        }
    }

fn reproxy_copy_orig_method(rp: const ReproxySlot&, req_method: const u8[:],
    out_buf: u8[:]) -> i64 {
        if rp.orig_client_method_len > 0 {
            let n = min(rp.orig_client_method_len, out_buf.len);
            for i in n {
                out_buf[i] = rp.orig_client_method_buf[i];
            }
            return n;
        }
        let n = min(req_method.len, out_buf.len);
        for i in n {
            out_buf[i] = req_method[i];
        }
        return n;
    }

fn reproxy_resolve_stream_target<R>(plan: RoutePlan<R>, input: ReproxyStreamTargetInput,
    target: ReproxyTarget&) -> bool {
        if input.url.len == 0 {
            return false;
        }
        return resolve_reproxy_target(plan, ReproxyTargetInput {
            url: input.url,
            orig_scope: input.cur_scope,
            orig_status: input.orig_status,
            orig_method: input.orig_method,
            orig_host: HostContext {
                listener_id: input.listener_id,
                authority: if input.orig_authority.len > 0 {
                    input.orig_authority
                } else {
                    host_scope_name(plan, input.cur_scope)
                },
                port: if input.is_tls {
                    443
                } else {
                    80
                },
            },
            is_tls: input.is_tls,
        }, target);
    }

fn reproxy_stream_prepare_hop<R>(plan: RoutePlan<R>, options: ServerOptions,
    rp: ReproxySlot&, input: ReproxyStreamTargetInput) -> bool {
        rp.delegations += 1;
        if rp.delegations > plan_max_delegations(plan) {
            emit_reproxy_diagnostic(error_destination(options),
                "delegation_limit_exceeded", rp.delegations);
            return false;
        }
        if (input.orig_status == 307 || input.orig_status == 308) && rp.replay_body_overflow {
            emit_reproxy_diagnostic(error_destination(options),
                "reproxy_body_unavailable", rp.delegations);
            return false;
        }
        var target = ReproxyTarget {
        };
        if !reproxy_resolve_stream_target(plan, input, target) {
            emit_reproxy_diagnostic(error_destination(options),
                "invalid_reproxy_url", rp.delegations);
            return false;
        }
        reproxy_store_target_in_slot(rp, target, input.orig_method);
        rp.pending_dispatch = true;
        return true;
    }

fn reproxy_h1_orig_authority(rp: const ReproxySlot&, connection: Connection&,
    buffers: ConnectionBuffers, options: ServerOptions, fields: HeaderView[>..]&,
    index: HeaderIndexEntry[>..]&) -> const u8[:] {
        if rp.target_host_len > 0 {
            return rp.target_host_buf[..rp.target_host_len];
        }
        return parse_head(buffers.input[..connection.head_bytes], fields, index, options.limits).host;
    }

fn reproxy_h1_cur_scope<P>(rp: const ReproxySlot&, connection: const Connection&, plan: const P&) -> i64 {
    if rp.target_host_selection.scope >= 0 {
        return rp.target_host_selection.scope;
    }
    if connection.rewrite_leaf >= 0 && connection.rewrite_leaf < plan.rewrite_path_scopes.len {
        return plan.rewrite_path_scopes[connection.rewrite_leaf].host_scope;
    }
    return 0;
}

fn intercept_h1_stream_reproxy<R, A, S, F>(driver: StreamDriver<R, A, S> & , slot: StreamSlot<S>&,
    connection: Connection&, buffers: ConnectionBuffers, options: ServerOptions) -> ReproxyStreamAction {
        if !plan_reproxy_enabled(driver.lifecycle.plan) {
            return ReproxyStreamAction.PassThrough;
        }
        let plan .= driver.lifecycle.plan;
        let owner_slot = driver.current;
        var pool_idx = reproxy_pool_find(driver.reproxies, owner_slot, -1);
        let cur_remote = pool_idx >= 0 && driver.reproxies[pool_idx].is_remote;
        let cur_leaf = if pool_idx >= 0 && driver.reproxies[pool_idx].target_leaf >= 0 {
            driver.reproxies[pool_idx].target_leaf
        } else {
            connection.rewrite_leaf
        };
        if !cur_remote && !reproxy_enabled_for_leaf(plan, cur_leaf) {
            return ReproxyStreamAction.PassThrough;
        }
        var url_buf: u8[REPROXY_URL_BYTES_MAX] = [0; REPROXY_URL_BYTES_MAX];
        var url_len: i64 = 0;
        if !find_and_strip_reproxy_url(slot.producer.continuation.metadata, url_buf, url_len) || cur_remote {
            return ReproxyStreamAction.PassThrough;
        }
        let incomplete_input = connection.streamed_input && connection.reader.status != BodyStatus.Complete;
        if incomplete_input {
            connection.close_after_reply = true;
        }
        if pool_idx < 0 {
            pool_idx = reproxy_pool_acquire(
                driver.reproxies, driver.reproxy_active_count, owner_slot, -1);
        }
        if pool_idx < 0 {
            cancel_stream_slot(slot, F);
            var empty_slot = ReproxySlot {
            };
            render_h1_reproxy_502(connection, buffers, options, empty_slot);
            return ReproxyStreamAction.Handled;
        }
        let rp .= driver.reproxies[pool_idx];
        rp.replay_body_overflow = rp.replay_body_overflow || incomplete_input;
        snapshot_reproxy_set_cookies(rp, slot.producer.continuation.metadata);
        let orig_status = slot.producer.continuation.metadata.status;
        var orig_method_buf: u8[32] = [0; 32];
        let orig_method_len = reproxy_copy_orig_method(rp, slot.request_method, orig_method_buf);
        cancel_stream_slot(slot, F);
        let cur_scope = reproxy_h1_cur_scope(rp, connection, plan);
        var orig_fields: HeaderView[>..] = [];
        var orig_index: HeaderIndexEntry[>..] = [];
        let orig_authority = reproxy_h1_orig_authority(
            rp, connection, buffers, options, orig_fields, orig_index);
        if !reproxy_stream_prepare_hop(plan, options, rp, ReproxyStreamTargetInput {
            url: if url_len > 0 {
                url_buf[..url_len]
            } else {
                ""
            },
            cur_scope: cur_scope,
            orig_status: orig_status,
            orig_method: orig_method_buf[..orig_method_len],
            listener_id: connection.listener_id,
            is_tls: connection.tls_session != 0,
            orig_authority: orig_authority,
        }) {
            render_h1_reproxy_502(connection, buffers, options, rp);
            reproxy_pool_release(driver.reproxies, driver.reproxy_active_count, owner_slot, -1);
            return ReproxyStreamAction.Handled;
        }
        return ReproxyStreamAction.Redispatch;
    }

fn driver_has_pending_reproxy<R, A, S>(driver: StreamDriver<R, A, S> & ) -> bool {
    if driver.reproxy_active_count == 0 {
        return false;
    }
    let idx = reproxy_pool_find(driver.reproxies, driver.current, -1);
    return idx >= 0 && driver.reproxies[idx].pending_dispatch;
}

fn service_pending_reproxy<R, A, S, H, O>(storage: ServerStorage&, options: ServerOptions,
    driver: StreamDriver<R, A, S> & ) {
        let idx = reproxy_pool_find(driver.reproxies, driver.current, -1);
        if idx < 0 || !driver.reproxies[idx].pending_dispatch {
            return;
        }
        driver.reproxies[idx].pending_dispatch = false;
        let connection .= storage.connections[driver.current];
        let buffers = connection_buffers(storage, options, driver.current, header_rewrite_view(driver));
        build_reply(connection, buffers, options, driver, H, default_response_error, O);
    }

fn reproxy_input_capture<R, A, S>(driver: StreamDriver<R, A, S> & ,
    connection: Connection&, deferred: bool) -> ReproxySlot? {
        if !deferred || !plan_reproxy_enabled(driver.lifecycle.plan)
            || !reproxy_enabled_for_leaf(driver.lifecycle.plan, connection.rewrite_leaf) {
                return null;
        }
        var idx = reproxy_pool_find(driver.reproxies, driver.current, -1);
        if idx < 0 {
            idx = reproxy_pool_acquire(
                driver.reproxies, driver.reproxy_active_count, driver.current, -1);
            if idx < 0 {
                return null;
            }
        }
        return driver.reproxies[idx];
    }

fn finalize_h2_reproxy_passthrough<R, A, S>(driver: StreamDriver<R, A, S> & ,
    slot: StreamSlot<S>&, owner_slot: i64, stream_id: i64, pool_idx: i64) -> ReproxyStreamAction {
        if pool_idx >= 0 {
            merge_reproxy_set_cookies(driver.reproxies[pool_idx], slot.producer.continuation.metadata);
            reproxy_pool_release(driver.reproxies, driver.reproxy_active_count, owner_slot, stream_id);
        }
        return ReproxyStreamAction.PassThrough;
    }

fn intercept_h2_stream_reproxy<R, A, S, F>(driver: StreamDriver<R, A, S> & , slot: StreamSlot<S>&,
    owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey,
    options: ServerOptions) -> ReproxyStreamAction {
        if !plan_reproxy_enabled(driver.lifecycle.plan) {
            return ReproxyStreamAction.PassThrough;
        }
        let plan .= driver.lifecycle.plan;
        let owner_slot = options.connections_max + key.slot;
        let request .= owner.requests[key.slot];
        var pool_idx = reproxy_pool_find(driver.reproxies, owner_slot, key.stream_id);
        let cur_remote = pool_idx >= 0 && driver.reproxies[pool_idx].is_remote;
        let cur_leaf = if pool_idx >= 0 && driver.reproxies[pool_idx].target_leaf >= 0 {
            driver.reproxies[pool_idx].target_leaf
        } else {
            request.rewrite_leaf
        };
        if !cur_remote && !reproxy_enabled_for_leaf(plan, cur_leaf) {
            return finalize_h2_reproxy_passthrough(driver, slot, owner_slot, key.stream_id, pool_idx);
        }
        var url_buf: u8[REPROXY_URL_BYTES_MAX] = [0; REPROXY_URL_BYTES_MAX];
        var url_len: i64 = 0;
        if !find_and_strip_reproxy_url(slot.producer.continuation.metadata, url_buf, url_len) || cur_remote {
            return finalize_h2_reproxy_passthrough(driver, slot, owner_slot, key.stream_id, pool_idx);
        }
        if pool_idx < 0 {
            pool_idx = reproxy_pool_acquire(
                driver.reproxies, driver.reproxy_active_count, owner_slot, key.stream_id);
        }
        if pool_idx < 0 {
            cancel_stream_slot(slot, F);
            let _ = h2_minimal_error(owner, session, key, options, 502);
            return ReproxyStreamAction.Handled;
        }
        let rp .= driver.reproxies[pool_idx];
        snapshot_reproxy_set_cookies(rp, slot.producer.continuation.metadata);
        let orig_status = slot.producer.continuation.metadata.status;
        var orig_method_buf: u8[32] = [0; 32];
        let orig_method_len = reproxy_copy_orig_method(rp, slot.request_method, orig_method_buf);
        cancel_stream_slot(slot, F);
        let cur_scope = if rp.target_host_selection.scope >= 0 {
            rp.target_host_selection.scope
        } else if request.admission.host.scope >= 0 {
            request.admission.host.scope
        } else {
            0
        };
        let url_slice = if url_len > 0 {
            url_buf[..url_len]
        } else {
            ""
        };
        let orig_authority = if rp.target_host_len > 0 {
            rp.target_host_buf[..rp.target_host_len]
        } else {
            h2_request_head(request.headers, session.limits.enable_connect_protocol).parsed.host
        };
        if !reproxy_stream_prepare_hop(plan, options, rp, ReproxyStreamTargetInput {
            url: url_slice,
            cur_scope: cur_scope,
            orig_status: orig_status,
            orig_method: orig_method_buf[..orig_method_len],
            listener_id: request.completion.listener_id,
            is_tls: request.tls,
            orig_authority: orig_authority,
        }) {
            reproxy_pool_release(
                driver.reproxies, driver.reproxy_active_count, owner_slot, key.stream_id);
            let _ = h2_minimal_error(owner, session, key, options, 502);
            return ReproxyStreamAction.Handled;
        }
        return ReproxyStreamAction.Redispatch;
    }

fn service_h2_pending_reproxy<R, A, S, H, F, O>(storage: ServerStorage&, options: ServerOptions,
    driver: StreamDriver<R, A, S> & , index: i64, now: i64) {
        let key = storage.http2.streams.slots[index].key;
        let owner_slot = options.connections_max + index;
        let idx = reproxy_pool_find(driver.reproxies, owner_slot, key.stream_id);
        if idx < 0 || !driver.reproxies[idx].pending_dispatch {
            return;
        }
        driver.reproxies[idx].pending_dispatch = false;
        let session .= storage.http2.connections[key.connection_slot];
        let request .= storage.http2.requests[index];
        let head = h2_request_head(request.headers, session.limits.enable_connect_protocol);
        let parsed = head.parsed;
        var cookie: u8[>..] = [];
        var views: HeaderView[>..] = [];
        h2_request_views(request.headers, parsed, cookie, views);
        let header_index = h2_request_index(views);
        let body = h2_request_payload(storage.http2, index);
        var resolved = RedirectResolved {
        };
        let eff_parsed = resolve_h1_dispatch_head(
            driver, request.completion.listener_id, request.tls, parsed, resolved);
        let app_request = h2_build_app_request(request, session, H2AppRequestInputs {
            parsed: eff_parsed,
            views: views,
            index: header_index,
            body_state: RequestBody.Buffered {
                bytes: body[..request.request_count],
            },
        }, driver);
        var turn = H2Turn {
            options: options,
            hooks: storage.hooks,
            now: now,
            ..
        };
        h2_remove_producer(storage.http2.streams, index);
        if !h2_application_reply(storage.http2, session, turn, driver, H2ApplicationRequest {
            key: key,
            request: app_request,
            streaming_input: false,
            queued_outcome: ExecutionOutcome.None,
            endpoint_cache: session.endpoint_cache,
            orig_target: parsed.target,
            orig_host: parsed.host,
            delegated_host: driver_reproxy_host(driver, owner_slot, key.stream_id, eff_parsed.host),
        }, H, default_response_error, O) {
            release_driver_reproxy(driver, owner_slot, key.stream_id);
            h2_reset_request(storage.http2, session, key.stream_id, 2, driver, storage.hooks, O);
        } else {
            h2_mark_ready(storage.http2, session, key);
        }
    }
