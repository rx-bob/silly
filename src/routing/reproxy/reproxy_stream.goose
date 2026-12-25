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
        if !find_and_strip_reproxy_url(slot.producer.continuation.metadata, url_buf, url_len) {
            return ReproxyStreamAction.PassThrough;
        }
        if cur_remote {
            return ReproxyStreamAction.PassThrough;
        }
        if connection.streamed_input && connection.reader.status != BodyStatus.Complete {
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
        snapshot_reproxy_set_cookies(rp, slot.producer.continuation.metadata);
        let orig_status = slot.producer.continuation.metadata.status;
        var orig_method_buf: u8[32] = [0; 32];
        var orig_method_len: i64 = 0;
        if rp.orig_client_method_len > 0 {
            orig_method_len = rp.orig_client_method_len;
            for i in orig_method_len {
                orig_method_buf[i] = rp.orig_client_method_buf[i];
            }
        } else {
            orig_method_len = min(slot.request_method.len, 32);
            for i in orig_method_len {
                orig_method_buf[i] = slot.request_method[i];
            }
        }
        cancel_stream_slot(slot, F);
        rp.delegations += 1;
        if rp.delegations > plan_max_delegations(plan) {
            emit_reproxy_diagnostic(error_destination(options),
                "delegation_limit_exceeded", rp.delegations);
            render_h1_reproxy_502(connection, buffers, options, rp);
            reproxy_pool_release(driver.reproxies, driver.reproxy_active_count, owner_slot, -1);
            return ReproxyStreamAction.Handled;
        }
        if (orig_status == 307 || orig_status == 308) && rp.replay_body_overflow {
            emit_reproxy_diagnostic(error_destination(options),
                "reproxy_body_unavailable", rp.delegations);
            render_h1_reproxy_502(connection, buffers, options, rp);
            reproxy_pool_release(driver.reproxies, driver.reproxy_active_count, owner_slot, -1);
            return ReproxyStreamAction.Handled;
        }
        let cur_scope = if rp.target_host_selection.scope >= 0 {
            rp.target_host_selection.scope
        } else if connection.rewrite_leaf >= 0
            && connection.rewrite_leaf < plan.rewrite_path_scopes.len {
                plan.rewrite_path_scopes[connection.rewrite_leaf].host_scope
        } else {
            0
        };
        var target = ReproxyTarget {
        };
        let ok = url_len > 0 && resolve_reproxy_target(plan, ReproxyTargetInput {
            url: url_buf[..url_len],
            orig_scope: cur_scope,
            orig_status: orig_status,
            orig_method: orig_method_buf[..orig_method_len],
            orig_host: HostContext {
                listener_id: connection.listener_id,
                authority: host_scope_name(plan, cur_scope),
                port: if connection.tls_session != 0 {
                    443
                } else {
                    80
                },
            },
            is_tls: connection.tls_session != 0,
        }, target);
        if !ok {
            emit_reproxy_diagnostic(error_destination(options),
                "invalid_reproxy_url", rp.delegations);
            render_h1_reproxy_502(connection, buffers, options, rp);
            reproxy_pool_release(driver.reproxies, driver.reproxy_active_count, owner_slot, -1);
            return ReproxyStreamAction.Handled;
        }
        reproxy_store_target_in_slot(rp, target, orig_method_buf[..orig_method_len]);
        rp.pending_dispatch = true;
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

fn reproxy_capture_stream_input<R, A, S>(driver: StreamDriver<R, A, S> & , owner_slot: i64,
    chunk: const u8[:]) {
        if !plan_reproxy_enabled(driver.lifecycle.plan) || chunk.len == 0 {
            return;
        }
        var idx = reproxy_pool_find(driver.reproxies, owner_slot, -1);
        if idx < 0 {
            idx = reproxy_pool_acquire(
                driver.reproxies, driver.reproxy_active_count, owner_slot, -1);
            if idx < 0 {
                return;
            }
        }
        let rp .= driver.reproxies[idx];
        if rp.replay_body_overflow {
            return;
        }
        if chunk.len > REPROXY_REPLAY_BODY_MAX - rp.replay_body_len {
            rp.replay_body_overflow = true;
            return;
        }
        for i in chunk.len {
            rp.replay_body[rp.replay_body_len + i] = chunk[i];
        }
        rp.replay_body_len += chunk.len;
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
            return ReproxyStreamAction.PassThrough;
        }
        var url_buf: u8[REPROXY_URL_BYTES_MAX] = [0; REPROXY_URL_BYTES_MAX];
        var url_len: i64 = 0;
        if !find_and_strip_reproxy_url(slot.producer.continuation.metadata, url_buf, url_len) {
            return ReproxyStreamAction.PassThrough;
        }
        if cur_remote {
            return ReproxyStreamAction.PassThrough;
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
        let orig_method_len = min(slot.request_method.len, 32);
        for i in orig_method_len {
            orig_method_buf[i] = slot.request_method[i];
        }
        cancel_stream_slot(slot, F);
        rp.delegations += 1;
        if rp.delegations > plan_max_delegations(plan) {
            emit_reproxy_diagnostic(error_destination(options),
                "delegation_limit_exceeded", rp.delegations);
            reproxy_pool_release(
                driver.reproxies, driver.reproxy_active_count, owner_slot, key.stream_id);
            let _ = h2_minimal_error(owner, session, key, options, 502);
            return ReproxyStreamAction.Handled;
        }
        let cur_scope = if rp.target_host_selection.scope >= 0 {
            rp.target_host_selection.scope
        } else if request.admission.host.scope >= 0 {
            request.admission.host.scope
        } else {
            0
        };
        var target = ReproxyTarget {
        };
        let ok = url_len > 0 && resolve_reproxy_target(plan, ReproxyTargetInput {
            url: url_buf[..url_len],
            orig_scope: cur_scope,
            orig_status: orig_status,
            orig_method: orig_method_buf[..orig_method_len],
            orig_host: HostContext {
                listener_id: request.completion.listener_id,
                authority: host_scope_name(plan, cur_scope),
                port: if request.tls {
                    443
                } else {
                    80
                },
            },
            is_tls: request.tls,
        }, target);
        if !ok {
            emit_reproxy_diagnostic(error_destination(options),
                "invalid_reproxy_url", rp.delegations);
            reproxy_pool_release(
                driver.reproxies, driver.reproxy_active_count, owner_slot, key.stream_id);
            let _ = h2_minimal_error(owner, session, key, options, 502);
            return ReproxyStreamAction.Handled;
        }
        reproxy_store_target_in_slot(rp, target, orig_method_buf[..orig_method_len]);
        rp.pending_dispatch = true;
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
        }, H, default_response_error, O) {
            release_driver_reproxy(driver, owner_slot, key.stream_id);
            h2_reset_request(storage.http2, session, key.stream_id, 2, driver, storage.hooks, O);
        } else {
            h2_mark_ready(storage.http2, session, key);
        }
    }
