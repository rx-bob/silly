namespace silly;

import src.handlers.context;
import src.handlers.state;
import src.http.core.http_headers;
import src.policy.header_rewrite.header_rewrite;
import src.request.forms.request;
import src.response.response;
import src.routing.error_doc.error_doc_dispatch;
import src.routing.error_doc.error_doc_merge;
import src.routing.error_doc.error_doc_stream;
import src.routing.error_doc.error_doc_types;
import src.routing.redirect.redirect_resolve;
import src.routing.redirect.redirect_substitute;
import src.routing.reproxy.reproxy_headers;
import src.routing.reproxy.reproxy_lookup;
import src.routing.reproxy.reproxy_types;
import src.routing.server.route_driver;
import src.routing.server.route_lifecycle;
import src.routing.types.route_types;
import src.server.connection.connection;
import src.server.core.server_options;
import src.streaming.core.stream_driver;

struct ReproxyBufferedState {
    local_slot: ReproxySlot = ReproxySlot {
    },
    pool_idx: i64 = -1,
    cur_scope: i64 = 0,
    cur_leaf: i64 = -1,
    cur_remote: bool = false,
    did_reproxy: bool = false,
}

fn driver_reproxy_enabled(driver: NoState&) -> bool {
    return false;
}

fn driver_reproxy_enabled<R>(driver: RoutePlan<R>&) -> bool {
    return plan_reproxy_enabled(driver);
}

fn driver_reproxy_enabled<R, A>(driver: RouteDriver<R, A> & ) -> bool {
    return plan_reproxy_enabled(driver.plan);
}

fn driver_reproxy_enabled<R, A>(driver: LifecycleDriver<R, A> & ) -> bool {
    return plan_reproxy_enabled(driver.plan);
}

fn driver_reproxy_enabled<R, A, S>(driver: StreamDriver<R, A, S> & ) -> bool {
    return plan_reproxy_enabled(driver.lifecycle.plan);
}

fn release_driver_reproxy(driver: NoState&, owner_slot: i64, stream_id: i64) {
}

fn release_driver_reproxy<R>(driver: RoutePlan<R>&, owner_slot: i64, stream_id: i64) {
}

fn release_driver_reproxy<R, A>(driver: RouteDriver<R, A> & , owner_slot: i64, stream_id: i64) {
}

fn release_driver_reproxy<R, A>(driver: LifecycleDriver<R, A> & , owner_slot: i64, stream_id: i64) {
}

fn release_driver_reproxy<R, A, S>(driver: StreamDriver<R, A, S> & , owner_slot: i64, stream_id: i64) {
    if driver.reproxy_active_count > 0 {
        reproxy_pool_release(driver.reproxies, driver.reproxy_active_count, owner_slot, stream_id);
    }
}

fn reproxy_build_subrequest(orig: Request, target: ReproxyTarget&, replay_body: const u8[:],
    has_replay: bool) -> Request {
        let body_state: RequestBody = if target.preserve_body {
            if has_replay {
                RequestBody.Buffered {
                    bytes: replay_body,
                }
            } else {
                orig.body_state
            }
        } else {
            RequestBody.Buffered {
                bytes: "",
            }
        };
        let framing = if target.preserve_body {
            orig.body_framing
        } else {
            BodyFraming.None
        };
        return Request {
            server_timing: orig.server_timing,
            listener_id: orig.listener_id,
            client_addr: orig.client_addr,
            actual_peer_addr: orig.actual_peer_addr,
            dst_addr: orig.dst_addr,
            http_version: orig.http_version,
            tls: target.is_https,
            host: target.host_buf[..target.host_len],
            host_selection: target.host_selection,
            route_id: target.route_id,
            raw_suffix_start: target.raw_suffix_start,
            method: target.method_buf[..target.method_len],
            target: target.target_buf[..target.target_len],
            headers: orig.headers,
            header_index: orig.header_index,
            body_framing: framing,
            body_state: body_state,
        };
    }

fn reproxy_request_from_slot(orig: Request, slot: ReproxySlot&) -> Request {
    let body_state: RequestBody = if slot.preserve_body {
        if slot.replay_body_len > 0 {
            RequestBody.Buffered {
                bytes: slot.replay_body[..slot.replay_body_len],
            }
        } else {
            orig.body_state
        }
    } else {
        RequestBody.Buffered {
            bytes: "",
        }
    };
    let framing = if slot.preserve_body {
        orig.body_framing
    } else {
        BodyFraming.None
    };
    return Request {
        server_timing: orig.server_timing,
        listener_id: orig.listener_id,
        client_addr: orig.client_addr,
        actual_peer_addr: orig.actual_peer_addr,
        dst_addr: orig.dst_addr,
        http_version: orig.http_version,
        tls: slot.is_https,
        host: slot.target_host_buf[..slot.target_host_len],
        host_selection: slot.target_host_selection,
        route_id: slot.target_route_id,
        raw_suffix_start: slot.target_raw_suffix_start,
        method: slot.fetch_method_buf[..slot.fetch_method_len],
        target: slot.target_buf[..slot.target_len],
        headers: orig.headers,
        header_index: orig.header_index,
        body_framing: framing,
        body_state: body_state,
    };
}

fn driver_resume_reproxy_or_error_doc(driver: NoState&, orig: Request) -> Request {
    return orig;
}

fn driver_resume_reproxy_or_error_doc<R>(driver: RoutePlan<R>&, orig: Request) -> Request {
    return orig;
}

fn driver_resume_reproxy_or_error_doc<R, A>(driver: RouteDriver<R, A> & , orig: Request) -> Request {
    return orig;
}

fn driver_resume_reproxy_or_error_doc<R, A>(driver: LifecycleDriver<R, A> & , orig: Request) -> Request {
    return orig;
}

fn driver_resume_reproxy_or_error_doc<R, A, S>(driver: StreamDriver<R, A, S> & , orig: Request) -> Request {
    if driver.reproxy_active_count > 0 {
        let idx = reproxy_pool_find(driver.reproxies, driver.current, -1);
        if idx >= 0 {
            return reproxy_request_from_slot(orig, driver.reproxies[idx]);
        }
    }
    return driver_resume_error_doc_request(driver, orig);
}

fn driver_resume_h2_reproxy_request(driver: NoState&, owner_slot: i64, stream_id: i64, orig: Request) -> Request {
    return orig;
}

fn driver_resume_h2_reproxy_request<R>(driver: RoutePlan<R>&, owner_slot: i64, stream_id: i64, orig: Request) -> Request {
    return orig;
}

fn driver_resume_h2_reproxy_request<R, A>(driver: RouteDriver<R, A> & , owner_slot: i64, stream_id: i64, orig: Request) -> Request {
    return orig;
}

fn driver_resume_h2_reproxy_request<R, A>(driver: LifecycleDriver<R, A> & , owner_slot: i64, stream_id: i64, orig: Request) -> Request {
    return orig;
}

fn driver_resume_h2_reproxy_request<R, A, S>(driver: StreamDriver<R, A, S> & , owner_slot: i64, stream_id: i64, orig: Request) -> Request {
    if driver.reproxy_active_count > 0 {
        let idx = reproxy_pool_find(driver.reproxies, owner_slot, stream_id);
        if idx >= 0 {
            return reproxy_request_from_slot(orig, driver.reproxies[idx]);
        }
    }
    return orig;
}

fn reproxy_store_target_in_slot(slot: ReproxySlot&, target: ReproxyTarget&, orig_method: const u8[:]) {
    slot.is_remote = target.kind == ReproxyTargetKind.Remote;
    slot.is_https = target.is_https;
    slot.preserve_body = target.preserve_body;
    slot.target_route_id = target.route_id;
    slot.target_raw_suffix_start = target.raw_suffix_start;
    slot.target_host_selection = target.host_selection;
    slot.target_leaf = target.leaf;
    let mlen = redirect_copy_slice(slot.fetch_method_buf, target.method_buf[..target.method_len]);
    slot.fetch_method_len = if mlen >= 0 {
        mlen
    } else {
        0
    };
    let omlen = redirect_copy_slice(slot.orig_client_method_buf, orig_method);
    slot.orig_client_method_len = if omlen >= 0 {
        omlen
    } else {
        0
    };
    let tlen = redirect_copy_slice(slot.target_buf, target.target_buf[..target.target_len]);
    slot.target_len = if tlen >= 0 {
        tlen
    } else {
        0
    };
    let hlen = redirect_copy_slice(slot.target_host_buf, target.host_buf[..target.host_len]);
    slot.target_host_len = if hlen >= 0 {
        hlen
    } else {
        0
    };
}

fn reproxy_reset_response(response: Response&) {
    response.header_fields.clear();
    response.header_bytes.clear();
    response.output.clear();
    response.trailer_count = 0;
    response.status = 200;
    response.phase = ResponsePhase.Empty;
    response.mode = ResponseBodyMode.Buffered;
    response.error = ResponseError.None;
}

fn reproxy_request_leaf<R>(plan: RoutePlan<R>, request: const Request&) -> i64 {
    let scope = if request.host_selection.scope >= 0 {
        request.host_selection.scope
    } else {
        0
    };
    var path_end = request.target.len;
    for index in request.target.len {
        if request.target[index] == '?' {
            path_end = index;
            break;
        }
    }
    var path_buf: u8[REPROXY_TARGET_BYTES_MAX] = [0; REPROXY_TARGET_BYTES_MAX];
    let plen = redirect_copy_slice(path_buf, request.target[..path_end]);
    if plen < 0 {
        return -1;
    }
    return header_rewrite_leaf(plan, scope, request.route_id, path_buf[..plen]);
}

fn reproxy_init_buffered_state<R, A, S>(driver: StreamDriver<R, A, S> & , owner_slot: i64,
    stream_id: i64, request: const Request&, st: ReproxyBufferedState&) {
        let plan .= driver.lifecycle.plan;
        st.pool_idx = reproxy_pool_find(driver.reproxies, owner_slot, stream_id);
        st.cur_scope = if request.host_selection.scope >= 0 {
            request.host_selection.scope
        } else {
            0
        };
        st.cur_leaf = reproxy_request_leaf(plan, request);
        st.cur_remote = false;
        st.did_reproxy = st.pool_idx >= 0;
        if st.pool_idx >= 0 {
            st.local_slot = driver.reproxies[st.pool_idx];
            st.cur_remote = st.local_slot.is_remote;
            if st.local_slot.target_host_selection.scope >= 0 {
                st.cur_scope = st.local_slot.target_host_selection.scope;
            }
            if st.local_slot.target_leaf >= 0 {
                st.cur_leaf = st.local_slot.target_leaf;
            }
        }
    }

fn reproxy_save_slot<R, A, S>(driver: StreamDriver<R, A, S> & , owner_slot: i64, stream_id: i64,
    st: ReproxyBufferedState&) {
        if st.pool_idx < 0 {
            st.pool_idx = reproxy_pool_acquire(
                driver.reproxies, driver.reproxy_active_count, owner_slot, stream_id);
        }
        if st.pool_idx >= 0 {
            st.local_slot.active = true;
            st.local_slot.owner_slot = owner_slot;
            st.local_slot.stream_id = stream_id;
            driver.reproxies[st.pool_idx] = st.local_slot;
        }
    }

fn reproxy_prepare_hop<R>(plan: RoutePlan<R>, options: ServerOptions, request: const Request&,
    url: const u8[:], orig_status: i32, st: ReproxyBufferedState&, target: ReproxyTarget&) -> i64 {
        st.did_reproxy = true;
        st.local_slot.delegations += 1;
        if st.local_slot.delegations > plan_max_delegations(plan) {
            emit_reproxy_diagnostic(error_destination(options),
                "delegation_limit_exceeded", st.local_slot.delegations);
            return -1;
        }
        let auth = request_authority(request.target, request.headers);
        let ok = url.len > 0 && resolve_reproxy_target(plan, ReproxyTargetInput {
            url: url,
            orig_scope: st.cur_scope,
            orig_status: orig_status,
            orig_method: request.method,
            orig_host: HostContext {
                listener_id: request.listener_id,
                authority: auth,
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
                "invalid_reproxy_url", st.local_slot.delegations);
            return -1;
        }
        reproxy_store_target_in_slot(st.local_slot, target, request.method);
        return 1;
    }

fn apply_buffered_reproxy_h1<H>(driver: NoState&, connection: Connection&, options: ServerOptions, request: const Request&, response: const Response&, out_resp: Response&) -> i64 {
    return 0;
}

fn apply_buffered_reproxy_h1<R, H>(driver: RoutePlan<R>&, connection: Connection&, options: ServerOptions, request: const Request&, response: const Response&, out_resp: Response&) -> i64 {
    return 0;
}

fn apply_buffered_reproxy_h1<R, A, H>(driver: RouteDriver<R, A> & , connection: Connection&, options: ServerOptions, request: const Request&, response: const Response&, out_resp: Response&) -> i64 {
    return 0;
}

fn apply_buffered_reproxy_h1<R, A, H>(driver: LifecycleDriver<R, A> & , connection: Connection&, options: ServerOptions, request: const Request&, response: const Response&, out_resp: Response&) -> i64 {
    return 0;
}

fn apply_buffered_reproxy_h1<R, A, S, H>(driver: StreamDriver<R, A, S> & , connection: Connection&,
    options: ServerOptions, request: const Request&, response: const Response&,
    out_resp: Response&) -> i64 {
        if !plan_reproxy_enabled(driver.lifecycle.plan) {
            return 0;
        }
        let owner_slot = driver.current;
        var st = ReproxyBufferedState {
        };
        reproxy_init_buffered_state(driver, owner_slot, -1, request, st);
        var url_peek: u8[1] = [0; 1];
        var url_peek_len: i64 = 0;
        if !st.did_reproxy && !peek_reproxy_url(response, url_peek, url_peek_len) {
            return 0;
        }
        var cur_f: HeaderField[>..] = [];
        var cur_h: u8[>..] = [];
        var cur_o: u8[>..] = [];
        var cur_resp = Response {
            limits: options.limits,
            header_fields: cur_f,
            header_bytes: cur_h,
            output: cur_o,
            ..
        };
        append_reproxy_response(cur_resp, response);
        while true {
            if !st.cur_remote && !reproxy_enabled_for_leaf(driver.lifecycle.plan, st.cur_leaf) {
                break;
            }
            var url_buf: u8[REPROXY_URL_BYTES_MAX] = [0; REPROXY_URL_BYTES_MAX];
            var url_len: i64 = 0;
            if !find_and_strip_reproxy_url(cur_resp, url_buf, url_len) || st.cur_remote {
                break;
            }
            snapshot_reproxy_set_cookies(st.local_slot, cur_resp);
            var target = ReproxyTarget {
            };
            let url_slice = if url_len > 0 {
                url_buf[..url_len]
            } else {
                ""
            };
            let hop = reproxy_prepare_hop(driver.lifecycle.plan, options, request,
                url_slice, cur_resp.status, st, target);
            if hop < 0 {
                build_reproxy_502_response(cur_resp);
                break;
            }
            reproxy_reset_response(cur_resp);
            let sub_req = reproxy_build_subrequest(request, target,
                st.local_slot.replay_body[..st.local_slot.replay_body_len],
                st.local_slot.replay_body_len > 0);
            var app = default<NoState>();
            var sub_ctx = BufferedContext {
                status_source: null,
                request: sub_req,
                response: cur_resp,
                app: app,
                audit: connection.completion,
                logger: options.resolved_logger,
                endpoint_cache: connection.endpoint_cache,
            };
            H(driver, sub_ctx);
            if park_prefix_reply(driver, connection, options) {
                reproxy_save_slot(driver, owner_slot, -1, st);
                return 2;
            }
            if identity_deferred(driver, cur_resp) {
                reproxy_save_slot(driver, owner_slot, -1, st);
                append_reproxy_response(out_resp, cur_resp);
                return 1;
            }
            st.cur_remote = target.kind == ReproxyTargetKind.Remote;
            if target.host_selection.scope >= 0 {
                st.cur_scope = target.host_selection.scope;
            }
            st.cur_leaf = target.leaf;
        }
        if st.did_reproxy {
            merge_reproxy_set_cookies(st.local_slot, cur_resp);
            if st.pool_idx >= 0 {
                reproxy_pool_release(driver.reproxies, driver.reproxy_active_count, owner_slot, -1);
            }
            append_reproxy_response(out_resp, cur_resp);
            return 1;
        }
        return 0;
    }

fn apply_buffered_reproxy_and_error_doc<D, H>(driver: D&, connection: Connection&,
    options: ServerOptions, request: const Request&, response: const Response&,
    out_resp: Response&) -> i64 {
        let rp = apply_buffered_reproxy_h1(driver, connection, options, request, response, out_resp, H);
        if rp != 0 {
            return rp;
        }
        if driver_error_docs_enabled(driver) && is_buffered_error_doc_candidate(response) {
            var cur_f: HeaderField[>..] = [];
            var cur_h: u8[>..] = [];
            var cur_o: u8[>..] = [];
            var cur_resp = Response {
                limits: options.limits,
                header_fields: cur_f,
                header_bytes: cur_h,
                output: cur_o,
                ..
            };
            append_reproxy_response(cur_resp, response);
            let resumed_ed = driver_finish_resumed_error_doc(driver, cur_resp);
            if !resumed_ed {
                var ed_fields: HeaderField[>..] = [];
                var ed_bytes: u8[>..] = [];
                var ed_output: u8[>..] = [];
                var ed_resp = Response {
                    limits: options.limits,
                    header_fields: ed_fields,
                    header_bytes: ed_bytes,
                    output: ed_output,
                    ..
                };
                var ed_target = default<ErrorDocTarget>();
                if fetch_buffered_error_doc(driver, request, cur_resp.status, 0, ed_resp, ed_target, H) {
                    let _ = merge_error_doc_buffered(cur_resp, ed_resp);
                    append_reproxy_response(out_resp, cur_resp);
                    return 1;
                } else if driver_park_error_doc(driver, connection, options, cur_resp, ed_target) {
                    return 2;
                }
            } else {
                append_reproxy_response(out_resp, cur_resp);
                return 1;
            }
        }
        return 0;
    }

fn apply_buffered_reproxy_h2<H>(driver: NoState&, owner_slot: i64, stream_id: i64, options: ServerOptions, request: const Request&, response: const Response&, out_resp: Response&) -> i64 {
    return 0;
}

fn apply_buffered_reproxy_h2<R, H>(driver: RoutePlan<R>&, owner_slot: i64, stream_id: i64, options: ServerOptions, request: const Request&, response: const Response&, out_resp: Response&) -> i64 {
    return 0;
}

fn apply_buffered_reproxy_h2<R, A, H>(driver: RouteDriver<R, A> & , owner_slot: i64, stream_id: i64, options: ServerOptions, request: const Request&, response: const Response&, out_resp: Response&) -> i64 {
    return 0;
}

fn apply_buffered_reproxy_h2<R, A, H>(driver: LifecycleDriver<R, A> & , owner_slot: i64, stream_id: i64, options: ServerOptions, request: const Request&, response: const Response&, out_resp: Response&) -> i64 {
    return 0;
}

fn apply_buffered_reproxy_h2<R, A, S, H>(driver: StreamDriver<R, A, S> & , owner_slot: i64,
    stream_id: i64, options: ServerOptions, request: const Request&, response: const Response&,
    out_resp: Response&) -> i64 {
        if !plan_reproxy_enabled(driver.lifecycle.plan) {
            return 0;
        }
        var st = ReproxyBufferedState {
        };
        reproxy_init_buffered_state(driver, owner_slot, stream_id, request, st);
        var url_peek: u8[1] = [0; 1];
        var url_peek_len: i64 = 0;
        if !st.did_reproxy && !peek_reproxy_url(response, url_peek, url_peek_len) {
            return 0;
        }
        var cur_f: HeaderField[>..] = [];
        var cur_h: u8[>..] = [];
        var cur_o: u8[>..] = [];
        var cur_resp = Response {
            limits: options.limits,
            header_fields: cur_f,
            header_bytes: cur_h,
            output: cur_o,
            ..
        };
        append_reproxy_response(cur_resp, response);
        while true {
            if !st.cur_remote && !reproxy_enabled_for_leaf(driver.lifecycle.plan, st.cur_leaf) {
                break;
            }
            var url_buf: u8[REPROXY_URL_BYTES_MAX] = [0; REPROXY_URL_BYTES_MAX];
            var url_len: i64 = 0;
            if !find_and_strip_reproxy_url(cur_resp, url_buf, url_len) || st.cur_remote {
                break;
            }
            snapshot_reproxy_set_cookies(st.local_slot, cur_resp);
            var target = ReproxyTarget {
            };
            let url_slice = if url_len > 0 {
                url_buf[..url_len]
            } else {
                ""
            };
            let hop = reproxy_prepare_hop(driver.lifecycle.plan, options, request,
                url_slice, cur_resp.status, st, target);
            if hop < 0 {
                build_reproxy_502_response(cur_resp);
                break;
            }
            reproxy_reset_response(cur_resp);
            let sub_req = reproxy_build_subrequest(request, target,
                st.local_slot.replay_body[..st.local_slot.replay_body_len],
                st.local_slot.replay_body_len > 0);
            var app = default<NoState>();
            var sub_ctx = BufferedContext {
                status_source: null,
                request: sub_req,
                response: cur_resp,
                app: app,
                logger: options.resolved_logger,
            };
            H(driver, sub_ctx);
            if prefix_reply_pending(driver) {
                reproxy_save_slot(driver, owner_slot, stream_id, st);
                return 2;
            }
            if identity_deferred(driver, cur_resp) {
                reproxy_save_slot(driver, owner_slot, stream_id, st);
                append_reproxy_response(out_resp, cur_resp);
                return 1;
            }
            st.cur_remote = target.kind == ReproxyTargetKind.Remote;
            if target.host_selection.scope >= 0 {
                st.cur_scope = target.host_selection.scope;
            }
            st.cur_leaf = target.leaf;
        }
        if st.did_reproxy {
            merge_reproxy_set_cookies(st.local_slot, cur_resp);
            if st.pool_idx >= 0 {
                reproxy_pool_release(
                    driver.reproxies, driver.reproxy_active_count, owner_slot, stream_id);
            }
            append_reproxy_response(out_resp, cur_resp);
            return 1;
        }
        return 0;
    }
