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

fn driver_reproxy_host(driver: NoState&, owner_slot: i64, stream_id: i64,
    fallback: const u8[:]) -> const u8[:] {
        return fallback;
    }

fn driver_reproxy_host<R>(driver: RoutePlan<R>&, owner_slot: i64, stream_id: i64,
    fallback: const u8[:]) -> const u8[:] {
        return fallback;
    }

fn driver_reproxy_host<R, A>(driver: RouteDriver<R, A> & , owner_slot: i64, stream_id: i64,
    fallback: const u8[:]) -> const u8[:] {
        return fallback;
    }

fn driver_reproxy_host<R, A>(driver: LifecycleDriver<R, A> & , owner_slot: i64, stream_id: i64,
    fallback: const u8[:]) -> const u8[:] {
        return fallback;
    }

fn driver_reproxy_host<R, A, S>(driver: StreamDriver<R, A, S> & , owner_slot: i64, stream_id: i64,
    fallback: const u8[:]) -> const u8[:] {
        if driver.reproxy_active_count > 0 {
            let idx = reproxy_pool_find(driver.reproxies, owner_slot, stream_id);
            if idx >= 0 && driver.reproxies[idx].target_host_len > 0 {
                return driver.reproxies[idx].target_host_buf[..driver.reproxies[idx].target_host_len];
            }
        }
        return fallback;
    }

fn driver_resume_h2_reproxy_request(driver: NoState&, owner_slot: i64, stream_id: i64, orig: Request) -> Request {
    return orig;
}

fn driver_resume_h2_reproxy_request<R>(driver: RoutePlan<R>&, owner_slot: i64,
    stream_id: i64, orig: Request) -> Request {
        return orig;
    }

fn driver_resume_h2_reproxy_request<R, A>(driver: RouteDriver<R, A> & , owner_slot: i64,
    stream_id: i64, orig: Request) -> Request {
        return orig;
    }

fn driver_resume_h2_reproxy_request<R, A>(driver: LifecycleDriver<R, A> & , owner_slot: i64,
    stream_id: i64, orig: Request) -> Request {
        return orig;
    }

fn driver_resume_h2_reproxy_request<R, A, S>(driver: StreamDriver<R, A, S> & , owner_slot: i64,
    stream_id: i64, orig: Request) -> Request {
        if driver.reproxy_active_count > 0 {
            let idx = reproxy_pool_find(driver.reproxies, owner_slot, stream_id);
            if idx >= 0 {
                return reproxy_request_from_slot(orig, driver.reproxies[idx]);
            }
        }
        return orig;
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

fn reproxy_prepare_hop<R>(plan: RoutePlan<R>, hop: ReproxyHopInput, request: const Request&,
    st: ReproxyBufferedState&, target: ReproxyTarget&) -> i64 {
        st.did_reproxy = true;
        st.local_slot.delegations += 1;
        if st.local_slot.delegations > plan_max_delegations(plan) {
            emit_reproxy_diagnostic(error_destination(hop.options),
                "delegation_limit_exceeded", st.local_slot.delegations);
            return -1;
        }
        if (hop.orig_status == 307 || hop.orig_status == 308) && st.local_slot.replay_body_overflow {
            emit_reproxy_diagnostic(error_destination(hop.options),
                "reproxy_body_unavailable", st.local_slot.delegations);
            return -1;
        }
        let auth = request_authority(request.target, request.headers);
        let ok = hop.url.len > 0 && resolve_reproxy_target(plan, ReproxyTargetInput {
            url: hop.url,
            orig_scope: st.cur_scope,
            orig_status: hop.orig_status,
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
            emit_reproxy_diagnostic(error_destination(hop.options),
                "invalid_reproxy_url", st.local_slot.delegations);
            return -1;
        }
        reproxy_store_target_in_slot(st.local_slot, target, request.method);
        return 1;
    }

fn reproxy_sub_offer<D>(driver: D&, dummy_info: InformationalOutput&, leaf: i64,
    request: const Request&, target: const ReproxyTarget&) -> InformationalOffer {
        return InformationalOffer {
            state: dummy_info,
            bytes: EMPTY_INFORMATIONAL_STORAGE,
            informational_active: false,
            request_env: request_env_view(driver, leaf),
            orig_target: request.target,
            orig_host: request.host,
            delegated_host: target.host_buf[..target.host_len],
        };
    }

fn apply_buffered_reproxy_h1<H>(driver: NoState&, connection: Connection&,
    options: ServerOptions, request: const Request&, response: const Response&,
    out_resp: Response&) -> i64 {
        return 0;
    }

fn apply_buffered_reproxy_h1<R, H>(driver: RoutePlan<R>&, connection: Connection&,
    options: ServerOptions, request: const Request&, response: const Response&,
    out_resp: Response&) -> i64 {
        return 0;
    }

fn apply_buffered_reproxy_h1<R, A, H>(driver: RouteDriver<R, A> & , connection: Connection&,
    options: ServerOptions, request: const Request&, response: const Response&,
    out_resp: Response&) -> i64 {
        return 0;
    }

fn apply_buffered_reproxy_h1<R, A, H>(driver: LifecycleDriver<R, A> & , connection: Connection&,
    options: ServerOptions, request: const Request&, response: const Response&,
    out_resp: Response&) -> i64 {
        return 0;
    }

fn reproxy_buffered_extract_url(cur_resp: Response&, st: ReproxyBufferedState&,
    url_buf: u8[:], url_len: i64&) -> bool {
        if !find_and_strip_reproxy_url(cur_resp, url_buf, url_len) || st.cur_remote {
            return false;
        }
        snapshot_reproxy_set_cookies(st.local_slot, cur_resp);
        return true;
    }

fn reproxy_buffered_should_run<R, A, S>(driver: StreamDriver<R, A, S> & , owner_slot: i64,
    stream_id: i64, request: const Request&, response: const Response&,
    st: ReproxyBufferedState&) -> bool {
        if !plan_reproxy_enabled(driver.lifecycle.plan) {
            return false;
        }
        reproxy_init_buffered_state(driver, owner_slot, stream_id, request, st);
        var url_peek: u8[1] = [0; 1];
        var url_peek_len: i64 = 0;
        return st.did_reproxy || peek_reproxy_url(response, url_peek, url_peek_len);
    }

fn reproxy_buffered_finish<R, A, S>(driver: StreamDriver<R, A, S> & , owner_slot: i64,
    stream_id: i64, st: ReproxyBufferedState&, cur_resp: Response&, out_resp: Response&) -> i64 {
        if !st.did_reproxy {
            return 0;
        }
        merge_reproxy_set_cookies(st.local_slot, cur_resp);
        if st.pool_idx >= 0 {
            reproxy_pool_release(driver.reproxies, driver.reproxy_active_count, owner_slot, stream_id);
        }
        append_reproxy_response(out_resp, cur_resp);
        return 1;
    }

fn reproxy_advance_state(st: ReproxyBufferedState&, target: ReproxyTarget) {
    st.cur_remote = target.kind == ReproxyTargetKind.Remote;
    if target.host_selection.scope >= 0 {
        st.cur_scope = target.host_selection.scope;
    }
    st.cur_leaf = target.leaf;
}

fn apply_buffered_reproxy_h1<R, A, S, H>(driver: StreamDriver<R, A, S> & , connection: Connection&,
    options: ServerOptions, request: const Request&, response: const Response&,
    out_resp: Response&) -> i64 {
        let owner_slot = driver.current;
        var st = ReproxyBufferedState {
        };
        if !reproxy_buffered_should_run(driver, owner_slot, -1, request, response, st) {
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
        while st.cur_remote || reproxy_enabled_for_leaf(driver.lifecycle.plan, st.cur_leaf) {
            var url_buf: u8[REPROXY_URL_BYTES_MAX] = [0; REPROXY_URL_BYTES_MAX];
            var url_len: i64 = 0;
            if !reproxy_buffered_extract_url(cur_resp, st, url_buf, url_len) {
                break;
            }
            var target = ReproxyTarget {
            };
            let hop = reproxy_prepare_hop(driver.lifecycle.plan, ReproxyHopInput {
                options: options,
                url: if url_len > 0 {
                    url_buf[..url_len]
                } else {
                    ""
                },
                orig_status: cur_resp.status,
            }, request, st, target);
            if hop < 0 {
                build_reproxy_502_response(cur_resp);
                break;
            }
            reproxy_reset_response(cur_resp);
            let sub_req = reproxy_build_subrequest(request, target,
                st.local_slot.replay_body[..st.local_slot.replay_body_len],
                st.local_slot.replay_body_len > 0);
            var app = default<NoState>();
            var dummy_info = default<InformationalOutput>();
            var sub_offer = reproxy_sub_offer(driver, dummy_info, target.leaf, request, target);
            var sub_ctx = BufferedContext {
                status_source: null,
                request: sub_req,
                response: cur_resp,
                app: app,
                informational_output: sub_offer,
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
            reproxy_advance_state(st, target);
        }
        return reproxy_buffered_finish(driver, owner_slot, -1, st, cur_resp, out_resp);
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

fn apply_buffered_reproxy_h2<H>(driver: NoState&, ctx: ReproxyH2Context,
    request: const Request&, response: const Response&, out_resp: Response&) -> i64 {
        return 0;
    }

fn apply_buffered_reproxy_h2<R, H>(driver: RoutePlan<R>&, ctx: ReproxyH2Context,
    request: const Request&, response: const Response&, out_resp: Response&) -> i64 {
        return 0;
    }

fn apply_buffered_reproxy_h2<R, A, H>(driver: RouteDriver<R, A> & , ctx: ReproxyH2Context,
    request: const Request&, response: const Response&, out_resp: Response&) -> i64 {
        return 0;
    }

fn apply_buffered_reproxy_h2<R, A, H>(driver: LifecycleDriver<R, A> & , ctx: ReproxyH2Context,
    request: const Request&, response: const Response&, out_resp: Response&) -> i64 {
        return 0;
    }

fn apply_buffered_reproxy_h2<R, A, S, H>(driver: StreamDriver<R, A, S> & , ctx: ReproxyH2Context,
    request: const Request&, response: const Response&, out_resp: Response&) -> i64 {
        let owner_slot = ctx.owner_slot;
        let stream_id = ctx.stream_id;
        let options = ctx.options;
        var st = ReproxyBufferedState {
        };
        if !reproxy_buffered_should_run(driver, owner_slot, stream_id, request, response, st) {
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
        while st.cur_remote || reproxy_enabled_for_leaf(driver.lifecycle.plan, st.cur_leaf) {
            var url_buf: u8[REPROXY_URL_BYTES_MAX] = [0; REPROXY_URL_BYTES_MAX];
            var url_len: i64 = 0;
            if !reproxy_buffered_extract_url(cur_resp, st, url_buf, url_len) {
                break;
            }
            var target = ReproxyTarget {
            };
            let hop = reproxy_prepare_hop(driver.lifecycle.plan, ReproxyHopInput {
                options: options,
                url: if url_len > 0 {
                    url_buf[..url_len]
                } else {
                    ""
                },
                orig_status: cur_resp.status,
            }, request, st, target);
            if hop < 0 {
                build_reproxy_502_response(cur_resp);
                break;
            }
            reproxy_reset_response(cur_resp);
            let sub_req = reproxy_build_subrequest(request, target,
                st.local_slot.replay_body[..st.local_slot.replay_body_len],
                st.local_slot.replay_body_len > 0);
            var app = default<NoState>();
            var dummy_info = default<InformationalOutput>();
            var sub_offer = reproxy_sub_offer(driver, dummy_info, target.leaf, request, target);
            var sub_ctx = BufferedContext {
                status_source: null,
                request: sub_req,
                response: cur_resp,
                app: app,
                informational_output: sub_offer,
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
            reproxy_advance_state(st, target);
        }
        return reproxy_buffered_finish(driver, owner_slot, stream_id, st, cur_resp, out_resp);
    }
