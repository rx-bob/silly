namespace silly;

import src.handlers.context;
import src.handlers.state;
import src.http.core.http_headers;
import src.policy.header_rewrite.header_rewrite;
import src.request.forms.request;
import src.response.response;
import src.routing.error_doc.error_doc_lookup;
import src.routing.error_doc.error_doc_merge;
import src.routing.error_doc.error_doc_types;
import src.routing.redirect.redirect_dispatch;
import src.routing.redirect.redirect_resolve;
import src.routing.redirect.redirect_types;
import src.routing.server.route_driver;
import src.routing.server.route_lifecycle;
import src.routing.server.route_server;
import src.routing.types.route_match;
import src.routing.types.route_types;
import src.streaming.core.stream_driver;

const EMPTY_ERROR_DOC_HEADERS: HeaderField[0] = [];

fn driver_error_docs_enabled(driver: NoState&) -> bool {
    return false;
}

fn driver_error_docs_enabled<R>(driver: RoutePlan<R>&) -> bool {
    return plan_error_docs_enabled(driver);
}

fn driver_error_docs_enabled<R, A>(driver: RouteDriver<R, A> & ) -> bool {
    return plan_error_docs_enabled(driver.plan);
}

fn driver_error_docs_enabled<R, A>(driver: LifecycleDriver<R, A> & ) -> bool {
    return plan_error_docs_enabled(driver.plan);
}

fn driver_error_docs_enabled<R, A, S>(driver: StreamDriver<R, A, S> & ) -> bool {
    return plan_error_docs_enabled(driver.lifecycle.plan);
}

fn error_doc_pool_acquire(pool: ErrorDocSlot[:], active_count: i64&, owner_slot: i64,
    stream_id: i64) -> i64 {
        for index in pool.len {
            if !pool[index].active {
                pool[index] = ErrorDocSlot {
                    active: true,
                    owner_slot: owner_slot,
                    stream_id: stream_id,
                };
                active_count += 1;
                return index;
            }
        }
        return -1;
    }

fn error_doc_pool_find(pool: ErrorDocSlot[:], owner_slot: i64, stream_id: i64) -> i64 {
    for index in pool.len {
        if pool[index].active && pool[index].owner_slot == owner_slot
            && pool[index].stream_id == stream_id {
                return index;
        }
    }
    return -1;
}

fn error_doc_pool_release(pool: ErrorDocSlot[:], active_count: i64&, owner_slot: i64,
    stream_id: i64) {
        for index in pool.len {
            if pool[index].active && pool[index].owner_slot == owner_slot
                && pool[index].stream_id == stream_id {
                    pool[index].active = false;
                    pool[index].owner_slot = -1;
                    pool[index].stream_id = -1;
                    if active_count > 0 {
                        active_count -= 1;
                    }
            }
        }
    }

fn error_doc_is_dir_slash_redirect(doc: Response&, target: const u8[:]) -> bool {
    if doc.status != 301 || target.len == 0 || target[target.len - 1] == '/' {
        return false;
    }
    let count = doc.header_fields.len - doc.trailer_count;
    for index in count {
        let field = doc.header_fields[index];
        let name = doc.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if !header_name_equal(name, "Location") {
            continue;
        }
        let val = doc.header_bytes[field.value_start..field.value_start + field.value_bytes];
        if val.len == target.len + 1 && val[val.len - 1] == '/' && val[..target.len] == target {
            return true;
        }
    }
    return false;
}

fn error_doc_target_path(target: const u8[:]) -> const u8[:] {
    for index in target.len {
        if target[index] == '?' {
            return target[..index];
        }
    }
    return target;
}

fn error_doc_build_subrequest(orig: Request, target: ErrorDocTarget&, target_slice: const u8[:]) -> Request {
    return Request {
        listener_id: orig.listener_id,
        http_version: orig.http_version,
        tls: orig.tls,
        host: target.host_buf[..target.host_len],
        host_selection: target.host_selection,
        route_id: target.route_id,
        raw_suffix_start: target.raw_suffix_start,
        method: target.method_buf[..target.method_len],
        target: target_slice,
        ..
    };
}

fn dispatch_buffered_error_doc_once<R, A, S, H, C>(plan: RoutePlan<R>&, request: const Request&,
    app: A&, target: ErrorDocTarget&, target_slice: const u8[:], doc_response: Response&) {
        var sub_req = error_doc_build_subrequest(request, target, target_slice);
        var info_state = InformationalOutput {
        };
        var info_offer = InformationalOffer {
            state: info_state,
            bytes: EMPTY_INFORMATIONAL_STORAGE,
            informational_active: false,
            skip_acl: true,
            skip_auth: true,
            skip_dos: true,
        };
        var sub_ctx = Context<A, S> {
            request: sub_req,
            response: doc_response,
            app: app,
            stream_start: null,
            audit: null,
            informational_output: info_offer,
            status_source: null,
            status_view: StatusView.None,
            status_modules: 0,
            ..
        };
        dispatch_route_once(plan, sub_ctx, H, C);
    }

fn dispatch_buffered_error_doc_target<R, A, S, H, C>(plan: RoutePlan<R>&, request: const Request&,
    response: Response&, app: A&, target: ErrorDocTarget&) {
        var doc_fields: HeaderField[>..] = [];
        var doc_bytes: u8[>..] = [];
        var doc_output: u8[>..] = [];
        var doc_response = Response {
            limits: response.limits,
            header_fields: doc_fields,
            header_bytes: doc_bytes,
            output: doc_output,
        };
        dispatch_buffered_error_doc_once<R, A, S>(plan, request, app, target,
            target.target_buf[..target.target_len], doc_response, H, C);
        if doc_response.phase == ResponsePhase.Prepared && doc_response.mode == ResponseBodyMode.Buffered
            && error_doc_is_dir_slash_redirect(doc_response, target.target_buf[..target.target_len])
            && target.hops < plan_max_reprocesses(plan) && target.target_len + 1 <= REDIRECT_TARGET_BYTES_MAX {
                target.target_buf[target.target_len] = '/';
                target.target_len += 1;
                target.hops += 1;
                let slash_match = match_scoped_route(plan, target.host_selection.scope,
                    target.method_buf[..target.method_len], target.target_buf[..target.target_len]);
                if slash_match.result == RouteMatchResult.Matched && slash_match.route_id >= 0 {
                    target.route_id = slash_match.route_id;
                    target.raw_suffix_start = slash_match.raw_suffix_start;
                    doc_fields.clear();
                    doc_bytes.clear();
                    doc_output.clear();
                    reset_reprocessed_response(doc_response);
                    dispatch_buffered_error_doc_once<R, A, S>(plan, request, app, target,
                        target.target_buf[..target.target_len], doc_response, H, C);
                }
        }
        if doc_response.phase == ResponsePhase.Prepared && doc_response.mode == ResponseBodyMode.Buffered
            && doc_response.status == 200 {
                let _ = merge_error_doc_buffered(response, doc_response);
        }
    }

fn dispatch_buffered_error_doc<R, A, S, H, C>(plan: RoutePlan<R>&, request: const Request&,
    response: Response&, app: A&, prior_hops: i64) {
        if !plan_error_docs_enabled(plan) {
            return;
        }
        if response.phase != ResponsePhase.Prepared || response.mode != ResponseBodyMode.Buffered {
            return;
        }
        if response.status < ERROR_DOC_STATUS_MIN || response.status > ERROR_DOC_STATUS_MAX {
            return;
        }
        let orig_scope = if request.host_selection.scope >= 0 {
            request.host_selection.scope
        } else {
            0
        };
        let orig_leaf = header_rewrite_leaf(plan, orig_scope, request.route_id,
            error_doc_target_path(request.target));
        let matched = error_doc_lookup(plan, orig_leaf, response.status);
        if !matched.found {
            return;
        }
        var target = ErrorDocTarget {
        };
        let auth = request_authority(request.target, request.headers);
        let ok = resolve_error_doc_target(plan, ErrorDocTargetInput {
            url: matched.url,
            orig_scope: orig_scope,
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
            starting_hops: prior_hops,
        }, target);
        if !ok {
            return;
        }
        dispatch_buffered_error_doc_target<R, A, S>(plan, request, response, app, target, H, C);
    }
