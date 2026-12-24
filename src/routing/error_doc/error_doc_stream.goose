namespace silly;

import src.handlers.context;
import src.handlers.state;
import src.http.core.http_headers;
import src.policy.header_rewrite.header_rewrite;
import src.request.forms.request;
import src.response.response;
import src.routing.error_doc.error_doc_dispatch;
import src.routing.error_doc.error_doc_lookup;
import src.routing.error_doc.error_doc_merge;
import src.routing.error_doc.error_doc_types;
import src.routing.redirect.redirect_dispatch;
import src.routing.redirect.redirect_types;
import src.routing.server.route_driver;
import src.routing.server.route_lifecycle;
import src.routing.types.route_match;
import src.routing.types.route_types;
import src.streaming.core.stream_driver;

fn driver_error_doc_resolve(driver: NoState&, request: const Request&, status: i32,
    prior_hops: i64, out: ErrorDocTarget&) -> bool {
        return false;
    }

fn driver_error_doc_resolve<R>(driver: RoutePlan<R>&, request: const Request&, status: i32,
    prior_hops: i64, out: ErrorDocTarget&) -> bool {
        if !plan_error_docs_enabled(driver) {
            return false;
        }
        let orig_scope = if request.host_selection.scope >= 0 {
            request.host_selection.scope
        } else {
            0
        };
        let orig_leaf = header_rewrite_leaf(driver, orig_scope, request.route_id,
            error_doc_target_path(request.target));
        let matched = error_doc_lookup(driver, orig_leaf, status);
        if !matched.found {
            return false;
        }
        let auth = request_authority(request.target, request.headers);
        return resolve_error_doc_target(driver, ErrorDocTargetInput {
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
        }, out);
    }

fn driver_error_doc_resolve<R, A>(driver: RouteDriver<R, A> & , request: const Request&, status: i32,
    prior_hops: i64, out: ErrorDocTarget&) -> bool {
        return driver_error_doc_resolve(driver.plan, request, status, prior_hops, out);
    }

fn driver_error_doc_resolve<R, A>(driver: LifecycleDriver<R, A> & , request: const Request&, status: i32,
    prior_hops: i64, out: ErrorDocTarget&) -> bool {
        return driver_error_doc_resolve(driver.plan, request, status, prior_hops, out);
    }

fn driver_error_doc_resolve<R, A, S>(driver: StreamDriver<R, A, S> & , request: const Request&, status: i32,
    prior_hops: i64, out: ErrorDocTarget&) -> bool {
        return driver_error_doc_resolve(driver.lifecycle.plan, request, status, prior_hops, out);
    }

fn release_driver_error_doc(driver: NoState&, owner_slot: i64, stream_id: i64) {
}

fn release_driver_error_doc<R>(driver: RoutePlan<R>&, owner_slot: i64, stream_id: i64) {
}

fn release_driver_error_doc<R, A>(driver: RouteDriver<R, A> & , owner_slot: i64, stream_id: i64) {
}

fn release_driver_error_doc<R, A>(driver: LifecycleDriver<R, A> & , owner_slot: i64, stream_id: i64) {
}

fn release_driver_error_doc<R, A, S>(driver: StreamDriver<R, A, S> & , owner_slot: i64, stream_id: i64) {
    if driver.error_doc_active_count > 0 {
        error_doc_pool_release(driver.error_docs, driver.error_doc_active_count, owner_slot, stream_id);
    }
}

fn maybe_merge_error_doc_stream_head(driver: NoState&, owner_slot: i64, stream_id: i64,
    response: Response&) -> ResponseError {
        return ResponseError.None;
    }

fn maybe_merge_error_doc_stream_head<R>(driver: RoutePlan<R>&, owner_slot: i64, stream_id: i64,
    response: Response&) -> ResponseError {
        return ResponseError.None;
    }

fn maybe_merge_error_doc_stream_head<R, A>(driver: RouteDriver<R, A> & , owner_slot: i64, stream_id: i64,
    response: Response&) -> ResponseError {
        return ResponseError.None;
    }

fn maybe_merge_error_doc_stream_head<R, A>(driver: LifecycleDriver<R, A> & , owner_slot: i64, stream_id: i64,
    response: Response&) -> ResponseError {
        return ResponseError.None;
    }

fn maybe_merge_error_doc_stream_head<R, A, S>(driver: StreamDriver<R, A, S> & , owner_slot: i64,
    stream_id: i64, response: Response&) -> ResponseError {
        if driver.error_doc_active_count == 0 {
            return ResponseError.None;
        }
        let idx = error_doc_pool_find(driver.error_docs, owner_slot, stream_id);
        if idx < 0 {
            return ResponseError.None;
        }
        var err = ResponseError.None;
        if response.status == 200 {
            err = merge_error_doc_stream_headers(driver.error_docs[idx], response);
        } else {
            restore_error_doc_fallback(driver.error_docs[idx], response);
        }
        error_doc_pool_release(driver.error_docs, driver.error_doc_active_count, owner_slot, stream_id);
        return err;
    }

fn is_buffered_error_doc_candidate(response: const Response&) -> bool {
    return response.phase == ResponsePhase.Prepared
        && response.mode == ResponseBodyMode.Buffered
        && response.status >= ERROR_DOC_STATUS_MIN
        && response.status <= ERROR_DOC_STATUS_MAX;
}

fn fetch_buffered_error_doc<D, H>(driver: D&, request: const Request&, orig_status: i32,
    prior_hops: i64, doc_response: Response&) -> bool {
        if !driver_error_docs_enabled(driver) {
            return false;
        }
        if orig_status < ERROR_DOC_STATUS_MIN || orig_status > ERROR_DOC_STATUS_MAX {
            return false;
        }
        var target = ErrorDocTarget {
        };
        if !driver_error_doc_resolve(driver, request, orig_status, prior_hops, target) {
            return false;
        }
        var sub_req = error_doc_build_subrequest(request, target, target.target_buf[..target.target_len]);
        var app = NoState {
        };
        var info_state = InformationalOutput {
        };
        var info_offer = InformationalOffer {
            state: info_state,
            bytes: EMPTY_INFORMATIONAL_STORAGE,
            informational_active: false,
        };
        var sub_ctx = BufferedContext {
            request: sub_req,
            response: doc_response,
            app: app,
            informational_output: info_offer,
            ..
        };
        H(driver, sub_ctx);
        return doc_response.phase == ResponsePhase.Prepared
            && doc_response.mode == ResponseBodyMode.Buffered
            && doc_response.status == 200;
    }
