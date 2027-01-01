namespace silly;

import std;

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

fn driver_has_active_error_doc(driver: NoState&) -> bool {
    return false;
}

fn driver_has_active_error_doc<R>(driver: RoutePlan<R>&) -> bool {
    return false;
}

fn driver_has_active_error_doc<R, A>(driver: RouteDriver<R, A> & ) -> bool {
    return false;
}

fn driver_has_active_error_doc<R, A>(driver: LifecycleDriver<R, A> & ) -> bool {
    return false;
}

fn driver_has_active_error_doc<R, A, S>(driver: StreamDriver<R, A, S> & ) -> bool {
    return driver.error_doc_active_count > 0
        && error_doc_pool_find(driver.error_docs, driver.current, -1) >= 0;
}

fn driver_resume_error_doc_request(driver: NoState&, orig: Request) -> Request {
    return orig;
}

fn driver_resume_error_doc_request<R>(driver: RoutePlan<R>&, orig: Request) -> Request {
    return orig;
}

fn driver_resume_error_doc_request<R, A>(driver: RouteDriver<R, A> & , orig: Request) -> Request {
    return orig;
}

fn driver_resume_error_doc_request<R, A>(driver: LifecycleDriver<R, A> & , orig: Request) -> Request {
    return orig;
}

fn driver_resume_error_doc_request<R, A, S>(driver: StreamDriver<R, A, S> & , orig: Request) -> Request {
    if driver.error_doc_active_count == 0 {
        return orig;
    }
    let idx = error_doc_pool_find(driver.error_docs, driver.current, -1);
    if idx < 0 {
        return orig;
    }
    let slot .= driver.error_docs[idx];
    return Request {
        listener_id: orig.listener_id,
        http_version: orig.http_version,
        tls: orig.tls,
        host: slot.target_host_buf[..slot.target_host_len],
        host_selection: slot.target_host_selection,
        route_id: slot.target_route_id,
        raw_suffix_start: slot.target_raw_suffix_start,
        method: slot.fetch_method_buf[..slot.fetch_method_len],
        target: slot.target_buf[..slot.target_len],
        ..
    };
}

fn driver_park_error_doc(driver: NoState&, connection: Connection&, options: ServerOptions,
    orig_response: Response&, target: ErrorDocTarget&) -> bool {
        return false;
    }

fn driver_park_error_doc<R>(driver: RoutePlan<R>&, connection: Connection&, options: ServerOptions,
    orig_response: Response&, target: ErrorDocTarget&) -> bool {
        return false;
    }

fn driver_park_error_doc<R, A>(driver: RouteDriver<R, A> & , connection: Connection&,
    options: ServerOptions, orig_response: Response&, target: ErrorDocTarget&) -> bool {
        return false;
    }

fn driver_park_error_doc<R, A>(driver: LifecycleDriver<R, A> & , connection: Connection&,
    options: ServerOptions, orig_response: Response&, target: ErrorDocTarget&) -> bool {
        return false;
    }

fn driver_park_error_doc<R, A, S>(driver: StreamDriver<R, A, S> & , connection: Connection&,
    options: ServerOptions, orig_response: Response&, target: ErrorDocTarget&) -> bool {
        if !driver.slots[driver.current].start.prefix_pending {
            return false;
        }
        let idx = error_doc_pool_acquire(driver.error_docs, driver.error_doc_active_count,
            driver.current, -1);
        if idx < 0 {
            return false;
        }
        let slot .= driver.error_docs[idx];
        snapshot_error_doc_orig(slot, orig_response);
        slot.target_route_id = target.route_id;
        slot.target_raw_suffix_start = target.raw_suffix_start;
        slot.target_host_selection = target.host_selection;
        slot.target_len = redirect_copy_slice(slot.target_buf, target.target_buf[..target.target_len]);
        slot.target_host_len = redirect_copy_slice(slot.target_host_buf,
            target.host_buf[..target.host_len]);
        slot.fetch_method_len = redirect_copy_slice(slot.fetch_method_buf,
            target.method_buf[..target.method_len]);
        slot.hops = target.hops;
        if !park_prefix_reply(driver, connection, options) {
            error_doc_pool_release(driver.error_docs, driver.error_doc_active_count,
                driver.current, -1);
            return false;
        }
        return true;
    }

fn driver_finish_resumed_error_doc(driver: NoState&, response: Response&) -> bool {
    return false;
}

fn driver_finish_resumed_error_doc<R>(driver: RoutePlan<R>&, response: Response&) -> bool {
    return false;
}

fn driver_finish_resumed_error_doc<R, A>(driver: RouteDriver<R, A> & , response: Response&) -> bool {
    return false;
}

fn driver_finish_resumed_error_doc<R, A>(driver: LifecycleDriver<R, A> & , response: Response&) -> bool {
    return false;
}

fn driver_finish_resumed_error_doc<R, A, S>(driver: StreamDriver<R, A, S> & , response: Response&) -> bool {
    if driver.error_doc_active_count == 0 {
        return false;
    }
    let idx = error_doc_pool_find(driver.error_docs, driver.current, -1);
    if idx < 0 {
        return false;
    }
    if response.phase == ResponsePhase.Prepared && response.status == 200 {
        let _ = merge_error_doc_stream_headers(driver.error_docs[idx], response);
    } else {
        restore_error_doc_fallback(driver.error_docs[idx], response);
    }
    error_doc_pool_release(driver.error_docs, driver.error_doc_active_count, driver.current, -1);
    return true;
}

fn is_buffered_error_doc_candidate(response: const Response&) -> bool {
    return response.phase == ResponsePhase.Prepared
        && response.mode == ResponseBodyMode.Buffered
        && response.status >= ERROR_DOC_STATUS_MIN
        && response.status <= ERROR_DOC_STATUS_MAX;
}

fn finish_buffered_error_doc(driver: NoState&, doc_response: Response&) {
}

fn finish_buffered_error_doc<R>(driver: RoutePlan<R>&, doc_response: Response&) {
}

fn finish_buffered_error_doc<R, A>(driver: RouteDriver<R, A> & , doc_response: Response&) {
}

fn finish_buffered_error_doc<R, A>(driver: LifecycleDriver<R, A> & , doc_response: Response&) {
}

fn finish_buffered_error_doc<R, A, S>(driver: StreamDriver<R, A, S> & , doc_response: Response&) {
    let slot .= driver.slots[driver.current];
    if !slot.start.prefix_pending {
        return;
    }
    var file = slot.start.prefix_file;
    slot.start.prefix_file = OwnedFile {
    };
    slot.start.prefix_pending = false;
    slot.start.prefix_resume = false;
    slot.start.state = default<S>();
    var st = file_status(file);
    var tries: i64 = 0;
    while st.status == FileStatus.Pending && tries < 200 {
        sleep_ms(1);
        st = file_status(file);
        tries += 1;
    }
    if st.status != FileStatus.Open {
        close_file(file);
        return;
    }
    let info = static_file_info(file);
    if !info.ok || info.directory {
        close_file(file);
        return;
    }
    if begin_response(doc_response, 200) != ResponseError.None {
        close_file(file);
        return;
    }
    var offset: i64 = 0;
    var buf: u8[16384] = [0; 16384];
    while offset < st.size {
        let count = min(st.size - offset, min(16384, file.chunk_bytes));
        if count <= 0 || !read_file(file, offset, count).ok {
            break;
        }
        var rst = file_status(file);
        var rtries: i64 = 0;
        while rst.status == FileStatus.Pending && rtries < 200 {
            sleep_ms(1);
            rst = file_status(file);
            rtries += 1;
        }
        if rst.status != FileStatus.Chunk || rst.size <= 0 {
            break;
        }
        let n = min(rst.size, 16384);
        if !take_file_chunk(file, buf[..n]).ok {
            break;
        }
        if append_body(doc_response, buf[..n]) != ResponseError.None {
            close_file(file);
            return;
        }
        offset += n;
    }
    close_file(file);
    let _ = prepare_response(doc_response);
}

fn fetch_buffered_error_doc<D, H>(driver: D&, request: const Request&, orig_status: i32,
    prior_hops: i64, doc_response: Response&, target: ErrorDocTarget&) -> bool {
        if !driver_error_docs_enabled(driver) {
            return false;
        }
        if orig_status < ERROR_DOC_STATUS_MIN || orig_status > ERROR_DOC_STATUS_MAX {
            return false;
        }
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
            skip_acl: true,
            skip_auth: true,
            skip_dos: true,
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
