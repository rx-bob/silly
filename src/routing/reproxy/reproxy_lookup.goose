namespace silly;

import src.policy.header_rewrite.header_rewrite;
import src.routing.redirect.redirect_resolve;
import src.routing.redirect.redirect_substitute;
import src.routing.redirect.redirect_types;
import src.routing.reproxy.reproxy_types;
import src.routing.types.route_match;
import src.routing.types.route_types;
import src.streaming.core.stream_driver;

fn reproxy_enabled_for_leaf<R>(plan: RoutePlan<R>, leaf: i64) -> bool {
    if !plan_reproxy_enabled(plan) {
        return false;
    }
    if leaf < 0 || leaf >= plan.rewrite_selections.len {
        return false;
    }
    return plan.rewrite_selections[leaf].reproxy;
}

fn reproxy_effective_method<R>(plan: RoutePlan<R>, scope: i64, orig_status: i32,
    orig_method: const u8[:], target: const u8[:], is_remote: bool) -> const u8[:] {
        if orig_status == 307 || orig_status == 308 {
            return orig_method;
        }
        if !is_remote && orig_method == "HEAD" {
            let matched = match_scoped_route(plan, scope, "HEAD", target);
            if matched.result == RouteMatchResult.Matched {
                return "HEAD";
            }
        }
        return "GET";
    }

fn reproxy_target_path_only(target: u8[:]) -> u8[:] {
    var end = target.len;
    for index in target.len {
        if target[index] == '?' {
            end = index;
            break;
        }
    }
    return target[..end];
}

fn reproxy_copy_from_redirect<R>(plan: RoutePlan<R>, redir: RedirectResolved,
    out: ReproxyTarget&) -> bool {
        let tlen = redirect_copy_slice(out.target_buf, redir.target_buf[..redir.target_len]);
        let hlen = redirect_copy_slice(out.host_buf, redir.host_buf[..redir.host_len]);
        let mlen = redirect_copy_slice(out.method_buf, redir.method_buf[..redir.method_len]);
        if tlen < 0 || hlen < 0 || mlen < 0 || redir.route_id < 0 {
            out.kind = ReproxyTargetKind.Invalid;
            return false;
        }
        out.kind = ReproxyTargetKind.Internal;
        out.route_id = redir.route_id;
        out.raw_suffix_start = redir.raw_suffix_start;
        out.host_selection = redir.host_selection;
        out.is_https = redir.is_tls;
        out.target_len = tlen;
        out.host_len = hlen;
        out.method_len = mlen;
        out.leaf = header_rewrite_leaf(plan, redir.host_selection.scope, redir.route_id,
            reproxy_target_path_only(out.target_buf[..out.target_len]));
        return true;
    }

fn reproxy_build_remote_url(url: const u8[:], parsed: ParsedRedirectUrl,
    out: ReproxyTarget&) -> bool {
        let scheme_len = if parsed.is_https {
            8
        } else {
            7
        };
        let auth_end = parsed.path_start;
        let auth = url[scheme_len..auth_end];
        let hlen = redirect_copy_slice(out.host_buf, auth);
        if hlen < 0 {
            return false;
        }
        out.host_len = hlen;
        if parsed.path_bytes > 0 {
            let tlen = redirect_copy_slice(out.target_buf, url);
            if tlen < 0 {
                return false;
            }
            out.target_len = tlen;
            return true;
        }
        let prefix = url[..auth_end];
        let suffix = url[auth_end..];
        if prefix.len + 1 + suffix.len > out.target_buf.len {
            return false;
        }
        var pos: i64 = 0;
        for index in prefix.len {
            out.target_buf[pos] = prefix[index];
            pos += 1;
        }
        out.target_buf[pos] = '/';
        pos += 1;
        for index in suffix.len {
            out.target_buf[pos] = suffix[index];
            pos += 1;
        }
        out.target_len = pos;
        return true;
    }

fn reproxy_finish_internal<R>(plan: RoutePlan<R>, cur_scope: i64, cur_host: HostContext,
    cur_is_tls: bool, out: ReproxyTarget&) -> bool {
        if plan_redirects_enabled(plan) {
            var redir = RedirectResolved {
            };
            resolve_redirect_chain(plan, RedirectChainInput {
                method: out.method_buf[..out.method_len],
                target: out.target_buf[..out.target_len],
                host: HostContext {
                    listener_id: cur_host.listener_id,
                    authority: out.host_buf[..out.host_len],
                    port: cur_host.port,
                },
                is_tls: cur_is_tls,
                starting_hops: 0,
            }, redir);
            if redir.status == RedirectStatus.External || redir.status == RedirectStatus.LimitExceeded
                || redir.status == RedirectStatus.InvalidTarget || redir.status == RedirectStatus.PathLimit {
                    out.kind = ReproxyTargetKind.Invalid;
                    return false;
            }
            if redir.status == RedirectStatus.Internal {
                return reproxy_copy_from_redirect(plan, redir, out);
            }
        }
        let matched = match_scoped_route(plan, cur_scope, out.method_buf[..out.method_len],
            out.target_buf[..out.target_len]);
        if matched.result != RouteMatchResult.Matched || matched.route_id < 0 {
            out.kind = ReproxyTargetKind.Invalid;
            return false;
        }
        out.kind = ReproxyTargetKind.Internal;
        out.route_id = matched.route_id;
        out.raw_suffix_start = matched.raw_suffix_start;
        out.leaf = header_rewrite_leaf(plan, cur_scope, matched.route_id,
            reproxy_target_path_only(out.target_buf[..out.target_len]));
        return true;
    }

fn resolve_reproxy_absolute<R>(plan: RoutePlan<R>, input: ReproxyTargetInput,
    parsed: ParsedRedirectUrl, out: ReproxyTarget&) -> bool {
        var hop_out = RedirectResolved {
        };
        var local_host = input.orig_host;
        var local_tls = input.is_tls;
        let target_len = resolve_absolute_internal_hop(plan, input.url, local_host, local_tls, hop_out);
        if target_len >= 0 {
            let tcopy = redirect_copy_slice(out.target_buf, hop_out.target_buf[..target_len]);
            let hcopy = redirect_copy_slice(out.host_buf, hop_out.host_buf[..hop_out.host_len]);
            if tcopy >= 0 && hcopy >= 0 {
                let check_host = HostContext {
                    listener_id: local_host.listener_id,
                    authority: out.host_buf[..hcopy],
                    port: local_host.port,
                };
                let sel = host_select(plan, check_host);
                if sel.status == HostSelectStatus.MatchedBinding {
                    out.target_len = tcopy;
                    out.host_len = hcopy;
                    out.host_selection = sel;
                    out.is_https = local_tls;
                    let method = reproxy_effective_method(plan, sel.scope, input.orig_status,
                        input.orig_method, out.target_buf[..out.target_len], false);
                    let mcopy = redirect_copy_slice(out.method_buf, method);
                    if mcopy < 0 {
                        out.kind = ReproxyTargetKind.Invalid;
                        return false;
                    }
                    out.method_len = mcopy;
                    return reproxy_finish_internal(plan, sel.scope, check_host, local_tls, out);
                }
            }
        }
        if !reproxy_build_remote_url(input.url, parsed, out) {
            out.kind = ReproxyTargetKind.Invalid;
            return false;
        }
        out.kind = ReproxyTargetKind.Remote;
        out.route_id = REPROXY_REMOTE_ROUTE_ID;
        out.is_https = parsed.is_https;
        let method = reproxy_effective_method(plan, 0, input.orig_status, input.orig_method, "", true);
        let mcopy = redirect_copy_slice(out.method_buf, method);
        if mcopy < 0 {
            out.kind = ReproxyTargetKind.Invalid;
            return false;
        }
        out.method_len = mcopy;
        return true;
    }

fn resolve_reproxy_target<R>(plan: RoutePlan<R>, input: ReproxyTargetInput,
    out: ReproxyTarget&) -> bool {
        out = ReproxyTarget {
        };
        if !valid_reproxy_url(input.url) {
            out.kind = ReproxyTargetKind.Invalid;
            return false;
        }
        let parsed = parse_redirect_url(input.url);
        out.preserve_body = input.orig_status == 307 || input.orig_status == 308;
        if parsed.absolute {
            return resolve_reproxy_absolute(plan, input, parsed, out);
        }
        var norm_buf: u8[REPROXY_TARGET_BYTES_MAX] = [0; REPROXY_TARGET_BYTES_MAX];
        let norm_len = normalize_internal_target(input.url, norm_buf);
        if norm_len < 0 {
            out.kind = ReproxyTargetKind.Invalid;
            return false;
        }
        let tcopy = redirect_copy_slice(out.target_buf, norm_buf[..norm_len]);
        let hcopy = redirect_copy_slice(out.host_buf, input.orig_host.authority);
        if tcopy < 0 || hcopy < 0 {
            out.kind = ReproxyTargetKind.Invalid;
            return false;
        }
        out.target_len = tcopy;
        out.host_len = hcopy;
        out.is_https = input.is_tls;
        out.host_selection = HostSelection {
            status: HostSelectStatus.MatchedBinding,
            scope: input.orig_scope,
        };
        let method = reproxy_effective_method(plan, input.orig_scope, input.orig_status,
            input.orig_method, out.target_buf[..out.target_len], false);
        let mcopy = redirect_copy_slice(out.method_buf, method);
        if mcopy < 0 {
            out.kind = ReproxyTargetKind.Invalid;
            return false;
        }
        out.method_len = mcopy;
        return reproxy_finish_internal(plan, input.orig_scope, input.orig_host, input.is_tls, out);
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
