namespace silly;

import src.routing.error_doc.error_doc_types;
import src.routing.redirect.redirect_resolve;
import src.routing.redirect.redirect_substitute;
import src.routing.redirect.redirect_types;
import src.routing.types.route_match;
import src.routing.types.route_types;

fn error_doc_lookup<R>(plan: RoutePlan<R>, leaf: i64, status: i32) -> ErrorDocMatch {
    if !plan_error_docs_enabled(plan) {
        return ErrorDocMatch {
        };
    }
    if status < ERROR_DOC_STATUS_MIN || status > ERROR_DOC_STATUS_MAX {
        return ErrorDocMatch {
        };
    }
    if leaf < 0 || leaf >= plan.rewrite_selections.len {
        return ErrorDocMatch {
        };
    }
    let span = plan.rewrite_selections[leaf].error_doc;
    if span.count == 0 {
        return ErrorDocMatch {
        };
    }
    let target_status = status as i64;
    for offset in span.count {
        let cmd = plan.rewrite_commands[span.start + offset];
        if cmd.name_start == target_status {
            return ErrorDocMatch {
                found: true,
                url: plan.bytes[cmd.value_start..cmd.value_start + cmd.value_bytes],
            };
        }
    }
    return ErrorDocMatch {
    };
}

fn error_doc_fetch_method<R>(plan: RoutePlan<R>, scope: i64, orig_method: const u8[:],
    target: const u8[:]) -> const u8[:] {
        if orig_method == "HEAD" {
            let matched = match_scoped_route(plan, scope, "HEAD", target);
            if matched.result == RouteMatchResult.Matched {
                return "HEAD";
            }
        }
        return "GET";
    }

fn error_doc_copy_target_from_redirect(redir: RedirectResolved, out: ErrorDocTarget&) -> bool {
    let tlen = redirect_copy_slice(out.target_buf, redir.target_buf[..redir.target_len]);
    let hlen = redirect_copy_slice(out.host_buf, redir.host_buf[..redir.host_len]);
    let mlen = redirect_copy_slice(out.method_buf, redir.method_buf[..redir.method_len]);
    if tlen < 0 || hlen < 0 || mlen < 0 {
        return false;
    }
    out.route_id = redir.route_id;
    out.raw_suffix_start = redir.raw_suffix_start;
    out.host_selection = redir.host_selection;
    out.target_len = tlen;
    out.host_len = hlen;
    out.method_len = mlen;
    out.hops = redir.hops;
    return out.route_id >= 0;
}

fn resolve_error_doc_initial<R>(plan: RoutePlan<R>, input: ErrorDocTargetInput,
    parsed: ParsedRedirectUrl, cur_host: HostContext&, cur_is_tls: bool&,
    out: ErrorDocTarget&) -> i64 {
        if parsed.absolute {
            var hop_out = RedirectResolved {
            };
            var local_host = cur_host;
            let target_len = resolve_absolute_internal_hop(plan, input.url, local_host, cur_is_tls, hop_out);
            if target_len < 0 {
                return -1;
            }
            let tcopy = redirect_copy_slice(out.target_buf, hop_out.target_buf[..target_len]);
            let hcopy = redirect_copy_slice(out.host_buf, hop_out.host_buf[..hop_out.host_len]);
            if tcopy < 0 || hcopy < 0 {
                return -1;
            }
            out.target_len = tcopy;
            out.host_len = hcopy;
            cur_host = HostContext {
                listener_id: local_host.listener_id,
                authority: out.host_buf[..out.host_len],
                port: local_host.port,
            };
            let cur_sel = host_select(plan, cur_host);
            if cur_sel.status != HostSelectStatus.MatchedBinding {
                return -1;
            }
            out.host_selection = cur_sel;
            return cur_sel.scope;
        }
        var norm_buf: u8[REDIRECT_TARGET_BYTES_MAX] = [0; REDIRECT_TARGET_BYTES_MAX];
        let norm_len = normalize_internal_target(input.url, norm_buf);
        if norm_len < 0 {
            return -1;
        }
        let tcopy = redirect_copy_slice(out.target_buf, norm_buf[..norm_len]);
        let hcopy = redirect_copy_slice(out.host_buf, input.orig_host.authority);
        if tcopy < 0 || hcopy < 0 {
            return -1;
        }
        out.target_len = tcopy;
        out.host_len = hcopy;
        out.host_selection = HostSelection {
            status: HostSelectStatus.MatchedBinding,
            scope: input.orig_scope,
        };
        return input.orig_scope;
    }

fn resolve_error_doc_target<R>(plan: RoutePlan<R>, input: ErrorDocTargetInput,
    out: ErrorDocTarget&) -> bool {
        out = ErrorDocTarget {
        };
        if input.starting_hops >= plan_max_reprocesses(plan) {
            return false;
        }
        let parsed = parse_redirect_url(input.url);
        if !parsed.valid {
            return false;
        }
        var cur_host = input.orig_host;
        var cur_is_tls = input.is_tls;
        let cur_scope = resolve_error_doc_initial(plan, input, parsed, cur_host, cur_is_tls, out);
        if cur_scope < 0 {
            return false;
        }
        let fetch_method = error_doc_fetch_method(plan, cur_scope, input.orig_method,
            out.target_buf[..out.target_len]);
        let mcopy = redirect_copy_slice(out.method_buf, fetch_method);
        if mcopy < 0 {
            return false;
        }
        out.method_len = mcopy;
        let next_hops = input.starting_hops + 1;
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
                starting_hops: next_hops,
            }, redir);
            if redir.status == RedirectStatus.External || redir.status == RedirectStatus.LimitExceeded
                || redir.status == RedirectStatus.InvalidTarget || redir.status == RedirectStatus.PathLimit {
                    return false;
            }
            if redir.status == RedirectStatus.Internal {
                return error_doc_copy_target_from_redirect(redir, out);
            }
        }
        let matched = match_scoped_route(plan, cur_scope, out.method_buf[..out.method_len],
            out.target_buf[..out.target_len]);
        if matched.result != RouteMatchResult.Matched || matched.route_id < 0 {
            return false;
        }
        out.route_id = matched.route_id;
        out.raw_suffix_start = matched.raw_suffix_start;
        out.hops = next_hops;
        return true;
    }
