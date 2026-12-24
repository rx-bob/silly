namespace silly;

import src.http.core.http_host;
import src.routing.redirect.redirect_substitute;
import src.routing.redirect.redirect_types;
import src.routing.types.route_match;
import src.routing.types.route_types;

struct RedirectChainInput {
    method: const u8[:] = "",
    target: const u8[:] = "",
    host: HostContext = HostContext {
    },
    is_tls: bool = false,
    starting_hops: i64 = 0,
}

fn redirect_copy_slice(dst: u8[:], src: const u8[:]) -> i64 {
    if src.len > dst.len {
        return -1;
    }
    for index in src.len {
        dst[index] = src[index];
    }
    return src.len;
}

fn redirect_record_hop(history: RedirectHistory&, target: const u8[:], status: i32) {
    history.total_hops += 1;
    if history.count < REDIRECT_HISTORY_SLOTS {
        let slot = history.count;
        let copy_len = if target.len < REDIRECT_HISTORY_ENTRY_MAX {
            target.len
        } else {
            REDIRECT_HISTORY_ENTRY_MAX
        };
        for index in copy_len {
            history.entries[slot].bytes[index] = target[index];
        }
        history.entries[slot].len = copy_len;
        history.entries[slot].status = status;
        history.count += 1;
    } else {
        history.dropped += 1;
    }
}

fn redirect_append_i64(out: u8[:], pos: i64&, value: i64) -> bool {
    var digits: u8[24] = [0; 24];
    var count: i64 = 0;
    var n = value;
    if n < 0 {
        if !redirect_append_byte(out, pos, '-') {
            return false;
        }
        n = -n;
    }
    if n == 0 {
        digits[0] = '0';
        count = 1;
    } else {
        while n > 0 && count < 24 {
            digits[count] = ('0' + (n % 10)) as u8;
            n /= 10;
            count += 1;
        }
    }
    var index = count - 1;
    while index >= 0 {
        if !redirect_append_byte(out, pos, digits[index]) {
            return false;
        }
        index -= 1;
    }
    return true;
}

fn format_redirect_history(history: RedirectHistory, out: u8[:]) -> i64 {
    var pos: i64 = 0;
    for index in history.count {
        if index > 0 {
            if !redirect_append_bytes(out, pos, " -> ") {
                break;
            }
        }
        if !redirect_append_bytes(out, pos, "hop=") || !redirect_append_i64(out, pos, index + 1)
            || !redirect_append_byte(out, pos, ':') {
                break;
        }
        let hop = history.entries[index];
        if !redirect_append_bytes(out, pos, hop.bytes[..hop.len]) {
            break;
        }
    }
    if history.dropped > 0 {
        let _ = redirect_append_bytes(out, pos, " (+");
        let _ = redirect_append_i64(out, pos, history.dropped);
        let _ = redirect_append_bytes(out, pos, " more)");
    }
    return pos;
}

fn resolve_absolute_internal_hop<R>(plan: RoutePlan<R>, sub_target: const u8[:],
    cur_host: HostContext&, cur_is_tls: bool&, out: RedirectResolved&) -> i64 {
        let parsed_next = parse_redirect_url(sub_target);
        if !parsed_next.valid || !parsed_next.absolute {
            return -1;
        }
        var next_host_buf: u8[256] = [0; 256];
        var hpos: i64 = 0;
        let host_part = sub_target[parsed_next.host_start..parsed_next.host_start + parsed_next.host_bytes];
        if !redirect_append_bytes(next_host_buf, hpos, host_part)
            || !redirect_append_port(next_host_buf, hpos, parsed_next.port) {
                return -1;
        }
        let next_port = if parsed_next.port >= 0 {
            parsed_next.port
        } else if parsed_next.is_https {
            443
        } else {
            80
        };
        let next_ctx = HostContext {
            listener_id: cur_host.listener_id,
            authority: next_host_buf[..hpos],
            port: next_port,
        };
        let next_sel = host_select(plan, next_ctx);
        if next_sel.status != HostSelectStatus.MatchedBinding {
            return -1;
        }
        let copied = redirect_copy_slice(out.host_buf, next_host_buf[..hpos]);
        if copied < 0 {
            return -1;
        }
        out.host_len = copied;
        cur_host = HostContext {
            listener_id: cur_host.listener_id,
            authority: out.host_buf[..out.host_len],
            port: next_port,
        };
        cur_is_tls = parsed_next.is_https;
        out.is_tls = cur_is_tls;
        let path_and_q = sub_target[parsed_next.path_start..];
        var norm_buf: u8[REDIRECT_TARGET_BYTES_MAX] = [0; REDIRECT_TARGET_BYTES_MAX];
        let norm_len = normalize_internal_target(path_and_q, norm_buf);
        if norm_len < 0 {
            return -1;
        }
        return redirect_copy_slice(out.target_buf, norm_buf[..norm_len]);
    }

fn resolve_internal_hop<R>(plan: RoutePlan<R>, parsed_dest: ParsedRedirectUrl,
    sub_target: const u8[:], cur_host: HostContext&, cur_is_tls: bool&,
    out: RedirectResolved&) -> bool {
        if parsed_dest.absolute {
            let next_len = resolve_absolute_internal_hop(plan, sub_target, cur_host, cur_is_tls, out);
            if next_len < 0 {
                out.status = RedirectStatus.InvalidTarget;
                out.http_status = 502;
                return false;
            }
            out.target_len = next_len;
            return true;
        }
        var norm_buf: u8[REDIRECT_TARGET_BYTES_MAX] = [0; REDIRECT_TARGET_BYTES_MAX];
        let norm_len = normalize_internal_target(sub_target, norm_buf);
        if norm_len < 0 {
            out.status = RedirectStatus.InvalidTarget;
            out.http_status = 502;
            return false;
        }
        let copied = redirect_copy_slice(out.target_buf, norm_buf[..norm_len]);
        if copied < 0 {
            out.status = RedirectStatus.PathLimit;
            return false;
        }
        out.target_len = copied;
        return true;
    }

fn finish_non_redirect(hops: i64, starting_hops: i64, route_id: i64, suffix_start: i64,
    out: RedirectResolved&) {
        out.status = if hops > starting_hops {
            RedirectStatus.Internal
        } else {
            RedirectStatus.None
        };
        out.hops = hops;
        out.route_id = route_id;
        out.raw_suffix_start = suffix_start;
    }

fn finish_external_redirect(sub_target: const u8[:], redir_status: i32, hops: i64,
    matched: RouteMatch, out: RedirectResolved&) {
        let copied = redirect_copy_slice(out.target_buf, sub_target);
        out.status = if copied < 0 {
            RedirectStatus.PathLimit
        } else {
            RedirectStatus.External
        };
        out.target_len = if copied < 0 {
            0
        } else {
            copied
        };
        out.http_status = redir_status;
        out.hops = hops;
        out.route_id = matched.route_id;
        out.raw_suffix_start = matched.raw_suffix_start;
    }

fn resolve_redirect_init(input: RedirectChainInput, out: RedirectResolved&) -> bool {
    let mlen = redirect_copy_slice(out.method_buf, input.method);
    let tlen = redirect_copy_slice(out.target_buf, input.target);
    let hlen = redirect_copy_slice(out.host_buf, input.host.authority);
    if mlen < 0 || tlen < 0 || hlen < 0 {
        out.status = RedirectStatus.PathLimit;
        return false;
    }
    out.method_len = mlen;
    out.target_len = tlen;
    out.host_len = hlen;
    out.is_tls = input.is_tls;
    return true;
}

fn resolve_redirect_step<R>(plan: RoutePlan<R>, input: RedirectChainInput, cur_host: HostContext&,
    cur_is_tls: bool&, hops: i64&, out: RedirectResolved&) -> bool {
        let host_sel = host_select(plan, cur_host);
        out.host_selection = host_sel;
        if host_sel.status == HostSelectStatus.Unmatched {
            out.status = if hops > input.starting_hops {
                RedirectStatus.InvalidTarget
            } else {
                RedirectStatus.None
            };
            out.hops = hops;
            return false;
        }
        let cur_method = out.method_buf[..out.method_len];
        let cur_target = out.target_buf[..out.target_len];
        let matched = match_scoped_route(plan, host_sel.scope, cur_method, cur_target);
        if matched.result != RouteMatchResult.Matched || matched.route_id < 0
            || !entry_is_redirect(plan.entries[matched.route_id].redirect_flags) {
                finish_non_redirect(hops, input.starting_hops, matched.route_id, matched.raw_suffix_start, out);
                return false;
        }
        let entry = plan.entries[matched.route_id];
        let dest_url = plan.bytes[entry.redirect_url_start..entry.redirect_url_start + entry.redirect_url_bytes];
        let parsed_dest = parse_redirect_url(dest_url);
        let redir_status = entry_redirect_status(entry.redirect_flags);
        var sub_buf: u8[REDIRECT_TARGET_BYTES_MAX] = [0; REDIRECT_TARGET_BYTES_MAX];
        let sub_len = substitute_redirect_target(plan, RedirectSubInput {
            dest_url: dest_url,
            parsed_dest: parsed_dest,
            raw_target: cur_target,
            raw_suffix_start: matched.raw_suffix_start,
            authority: cur_host.authority,
            host_selection: host_sel,
        }, sub_buf);
        if sub_len < 0 {
            out.status = RedirectStatus.InvalidTarget;
            out.hops = hops;
            return false;
        }
        if !entry_redirect_internal(entry.redirect_flags) {
            finish_external_redirect(sub_buf[..sub_len], redir_status, hops, matched, out);
            return false;
        }
        redirect_record_hop(out.history, cur_target, redir_status);
        if hops >= plan_max_reprocesses(plan) {
            out.status = RedirectStatus.LimitExceeded;
            out.http_status = 502;
            out.hops = hops;
            return false;
        }
        if !resolve_internal_hop(plan, parsed_dest, sub_buf[..sub_len], cur_host, cur_is_tls, out) {
            out.hops = hops;
            return false;
        }
        out.method_len = redirect_copy_slice(out.method_buf, redirect_effective_method(redir_status, cur_method));
        hops += 1;
        return true;
    }

fn resolve_redirect_chain<R>(plan: RoutePlan<R>, input: RedirectChainInput, out: RedirectResolved&) {
    out = RedirectResolved {
    };
    if !plan_redirects_enabled(plan) || !resolve_redirect_init(input, out) {
        return;
    }
    var cur_host = HostContext {
        listener_id: input.host.listener_id,
        authority: out.host_buf[..out.host_len],
        port: input.host.port,
    };
    var cur_is_tls = input.is_tls;
    var hops = input.starting_hops;
    while resolve_redirect_step(plan, input, cur_host, cur_is_tls, hops, out) {
    }
}
