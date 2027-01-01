namespace silly;

import src.policy.acl.acl_types;
import src.policy.acl.trie_addr;
import src.policy.acl.trie_addr_build;
import src.tunnel.connect.connect_handler;

fn is_acl_op(op: HeaderRewrite) -> bool {
    return op == HeaderRewrite.AclRule || op == HeaderRewrite.AclTrustedProxy;
}

fn acl_clear_trusted_proxies<R>(router: Router<R>&) {
    if !acl_router_ready(router) {
        return;
    }
    acl_push_decl(router, HeaderRewrite.AclTrustedProxy, 0, 0, 1);
}

struct AclIpCache {
    direct: ResolvedClientIp,
    fwd: ResolvedClientIp,
}

const ACL_TRIE_NODE_BYTES: i64 = 9;
const ACL_RULE_RECORD_BYTES: i64 = 45;
const ACL_HEADER_RECORD_BYTES: i64 = 16;
const ACL_PRED_RECORD_BYTES: i64 = 29;

fn acl_pack_u32_le(out: u8[>..]&, v: u32) {
    out.push((v & 255) as u8);
    out.push(((v >> 8) & 255) as u8);
    out.push(((v >> 16) & 255) as u8);
    out.push(((v >> 24) & 255) as u8);
}

fn acl_pack_i32_le(out: u8[>..]&, v: i32) {
    let u: i64 = if v < 0 {
        (v as i64) + 4294967296
    } else {
        v
    };
    out.push((u & 255) as u8);
    out.push(((u >> 8) & 255) as u8);
    out.push(((u >> 16) & 255) as u8);
    out.push(((u >> 24) & 255) as u8);
}

fn acl_read_u32_le(bytes: const u8[:], off: i64) -> u32 {
    let b0 = bytes[off] as u32;
    let b1 = (bytes[off + 1] as u32) << 8;
    let b2 = (bytes[off + 2] as u32) << 16;
    let b3 = (bytes[off + 3] as u32) << 24;
    return b0 | b1 | b2 | b3;
}

fn acl_read_i32_le(bytes: const u8[:], off: i64) -> i32 {
    let b0 = bytes[off] as i64;
    let b1 = (bytes[off + 1] as i64) << 8;
    let b2 = (bytes[off + 2] as i64) << 16;
    let b3 = (bytes[off + 3] as i64) << 24;
    let u = b0 | b1 | b2 | b3;
    return if u >= 2147483648 {
        (u - 4294967296) as i32
    } else {
        u as i32
    };
}

fn acl_pack_bytes_span(out: u8[>..]&, data: const u8[:]) -> AclSpan {
    let start = out.len;
    for i in data.len {
        out.push(data[i]);
    }
    return AclSpan {
        offset: start,
        len: data.len,
    };
}

fn acl_codec_pack_trie(out: u8[>..]&, trie: TrieAddr&) -> AclSpan {
    let start = out.len;
    for i in trie.nodes.len {
        let node = trie.nodes[i];
        acl_pack_i32_le(out, node.child0);
        acl_pack_i32_le(out, node.child1);
        out.push(if node.terminal {
            1
        } else {
            0
        });
    }
    return AclSpan {
        offset: start,
        len: trie.nodes.len,
    };
}

fn acl_trie_bytes_match_u32(bytes: const u8[:], trie_off: i64, node_count: i64, ip: u32) -> bool {
    if node_count <= 0 {
        return false;
    }
    var cur: i32 = 0;
    for bit_idx in 32 {
        let base = trie_off + cur * ACL_TRIE_NODE_BYTES;
        if bytes[base + 8] != 0 {
            return true;
        }
        let bit = (ip >> (31 - bit_idx)) & 1;
        cur = if bit == 0 {
            acl_read_i32_le(bytes, base)
        } else {
            acl_read_i32_le(bytes, base + 4)
        };
        if cur < 0 || cur >= node_count {
            return false;
        }
    }
    let final_base = trie_off + cur * ACL_TRIE_NODE_BYTES;
    return bytes[final_base + 8] != 0;
}

fn acl_action_to_u8(action: AclAction) -> u8 {
    return match action {
        Allow => 0,
        Deny => 1,
        Redirect => 2,
        Respond => 3,
        Use => 4,
        BasicAuth => 5,
        DosDetector => 6,
    };
}

fn acl_u8_to_action(v: u8) -> AclAction {
    if v == 1 {
        return AclAction.Deny;
    }
    if v == 2 {
        return AclAction.Redirect;
    }
    if v == 3 {
        return AclAction.Respond;
    }
    if v == 4 {
        return AclAction.Use;
    }
    if v == 5 {
        return AclAction.BasicAuth;
    }
    if v == 6 {
        return AclAction.DosDetector;
    }
    return AclAction.Allow;
}

fn acl_kind_to_u8(kind: AclPredicateKind) -> u8 {
    return match kind {
        Addr => 0,
        Path => 1,
        Method => 2,
        Header => 3,
    };
}

fn acl_u8_to_kind(v: u8) -> AclPredicateKind {
    if v == 1 {
        return AclPredicateKind.Path;
    }
    if v == 2 {
        return AclPredicateKind.Method;
    }
    if v == 3 {
        return AclPredicateKind.Header;
    }
    return AclPredicateKind.Addr;
}

fn acl_mode_to_u8(mode: AclStringMatch) -> u8 {
    return match mode {
        Present => 0,
        Exact => 1,
        Prefix => 2,
        Contains => 3,
    };
}

fn acl_u8_to_mode(v: u8) -> AclStringMatch {
    if v == 1 {
        return AclStringMatch.Exact;
    }
    if v == 2 {
        return AclStringMatch.Prefix;
    }
    if v == 3 {
        return AclStringMatch.Contains;
    }
    return AclStringMatch.Present;
}

fn acl_addr_source_to_u8(src: AclAddrSource) -> u8 {
    return match src {
        Direct => 0,
        Forwarded => 1,
    };
}

fn acl_bytes_slice(bytes: const u8[:], off: i64, len: i64) -> const u8[:] {
    if len <= 0 {
        return "";
    }
    return bytes[off..(off + len)];
}

fn acl_u8_to_addr_source(v: u8) -> AclAddrSource {
    if v == 0 {
        return AclAddrSource.Direct;
    }
    return AclAddrSource.Forwarded;
}

fn acl_resolve_peer<A, S>(routed: Context<A, S> & ) -> PeerAddress {
    let ep = resolve_forwarding_endpoints(routed, true, false);
    if ep.client_addr.origin != PeerOrigin.None {
        return ep.client_addr;
    }
    return routed.request.actual_peer_addr;
}

fn acl_write_packed_response<A, S>(ctx: Context<A, S> & , bytes: const u8[:], rule_off: i64,
    action: AclAction) {
        let status = acl_read_i32_le(bytes, rule_off + 5);
        let loc_off = acl_read_i32_le(bytes, rule_off + 13) as i64;
        let loc_len = acl_read_i32_le(bytes, rule_off + 17) as i64;
        let body_off = acl_read_i32_le(bytes, rule_off + 21) as i64;
        let body_len = acl_read_i32_le(bytes, rule_off + 25) as i64;
        let hdr_count = acl_read_i32_le(bytes, rule_off + 29) as i64;
        let hdr_off = acl_read_i32_le(bytes, rule_off + 33) as i64;
        let final_status: i32 = if status > 0 {
            status
        } else if action == AclAction.Redirect {
            302
        } else {
            403
        };
        if begin_response(ctx.response, final_status) != ResponseError.None {
            return;
        }
        if action == AclAction.Redirect && loc_len > 0 {
            let loc = bytes[loc_off..loc_off + loc_len];
            if add_header(ctx.response, "Location", loc) != ResponseError.None {
                return;
            }
        }
        for i in hdr_count {
            let h_base = hdr_off + i * ACL_HEADER_RECORD_BYTES;
            let n_off = acl_read_i32_le(bytes, h_base) as i64;
            let n_len = acl_read_i32_le(bytes, h_base + 4) as i64;
            let v_off = acl_read_i32_le(bytes, h_base + 8) as i64;
            let v_len = acl_read_i32_le(bytes, h_base + 12) as i64;
            let h_name = bytes[n_off..n_off + n_len];
            let h_val = bytes[v_off..v_off + v_len];
            if add_header(ctx.response, h_name, h_val) != ResponseError.None {
                return;
            }
        }
        if body_len > 0 {
            if append_body(ctx.response, bytes[body_off..body_off + body_len]) != ResponseError.None {
                return;
            }
        }
        let _ = prepare_response(ctx.response);
    }

fn acl_resume_use<R, A, S, H, C>(plan: RoutePlan<R>&, routed: Context<A, S> & ,
    first: i64) -> bool {
        let pending .= routed.stream_start;
        if !pending {
            return false;
        }
        pending.prefix_resume = false;
        pending.prefix_pending = false;
        let connect_resume = connect_prefix_resume_active(routed);
        let disposition = if connect_resume {
            AttemptDisposition.Final
        } else {
            complete_prefix_file(routed)
        };
        if disposition == AttemptDisposition.Pending {
            pending.prefix_action = first;
            return true;
        }
        if connect_resume || pending.prefix_index.resolved || pending.prefix_index.script_resolved {
            routed.attempt_disposition = AttemptDisposition.Final;
            endpoint(routed, plan.prefix_actions[first], H);
            if routed.attempt_disposition == AttemptDisposition.Pending {
                pending.prefix_action = first;
                return true;
            }
            if routed.attempt_disposition != AttemptDisposition.Declined {
                C(routed.app, handler_outcome(routed.response, RouteSelection.Matched));
                return true;
            }
        } else if disposition != AttemptDisposition.Declined {
            C(routed.app, handler_outcome(routed.response, RouteSelection.Matched));
            return true;
        }
        return false;
    }
