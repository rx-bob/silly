namespace silly;

import .acl_types;
import .ip_addr;
import .trie_addr;
import src.handlers.context;
import src.request.headers.request_headers;
import src.request.request;
import src.server.proxy_protocol.address;
import src.server.proxy_protocol.types;

fn copy_text_46(src: const u8[:], dst: u8[..46]&) {
    let n = if src.len > 46 {
        46
    } else {
        src.len
    };
    var i: i64 = 0;
    while i < n {
        dst.push(src[i]);
        i += 1;
    }
}

fn direct_source_for_origin(origin: PeerOrigin) -> ClientIpSource {
    if origin == PeerOrigin.ProxyV1 || origin == PeerOrigin.ProxyV2 {
        return ClientIpSource.ProxyProtocol;
    }
    if origin == PeerOrigin.OsPeer || origin == PeerOrigin.ProxyLocal {
        return ClientIpSource.DirectPeer;
    }
    return ClientIpSource.None;
}

fn resolve_direct_peer(direct: PeerAddress) -> ResolvedClientIp {
    if direct.family == PeerFamily.Unspecified || direct.origin == PeerOrigin.None {
        return ResolvedClientIp {
        };
    }
    let src = direct_source_for_origin(direct.origin);
    var ip4: u32 = 0;
    if peer_address_to_ipv4(direct, ip4) {
        var out = ResolvedClientIp {
            valid: true,
            has_ipv4: true,
            ipv4: ip4,
            family: PeerFamily.Ipv4,
            source: src,
        };
        format_ipv4_u32(ip4, out.text);
        return out;
    }
    var out = ResolvedClientIp {
        valid: true,
        has_ipv4: false,
        ipv4: 0,
        family: direct.family,
        source: src,
    };
    copy_text_46(direct.text, out.text);
    return out;
}

fn trim_ows(s: const u8[:]) -> const u8[:] {
    var start: i64 = 0;
    var end: i64 = s.len;
    while start < end && (s[start] == ' ' || s[start] == '\t') {
        start += 1;
    }
    while end > start && (s[end - 1] == ' ' || s[end - 1] == '\t') {
        end -= 1;
    }
    return s[start..end];
}

fn match_trusted_ip(trusted: CompiledTrieAddr, bytes: const u8[:], offset: i64, node_count: i64, ip: u32) -> bool {
    if node_count > 0 {
        return trie_addr_match_packed(bytes, offset, node_count, ip);
    }
    return trie_addr_match_u32(trusted, ip);
}

fn make_xff_ipv4(ip4: u32) -> ResolvedClientIp {
    var out = ResolvedClientIp {
        valid: true,
        has_ipv4: true,
        ipv4: ip4,
        family: PeerFamily.Ipv4,
        source: ClientIpSource.ForwardedHeader,
    };
    format_ipv4_u32(ip4, out.text);
    return out;
}

fn make_xff_ipv6(tok: const u8[:]) -> ResolvedClientIp {
    var out = ResolvedClientIp {
        valid: true,
        has_ipv4: false,
        ipv4: 0,
        family: PeerFamily.Ipv6,
        source: ClientIpSource.ForwardedHeader,
    };
    copy_text_46(tok, out.text);
    return out;
}

fn resolve_xff_chain(
    request: Request,
    direct_resolved: ResolvedClientIp,
    trusted: CompiledTrieAddr,
    packed_bytes: const u8[:],
    packed_off: i64,
    packed_cnt: i64
) -> ResolvedClientIp {
    var hdrs: FieldValue[..16] = [];
    var count: i64 = 0;
    var vals = header_values(request, "X-Forwarded-For", HeaderValueMode.Trimmed);
    while true {
        let fv = next_header(vals);
        if !fv.present {
            break;
        }
        if count < ACL_XFF_HEADERS_MAX {
            hdrs.push(fv);
        } else {
            hdrs[count % ACL_XFF_HEADERS_MAX] = fv;
        }
        count += 1;
    }
    if count == 0 {
        return direct_resolved;
    }
    let total = if count > ACL_XFF_HEADERS_MAX {
        ACL_XFF_HEADERS_MAX
    } else {
        count
    };
    var last_trusted = direct_resolved;
    var hops: i64 = 0;
    var hi: i64 = 0;
    while hi < total {
        let idx = (count - 1 - hi) % ACL_XFF_HEADERS_MAX;
        let val = hdrs[idx].value;
        var end: i64 = val.len;
        while end >= 0 {
            if hops >= ACL_XFF_HOPS_MAX {
                return last_trusted;
            }
            var comma: i64 = end - 1;
            while comma >= 0 && val[comma] != ',' {
                comma -= 1;
            }
            let start = comma + 1;
            let tok = trim_ows(val[start..end]);
            hops += 1;
            if tok.len == 0 {
                return last_trusted;
            }
            var ip4: u32 = 0;
            if parse_ipv4_or_mapped_u32(tok, ip4) {
                let cand = make_xff_ipv4(ip4);
                if match_trusted_ip(trusted, packed_bytes, packed_off, packed_cnt, ip4) {
                    last_trusted = cand;
                } else {
                    return cand;
                }
            } else {
                var raw6: u8[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                if tok.len <= 46 && parse_ipv6_bytes(tok, raw6) {
                    return make_xff_ipv6(tok);
                }
                return last_trusted;
            }
            if comma < 0 {
                break;
            }
            end = comma;
        }
        hi += 1;
    }
    return last_trusted;
}

fn resolve_client_ip_from_endpoints(
    request: Request,
    direct: PeerAddress,
    mode: AclAddrSource,
    trusted: CompiledTrieAddr
) -> ResolvedClientIp {
    let direct_resolved = resolve_direct_peer(direct);
    if mode == AclAddrSource.Direct || !direct_resolved.has_ipv4 {
        return direct_resolved;
    }
    if !trie_addr_match_u32(trusted, direct_resolved.ipv4) {
        return direct_resolved;
    }
    var empty: u8[0] = [];
    return resolve_xff_chain(request, direct_resolved, trusted, empty, 0, 0);
}

fn resolve_client_ip_packed(
    request: Request,
    direct: PeerAddress,
    mode: AclAddrSource,
    bytes: const u8[:],
    offset: i64,
    node_count: i64
) -> ResolvedClientIp {
    let direct_resolved = resolve_direct_peer(direct);
    if mode == AclAddrSource.Direct || !direct_resolved.has_ipv4 {
        return direct_resolved;
    }
    if !trie_addr_match_packed(bytes, offset, node_count, direct_resolved.ipv4) {
        return direct_resolved;
    }
    let empty_trie = CompiledTrieAddr {
    };
    return resolve_xff_chain(request, direct_resolved, empty_trie, bytes, offset, node_count);
}

fn resolve_client_ip<A, S>(ctx: Context<A, S> & , mode: AclAddrSource, trusted: CompiledTrieAddr) -> ResolvedClientIp {
    let ep = resolve_forwarding_endpoints(ctx, true, false);
    return resolve_client_ip_from_endpoints(ctx.request, ep.client, mode, trusted);
}
