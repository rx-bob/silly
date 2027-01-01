namespace silly;

import src.transport.listen_endpoints;
import src.transport.resolver.resolver_host;
import src.tunnel.connect.connect_addr;
import src.tunnel.connect.connect_types;

fn acl_has_only_printable(text: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < text.len {
        let b = text[i];
        if b < 33 || b > 126 {
            return false;
        }
        i += 1;
    }
    return true;
}

fn acl_parse_u32(seg: const u8[:], max_val: i32, out: i32&) -> bool {
    if seg.len == 0 || seg.len > 5 {
        return false;
    }
    if seg.len > 1 && seg[0] == 48 {
        return false;
    }
    var val: i32 = 0;
    var i: i64 = 0;
    while i < seg.len {
        let b = seg[i];
        if b < 48 || b > 57 {
            return false;
        }
        val = val * 10 + (b - 48);
        if val > max_val {
            return false;
        }
        i += 1;
    }
    out = val;
    return true;
}

fn acl_parse_port_range(seg: const u8[:], pmin: i32&, pmax: i32&) -> bool {
    var dash: i64 = -1;
    var i: i64 = 0;
    while i < seg.len {
        if seg[i] == 45 {
            if dash != -1 {
                return false;
            }
            dash = i;
        }
        i += 1;
    }
    if dash == -1 {
        var port: i32 = 0;
        if !acl_parse_u32(seg, 65535, port) || port < 1 {
            return false;
        }
        pmin = port;
        pmax = port;
        return true;
    }
    var lo: i32 = 0;
    var hi: i32 = 0;
    if !acl_parse_u32(seg[..dash], 65535, lo) || lo < 1 {
        return false;
    }
    if !acl_parse_u32(seg[dash + 1..], 65535, hi) || hi < 1 {
        return false;
    }
    if lo > hi {
        return false;
    }
    pmin = lo;
    pmax = hi;
    return true;
}

fn acl_mask_address(addr: u8[16]&, byte_len: i64, prefix_len: i32) {
    let full_bytes = (prefix_len / 8) as i64;
    let rem_bits = prefix_len % 8;
    if rem_bits > 0 && full_bytes < byte_len {
        let shift = 8 - rem_bits;
        let mask = (255 << shift) & 255;
        addr[full_bytes] = ((addr[full_bytes] & mask) as u8);
    }
    var i: i64 = full_bytes + (if rem_bits > 0 {
        1
    } else {
        0
    });
    while i < byte_len {
        addr[i] = 0;
        i += 1;
    }
}

fn acl_canonicalize_rule(rule: ConnectAclRule&) {
    if rule.family != ConnectAclFamily.Ipv6 || rule.prefix_len < 96 {
        return;
    }
    var ep = silly_transport::Endpoint {
        family: 6,
        port: 1,
        scope: 0,
    };
    var i: i64 = 0;
    while i < 16 {
        ep.address[i] = rule.address[i];
        i += 1;
    }
    let canon = canonicalize_connect_endpoint(ep);
    if canon.family != 4 {
        return;
    }
    rule.family = ConnectAclFamily.Ipv4;
    rule.prefix_len = ((rule.prefix_len as i32) - 96) as u8;
    i = 0;
    while i < 4 {
        rule.address[i] = canon.address[i];
        i += 1;
    }
    while i < 16 {
        rule.address[i] = 0;
        i += 1;
    }
}

fn acl_parse_host(
    rest: const u8[:],
    rule: ConnectAclRule&,
    next_idx: i64&,
) -> bool {
    if rest.len == 0 {
        return false;
    }
    if rest[0] == 42 {
        rule.family = ConnectAclFamily.Any;
        rule.prefix_len = 0;
        next_idx = 1;
        return true;
    }
    if rest[0] == 91 {
        var close_idx: i64 = -1;
        var i: i64 = 1;
        while i < rest.len {
            if rest[i] == 93 {
                close_idx = i;
                break;
            }
            i += 1;
        }
        if close_idx <= 1 {
            return false;
        }
        if !parse_resolver_ipv6(rest[1..close_idx], rule.address[..]) {
            return false;
        }
        rule.family = ConnectAclFamily.Ipv6;
        rule.prefix_len = 128;
        next_idx = close_idx + 1;
        return true;
    }
    var end_idx: i64 = 0;
    while end_idx < rest.len && rest[end_idx] != 47 && rest[end_idx] != 58 {
        end_idx += 1;
    }
    if end_idx == 0 {
        return false;
    }
    if !parse_resolver_ipv4(rest[..end_idx], rule.address[..4]) {
        return false;
    }
    rule.family = ConnectAclFamily.Ipv4;
    rule.prefix_len = 32;
    next_idx = end_idx;
    return true;
}

fn acl_parse_suffix(tail: const u8[:], rule: ConnectAclRule&) -> bool {
    var has_prefix = false;
    var has_port = false;
    var idx: i64 = 0;
    while idx < tail.len {
        let sep = tail[idx];
        if sep != 47 && sep != 58 {
            return false;
        }
        var end_idx: i64 = idx + 1;
        while end_idx < tail.len && tail[end_idx] != 47 && tail[end_idx] != 58 {
            end_idx += 1;
        }
        let seg = tail[idx + 1..end_idx];
        if sep == 47 {
            if has_prefix || rule.family == ConnectAclFamily.Any {
                return false;
            }
            let max_bits: i32 = if rule.family == ConnectAclFamily.Ipv4 {
                32
            } else {
                128
            };
            var plen: i32 = 0;
            if !acl_parse_u32(seg, max_bits, plen) {
                return false;
            }
            rule.prefix_len = plen as u8;
            has_prefix = true;
        } else {
            if has_port {
                return false;
            }
            if !acl_parse_port_range(seg, rule.port_min, rule.port_max) {
                return false;
            }
            has_port = true;
        }
        idx = end_idx;
    }
    return true;
}

fn parse_connect_acl_rule(text: const u8[:], out: ConnectAclRule&) -> bool {
    if text.len < 2 || !acl_has_only_printable(text) {
        return false;
    }
    var rule = ConnectAclRule {
        port_min: 1,
        port_max: 65535,
    };
    if text[0] == 43 {
        rule.action = ConnectAclAction.Allow;
    } else if text[0] == 45 {
        rule.action = ConnectAclAction.Deny;
    } else {
        return false;
    }
    var host_end: i64 = 0;
    if !acl_parse_host(text[1..], rule, host_end) {
        return false;
    }
    if !acl_parse_suffix(text[1 + host_end..], rule) {
        return false;
    }
    acl_canonicalize_rule(rule);
    if rule.family == ConnectAclFamily.Ipv4 {
        acl_mask_address(rule.address, 4, rule.prefix_len as i32);
    } else if rule.family == ConnectAclFamily.Ipv6 {
        acl_mask_address(rule.address, 16, rule.prefix_len as i32);
    }
    out = rule;
    return true;
}

fn evaluate_connect_acl(
    rules: const ConnectAclRule[:],
    ep: silly_transport::Endpoint,
) -> ConnectFailureKind {
    let norm = canonicalize_connect_endpoint(ep);
    if connect_endpoint_unspecified(norm) {
        return ConnectFailureKind.UnspecifiedAddress;
    }
    var i: i64 = 0;
    while i < rules.len {
        let rule = rules[i];
        if norm.port >= rule.port_min && norm.port <= rule.port_max {
            if connect_prefix_matches(norm.family, norm.address[..], rule) {
                if rule.action == ConnectAclAction.Allow {
                    return ConnectFailureKind.None;
                }
                return ConnectFailureKind.AclDenied;
            }
        }
        i += 1;
    }
    return ConnectFailureKind.AclDenied;
}

fn acl_endpoints_equal(
    a: silly_transport::Endpoint,
    b: silly_transport::Endpoint,
) -> bool {
    if a.family != b.family || a.port != b.port {
        return false;
    }
    let n: i64 = if a.family == 4 {
        4
    } else {
        16
    };
    var i: i64 = 0;
    while i < n {
        if a.address[i] != b.address[i] {
            return false;
        }
        i += 1;
    }
    return true;
}

fn filter_connect_endpoints(
    rules: const ConnectAclRule[:],
    raw: const silly_transport::Endpoint[:],
    approved: silly_transport::Endpoint[..CONNECT_CANDIDATES_MAX]&,
    first_denial: ConnectFailureKind&,
) -> i64 {
    approved.clear();
    first_denial = ConnectFailureKind.None;
    var i: i64 = 0;
    while i < raw.len {
        let canon = canonicalize_connect_endpoint(raw[i]);
        let res = evaluate_connect_acl(rules, canon);
        if res != ConnectFailureKind.None {
            if first_denial == ConnectFailureKind.None {
                first_denial = res;
            }
            i += 1;
            continue;
        }
        var dup = false;
        var j: i64 = 0;
        while j < approved.len {
            if acl_endpoints_equal(approved[j], canon) {
                dup = true;
                break;
            }
            j += 1;
        }
        if !dup && approved.len < CONNECT_CANDIDATES_MAX {
            approved.push(canon);
        }
        i += 1;
    }
    return approved.len;
}
