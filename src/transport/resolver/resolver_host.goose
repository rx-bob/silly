namespace silly;

import src.transport.listen_endpoints;
import src.transport.resolver.resolver_types;

fn parse_resolver_ipv4(text: const u8[:], raw: u8[:]) -> bool {
    if text.len < 7 || text.len > 15 || raw.len < 4 {
        return false;
    }
    var octet: i64 = 0;
    var val: i64 = 0;
    var digits: i64 = 0;
    var leading_zero = false;
    for i in text.len {
        let c = text[i];
        if c == '.' {
            if digits == 0 || octet >= 3 {
                return false;
            }
            raw[octet] = val as u8;
            octet += 1;
            val = 0;
            digits = 0;
            leading_zero = false;
            continue;
        }
        if c < '0' || c > '9' {
            return false;
        }
        if digits == 0 {
            leading_zero = c == '0';
        } else if leading_zero {
            return false;
        }
        val = val * 10 + (c - '0');
        digits += 1;
        if digits > 3 || val > 255 {
            return false;
        }
    }
    if octet != 3 || digits == 0 {
        return false;
    }
    raw[3] = val as u8;
    return true;
}

fn resolver_hex_digit(c: u8) -> i64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return 10 + ((c - 'a') as i64);
    }
    if c >= 'A' && c <= 'F' {
        return 10 + ((c - 'A') as i64);
    }
    return -1;
}

fn parse_resolver_ipv6_segment(seg: const u8[:], out: u16[:], count: i64&) -> bool {
    count = 0;
    if seg.len == 0 {
        return true;
    }
    var pos: i64 = 0;
    while pos < seg.len {
        if count >= 8 {
            return false;
        }
        var dot_seen = false;
        var next_colon = pos;
        while next_colon < seg.len && seg[next_colon] != ':' {
            if seg[next_colon] == '.' {
                dot_seen = true;
            }
            next_colon += 1;
        }
        if dot_seen {
            if next_colon != seg.len || count > 6 {
                return false;
            }
            var v4: u8[4] = [0; 4];
            if !parse_resolver_ipv4(seg[pos..], v4) {
                return false;
            }
            out[count] = ((v4[0] as u16) << 8) | v4[1];
            out[count + 1] = ((v4[2] as u16) << 8) | v4[3];
            count += 2;
            return true;
        }
        let group_len = next_colon - pos;
        if group_len < 1 || group_len > 4 {
            return false;
        }
        var val: u16 = 0;
        for k in pos..next_colon {
            let d = resolver_hex_digit(seg[k]);
            if d < 0 {
                return false;
            }
            val = ((val << 4) | (d as u16));
        }
        out[count] = val;
        count += 1;
        if next_colon == seg.len {
            break;
        }
        pos = next_colon + 1;
        if pos == seg.len {
            return false;
        }
    }
    return true;
}

fn parse_resolver_ipv6(text: const u8[:], raw: u8[:]) -> bool {
    if text.len < 2 || text.len > 45 || raw.len < 16 {
        return false;
    }
    var double_colon: i64 = -1;
    var i: i64 = 0;
    while i + 1 < text.len {
        if text[i] == ':' && text[i + 1] == ':' {
            if double_colon >= 0 {
                return false;
            }
            double_colon = i;
            i += 2;
            continue;
        }
        i += 1;
    }
    var left: u16[8] = [0; 8];
    var right: u16[8] = [0; 8];
    var left_count: i64 = 0;
    var right_count: i64 = 0;
    if double_colon < 0 {
        if !parse_resolver_ipv6_segment(text, left, left_count) || left_count != 8 {
            return false;
        }
    } else {
        if !parse_resolver_ipv6_segment(text[..double_colon], left, left_count) {
            return false;
        }
        if !parse_resolver_ipv6_segment(text[double_colon + 2..], right, right_count) {
            return false;
        }
        if left_count + right_count >= 8 {
            return false;
        }
    }
    var groups: u16[8] = [0; 8];
    for idx in left_count {
        groups[idx] = left[idx];
    }
    let right_start = 8 - right_count;
    for idx in right_count {
        groups[right_start + idx] = right[idx];
    }
    for idx in 8 {
        raw[idx * 2] = (groups[idx] >> 8) as u8;
        raw[idx * 2 + 1] = (groups[idx] & 255) as u8;
    }
    return true;
}

fn is_ipv4_mapped_v6(raw: const u8[:]) -> bool {
    if raw.len < 16 {
        return false;
    }
    for i in 10 {
        if raw[i] != 0 {
            return false;
        }
    }
    return raw[10] == 255 && raw[11] == 255;
}

fn normalize_resolver_endpoint(ep: silly_transport::Endpoint) -> silly_transport::Endpoint {
    if ep.family == 6 && is_ipv4_mapped_v6(ep.address) {
        var out = silly_transport::Endpoint {
            family: 4,
            port: ep.port,
            scope: 0,
            ..
        };
        out.address[0] = ep.address[12];
        out.address[1] = ep.address[13];
        out.address[2] = ep.address[14];
        out.address[3] = ep.address[15];
        return out;
    }
    return ep;
}

fn append_unique_endpoint(endpoints: silly_transport::Endpoint[..RESOLVER_ENDPOINTS_MAX]&,
    ep: silly_transport::Endpoint, truncated: bool&) {
        if ep.family != 4 && ep.family != 6 {
            return;
        }
        let norm = normalize_resolver_endpoint(ep);
        for existing in endpoints {
            if existing.family == norm.family && existing.port == norm.port
                && existing.scope == norm.scope && existing.address == norm.address {
                    return;
            }
        }
        if endpoints.len >= RESOLVER_ENDPOINTS_MAX {
            truncated = true;
            return;
        }
        endpoints.push(norm);
    }

fn validate_resolver_host(host: const u8[:]) -> bool {
    if host.len == 0 || host.len > RESOLVER_HOST_MAX {
        return false;
    }
    var end = host.len;
    if host[end - 1] == '.' {
        end -= 1;
        if end == 0 {
            return false;
        }
    }
    var label_len: i64 = 0;
    var label_all_digits = true;
    for i in end {
        let c = host[i];
        if c == '.' {
            if label_len == 0 || host[i - 1] == '-' {
                return false;
            }
            label_len = 0;
            label_all_digits = true;
            continue;
        }
        let is_digit = c >= '0' && c <= '9';
        let is_alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        if !is_digit && !is_alpha && c != '-' {
            return false;
        }
        if label_len == 0 && c == '-' {
            return false;
        }
        if !is_digit {
            label_all_digits = false;
        }
        label_len += 1;
        if label_len > 63 {
            return false;
        }
    }
    if label_len == 0 || host[end - 1] == '-' || label_all_digits {
        return false;
    }
    return true;
}

fn parse_resolver_port(text: const u8[:]) -> i32 {
    if text.len == 0 || text.len > 5 || text[0] == '0' {
        return 0;
    }
    var val: i64 = 0;
    for i in text.len {
        let c = text[i];
        if c < '0' || c > '9' {
            return 0;
        }
        val = val * 10 + (c - '0');
    }
    if val < 1 || val > 65535 {
        return 0;
    }
    return val as i32;
}

fn classify_resolver_host(host: const u8[:], port: i32,
    out_ep: silly_transport::Endpoint&) -> HostClassify {
        if host.len == 0 || port < 1 || port > 65535 {
            return HostClassify.Invalid;
        }
        if host[0] == '[' {
            if host.len < 4 || host[host.len - 1] != ']' {
                return HostClassify.Invalid;
            }
            var raw: u8[16] = [0; 16];
            if !parse_resolver_ipv6(host[1..host.len - 1], raw) {
                return HostClassify.Invalid;
            }
            out_ep = normalize_resolver_endpoint(silly_transport::Endpoint {
                family: 6,
                port: port,
                scope: 0,
                address: raw,
            });
            return HostClassify.Numeric;
        }
        var raw4: u8[16] = [0; 16];
        if parse_resolver_ipv4(host, raw4) {
            out_ep = silly_transport::Endpoint {
                family: 4,
                port: port,
                scope: 0,
                address: raw4,
            };
            return HostClassify.Numeric;
        }
        var raw6: u8[16] = [0; 16];
        if parse_resolver_ipv6(host, raw6) {
            out_ep = normalize_resolver_endpoint(silly_transport::Endpoint {
                family: 6,
                port: port,
                scope: 0,
                address: raw6,
            });
            return HostClassify.Numeric;
        }
        if validate_resolver_host(host) {
            return HostClassify.Hostname;
        }
        return HostClassify.Invalid;
    }

fn parse_resolver_authority(authority: const u8[:]) -> ResolverAuthority {
    var result = ResolverAuthority {
    };
    if authority.len == 0 {
        return result;
    }
    var host_start: i64 = 0;
    var host_end: i64 = 0;
    var port_start: i64 = 0;
    if authority[0] == '[' {
        var close: i64 = -1;
        for i in 1..authority.len {
            if authority[i] == ']' {
                close = i;
                break;
            }
        }
        if close < 0 {
            return result;
        }
        if close + 1 >= authority.len || authority[close + 1] != ':' {
            result.status = ResolverStatus.InvalidPort;
            return result;
        }
        var raw6: u8[16] = [0; 16];
        if !parse_resolver_ipv6(authority[1..close], raw6) {
            return result;
        }
        host_start = 1;
        host_end = close;
        port_start = close + 2;
    } else {
        var colon: i64 = -1;
        for i in authority.len {
            if authority[i] == ':' {
                if colon >= 0 {
                    return result;
                }
                colon = i;
            }
        }
        if colon < 0 {
            result.status = ResolverStatus.InvalidPort;
            return result;
        }
        host_start = 0;
        host_end = colon;
        port_start = colon + 1;
        let host_part = authority[host_start..host_end];
        var raw4: u8[16] = [0; 16];
        if !parse_resolver_ipv4(host_part, raw4) && !validate_resolver_host(host_part) {
            return result;
        }
    }
    let port = parse_resolver_port(authority[port_start..]);
    if port == 0 {
        result.status = ResolverStatus.InvalidPort;
        return result;
    }
    for i in host_start..host_end {
        result.host.push(authority[i]);
    }
    result.port = port;
    result.ok = true;
    result.status = ResolverStatus.Ok;
    return result;
}
