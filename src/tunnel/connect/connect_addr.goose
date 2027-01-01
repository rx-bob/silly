namespace silly;

import src.transport.listen_endpoints;
import src.tunnel.connect.connect_types;

fn is_zero_prefix10(addr: const u8[16]) -> bool {
    var i: i64 = 0;
    while i < 10 {
        if addr[i] != 0 {
            return false;
        }
        i += 1;
    }
    return true;
}

fn make_ipv4_endpoint(ep: silly_transport::Endpoint) -> silly_transport::Endpoint {
    var out = silly_transport::Endpoint {
        family: 4,
        port: ep.port,
        scope: 0,
    };
    out.address[0] = ep.address[12];
    out.address[1] = ep.address[13];
    out.address[2] = ep.address[14];
    out.address[3] = ep.address[15];
    return out;
}

fn canonicalize_connect_endpoint(ep: silly_transport::Endpoint) -> silly_transport::Endpoint {
    if ep.family != 6 {
        return ep;
    }
    if !is_zero_prefix10(ep.address) {
        return ep;
    }
    if ep.address[10] == 255 && ep.address[11] == 255 {
        return make_ipv4_endpoint(ep);
    }
    if ep.address[10] == 0 && ep.address[11] == 0 {
        let is_unspec_or_loopback =
            ep.address[12] == 0
            && ep.address[13] == 0
            && ep.address[14] == 0
            && (ep.address[15] == 0 || ep.address[15] == 1);
        if !is_unspec_or_loopback {
            return make_ipv4_endpoint(ep);
        }
    }
    return ep;
}

fn connect_endpoint_unspecified(ep: silly_transport::Endpoint) -> bool {
    let canon = canonicalize_connect_endpoint(ep);
    if canon.family == 4 {
        return canon.address[0] == 0;
    }
    if canon.family == 6 {
        var i: i64 = 0;
        while i < 16 {
            if canon.address[i] != 0 {
                return false;
            }
            i += 1;
        }
        return true;
    }
    return true;
}

fn connect_prefix_matches(family: i32, addr: const u8[:], rule: ConnectAclRule) -> bool {
    if rule.family == ConnectAclFamily.Any {
        return true;
    }
    if rule.family == ConnectAclFamily.Ipv4 && family != 4 {
        return false;
    }
    if rule.family == ConnectAclFamily.Ipv6 && family != 6 {
        return false;
    }
    let max_bits = if family == 4 {
        32
    } else {
        128
    };
    let need_len: i64 = if family == 4 {
        4
    } else {
        16
    };
    if addr.len < need_len {
        return false;
    }
    let plen = rule.prefix_len as i32;
    if plen < 0 || plen > max_bits {
        return false;
    }
    let full_bytes = (plen / 8) as i64;
    let rem_bits = plen % 8;
    var i: i64 = 0;
    while i < full_bytes {
        if addr[i] != rule.address[i] {
            return false;
        }
        i += 1;
    }
    if rem_bits > 0 {
        let shift = 8 - rem_bits;
        let mask = (255 << shift) & 255;
        let a = (addr[full_bytes] as i32) & mask;
        let b = (rule.address[full_bytes] as i32) & mask;
        if a != b {
            return false;
        }
    }
    return true;
}

fn append_dec_u8(val: u8, out: u8[..46]&) {
    let v = val as i32;
    if v >= 100 {
        out.push((48 + v / 100) as u8);
        out.push((48 + (v / 10) % 10) as u8);
        out.push((48 + v % 10) as u8);
        return;
    }
    if v >= 10 {
        out.push((48 + v / 10) as u8);
        out.push((48 + v % 10) as u8);
        return;
    }
    out.push((48 + v) as u8);
}

fn hex_digit(nibble: i32) -> u8 {
    if nibble < 10 {
        return (48 + nibble) as u8;
    }
    return (87 + nibble) as u8;
}

fn append_hex_u16(hi: u8, lo: u8, out: u8[..46]&) {
    let v = ((hi as i32) << 8) | (lo as i32);
    var started = false;
    let n3 = (v >> 12) & 15;
    let n2 = (v >> 8) & 15;
    let n1 = (v >> 4) & 15;
    let n0 = v & 15;
    if n3 != 0 {
        out.push(hex_digit(n3));
        started = true;
    }
    if started || n2 != 0 {
        out.push(hex_digit(n2));
        started = true;
    }
    if started || n1 != 0 {
        out.push(hex_digit(n1));
    }
    out.push(hex_digit(n0));
}

fn format_connect_endpoint_ip(ep: silly_transport::Endpoint, out: u8[..46]&) -> bool {
    let canon = canonicalize_connect_endpoint(ep);
    out = [];
    if canon.family == 4 {
        var i: i64 = 0;
        while i < 4 {
            if i > 0 {
                out.push(46);
            }
            append_dec_u8(canon.address[i], out);
            i += 1;
        }
        return true;
    }
    if canon.family == 6 {
        var i: i64 = 0;
        while i < 8 {
            if i > 0 {
                out.push(58);
            }
            append_hex_u16(canon.address[i * 2], canon.address[i * 2 + 1], out);
            i += 1;
        }
        return true;
    }
    return false;
}
