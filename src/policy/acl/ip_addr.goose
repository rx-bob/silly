namespace silly;

import .acl_types;
import src.server.proxy_protocol.address;
import src.server.proxy_protocol.types;

fn ipv4_cidr_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        return 0;
    }
    if prefix_len >= 32 {
        return 0xffffffff;
    }
    let shift = 32 - (prefix_len as u32);
    return (0xffffffff as u32) << shift;
}

fn parse_ipv4_u32(text: const u8[:], out: u32&) -> bool {
    var raw: u8[4] = [0; 4];
    if !parse_ipv4_bytes(text, raw) {
        return false;
    }
    out = ((raw[0] as u32) << 24)
        | ((raw[1] as u32) << 16)
        | ((raw[2] as u32) << 8)
        | raw[3];
    return true;
}

fn is_ipv4_mapped_v6_raw(raw: const u8[:]) -> bool {
    if raw.len < 16 {
        return false;
    }
    for i in 10 {
        if raw[i] != 0 {
            return false;
        }
    }
    return raw[10] == 0xff && raw[11] == 0xff;
}

fn parse_ipv4_or_mapped_u32(text: const u8[:], out: u32&) -> bool {
    if parse_ipv4_u32(text, out) {
        return true;
    }
    var inner = text;
    if inner.len >= 2 && inner[0] == '[' && inner[inner.len - 1] == ']' {
        inner = inner[1..inner.len - 1];
    }
    var raw: u8[16] = [0; 16];
    if !parse_ipv6_bytes(inner, raw) {
        return false;
    }
    if !is_ipv4_mapped_v6_raw(raw) {
        return false;
    }
    out = ((raw[12] as u32) << 24)
        | ((raw[13] as u32) << 16)
        | ((raw[14] as u32) << 8)
        | raw[15];
    return true;
}

fn peer_address_to_ipv4(addr: PeerAddress, out: u32&) -> bool {
    if addr.family == PeerFamily.Ipv4 {
        if addr.raw.len < 4 {
            return false;
        }
        out = ((addr.raw[0] as u32) << 24)
            | ((addr.raw[1] as u32) << 16)
            | ((addr.raw[2] as u32) << 8)
            | addr.raw[3];
        return true;
    }
    if addr.family == PeerFamily.Ipv6 {
        if !is_ipv4_mapped_v6_raw(addr.raw) {
            return false;
        }
        out = ((addr.raw[12] as u32) << 24)
            | ((addr.raw[13] as u32) << 16)
            | ((addr.raw[14] as u32) << 8)
            | addr.raw[15];
        return true;
    }
    return false;
}

fn parse_prefix_len_u8(text: const u8[:], out: u8&) -> bool {
    if text.len == 0 || text.len > 2 {
        return false;
    }
    if text.len == 2 && text[0] == '0' {
        return false;
    }
    var val: i64 = 0;
    for i in text.len {
        let ch = text[i];
        if ch < '0' || ch > '9' {
            return false;
        }
        val = val * 10 + (ch - '0');
    }
    if val < 0 || val > 32 {
        return false;
    }
    out = val as u8;
    return true;
}

fn parse_ipv4_cidr(text: const u8[:], out: Ipv4Cidr&) -> bool {
    var slash: i64 = -1;
    for i in text.len {
        if text[i] == '/' {
            slash = i;
            break;
        }
    }
    if slash < 0 {
        var ip: u32 = 0;
        if !parse_ipv4_u32(text, ip) {
            return false;
        }
        out = Ipv4Cidr {
            network: ip,
            prefix_len: 32,
        };
        return true;
    }
    var ip: u32 = 0;
    if !parse_ipv4_u32(text[..slash], ip) {
        return false;
    }
    var plen: u8 = 0;
    if !parse_prefix_len_u8(text[slash + 1..], plen) {
        return false;
    }
    out = Ipv4Cidr {
        network: ip& ipv4_cidr_mask(plen),
        prefix_len: plen,
    };
    return true;
}

fn format_ipv4_u32(ip: u32, out: u8[..46]&) {
    out = [];
    append_decimal_byte(out, ((ip >> 24) & 0xff) as u8);
    out.push('.');
    append_decimal_byte(out, ((ip >> 16) & 0xff) as u8);
    out.push('.');
    append_decimal_byte(out, ((ip >> 8) & 0xff) as u8);
    out.push('.');
    append_decimal_byte(out, (ip & 0xff) as u8);
}
