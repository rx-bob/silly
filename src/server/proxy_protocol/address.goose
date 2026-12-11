namespace silly;

import src.transport.transport;

fn append_decimal_byte(out: u8[..46]&, val: u8) {
    let v = val as i64;
    if v >= 100 {
        out.push(((v / 100) + 48) as u8);
        out.push((((v / 10) % 10) + 48) as u8);
        out.push(((v % 10) + 48) as u8);
        return;
    }
    if v >= 10 {
        out.push(((v / 10) + 48) as u8);
        out.push(((v % 10) + 48) as u8);
        return;
    }
    out.push((v + 48) as u8);
}

fn append_hex_group(out: u8[..46]&, val: u16) {
    let digits = "0123456789abcdef";
    let v = val as i64;
    var started = false;
    var shift = 12;
    while shift >= 0 {
        let nibble = (v >> shift) & 15;
        if nibble != 0 || started || shift == 0 {
            out.push(digits[nibble]);
            started = true;
        }
        shift -= 4;
    }
}

fn format_ipv4_into(raw: u8[:], addr: PeerAddress&) {
    addr.text = [];
    if raw.len < 4 {
        return;
    }
    for i in 4 {
        if i > 0 {
            addr.text.push('.');
        }
        append_decimal_byte(addr.text, raw[i]);
    }
}

fn format_ipv6_into(raw: u8[:], addr: PeerAddress&) {
    addr.text = [];
    if raw.len < 16 {
        return;
    }
    var groups: u16[8] = [0; 8];
    for i in 8 {
        groups[i] = ((raw[i * 2] as u16) << 8) | raw[i * 2 + 1];
    }
    var best_start: i64 = -1;
    var best_len: i64 = 0;
    var cur_start: i64 = -1;
    var cur_len: i64 = 0;
    for i in 8 {
        if groups[i] == 0 {
            if cur_start < 0 {
                cur_start = i;
                cur_len = 1;
            } else {
                cur_len += 1;
            }
            if cur_len > best_len {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_start = -1;
            cur_len = 0;
        }
    }
    if best_len < 2 {
        best_start = -1;
        best_len = 0;
    }
    var i: i64 = 0;
    while i < 8 {
        if i == best_start {
            addr.text.push(':');
            addr.text.push(':');
            i += best_len;
            continue;
        }
        if i > 0 && !(best_start >= 0 && i == best_start + best_len) {
            addr.text.push(':');
        }
        append_hex_group(addr.text, groups[i]);
        i += 1;
    }
}

fn peer_address_ipv4(raw: u8[:], port: u16, origin: PeerOrigin) -> PeerAddress {
    var addr = PeerAddress {
        family: PeerFamily.Ipv4,
        origin: origin,
        port: port,
    };
    for i in 4 {
        addr.raw.push(raw[i]);
    }
    format_ipv4_into(raw, addr);
    return addr;
}

fn peer_address_ipv6(raw: u8[:], port: u16, origin: PeerOrigin) -> PeerAddress {
    var addr = PeerAddress {
        family: PeerFamily.Ipv6,
        origin: origin,
        port: port,
    };
    for i in 16 {
        addr.raw.push(raw[i]);
    }
    format_ipv6_into(raw, addr);
    return addr;
}

fn peer_address_unix(raw: u8[:], origin: PeerOrigin) -> PeerAddress {
    var addr = PeerAddress {
        family: PeerFamily.Unix,
        origin: origin,
    };
    let limit = if raw.len > PROXY_UNIX_ADDR_LEN {
        PROXY_UNIX_ADDR_LEN
    } else {
        raw.len
    };
    for i in limit {
        addr.raw.push(raw[i]);
    }
    return addr;
}

fn parse_ipv4_bytes(input: u8[:], raw: u8[:]) -> bool {
    if input.len < 7 || input.len > 15 || raw.len < 4 {
        return false;
    }
    var octet: i64 = 0;
    var val: i64 = 0;
    var digits: i64 = 0;
    var leading_zero = false;
    for i in input.len {
        let c = input[i];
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

fn hex_digit_value(c: u8) -> i64 {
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

fn parse_ipv6_segment(seg: u8[:], out: u16[:], count: i64&) -> bool {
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
            if !parse_ipv4_bytes(seg[pos..], v4) {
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
            let d = hex_digit_value(seg[k]);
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

fn parse_ipv6_bytes(input: u8[:], raw: u8[:]) -> bool {
    if input.len < 2 || input.len > 45 || raw.len < 16 {
        return false;
    }
    var double_colon: i64 = -1;
    var i: i64 = 0;
    while i + 1 < input.len {
        if input[i] == ':' && input[i + 1] == ':' {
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
        if !parse_ipv6_segment(input, left, left_count) || left_count != 8 {
            return false;
        }
    } else {
        if !parse_ipv6_segment(input[..double_colon], left, left_count) {
            return false;
        }
        if !parse_ipv6_segment(input[double_colon + 2..], right, right_count) {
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
    let zeros = 8 - left_count - right_count;
    for idx in right_count {
        groups[left_count + zeros + idx] = right[idx];
    }
    for idx in 8 {
        raw[idx * 2] = ((groups[idx] >> 8) & 255) as u8;
        raw[idx * 2 + 1] = (groups[idx] & 255) as u8;
    }
    return true;
}

fn decode_endpoint_fields(fields: i32[:], raw: u8[:], origin: PeerOrigin) -> PeerAddress {
    let family = fields[0];
    let port = fields[1] as u16;
    let raw_len = fields[2] as i64;
    if family == 4 && raw_len == 4 {
        return peer_address_ipv4(raw[..4], port, origin);
    }
    if family == 6 && raw_len == 16 {
        return peer_address_ipv6(raw[..16], port, origin);
    }
    if family == 1 {
        let len = if raw_len > 0 && raw_len <= 108 {
            raw_len
        } else {
            0
        };
        return peer_address_unix(raw[..len], origin);
    }
    return PeerAddress {
    };
}

fn capture_os_peer(socket: silly_transport::Descriptor) -> PeerAddress {
    if socket.fd < 0 {
        return PeerAddress {
        };
    }
    var fields: i32[3] = [0; 3];
    var raw: u8[108] = [0; 108];
    let res = silly_transport::peer_endpoint(socket, fields, raw);
    if res.status != silly_transport::IoStatus.Ready {
        return PeerAddress {
        };
    }
    return decode_endpoint_fields(fields, raw, PeerOrigin.OsPeer);
}

fn capture_os_local(socket: silly_transport::Descriptor) -> PeerAddress {
    if socket.fd < 0 {
        return PeerAddress {
        };
    }
    var fields: i32[3] = [0; 3];
    var raw: u8[108] = [0; 108];
    let res = silly_transport::local_endpoint(socket, fields, raw);
    if res.status != silly_transport::IoStatus.Ready {
        return PeerAddress {
        };
    }
    return decode_endpoint_fields(fields, raw, PeerOrigin.OsPeer);
}
