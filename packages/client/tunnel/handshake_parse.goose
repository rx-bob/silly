namespace silly_client;

import request;
import tunnel.types;

fn parse_upstream_status_line(raw: const u8[:], res: TunnelHandshakeResult&) -> i64 {
    var line_end: i64 = -1;
    var i: i64 = 0;
    while i + 1 < raw.len {
        if raw[i] == '\r' && raw[i + 1] == '\n' {
            line_end = i;
            break;
        }
        i += 1;
    }
    if line_end < 12 || raw[..7] != "HTTP/1." {
        return -1;
    }
    var sp: i64 = 0;
    while sp < line_end && raw[sp] != ' ' {
        sp += 1;
    }
    if sp + 4 > line_end {
        return -1;
    }
    var status: i32 = 0;
    for ch in raw[sp + 1..sp + 4] {
        if ch < '0' || ch > '9' {
            return -1;
        }
        status = status * 10 + (ch - '0');
    }
    res.status = status;
    return line_end;
}

fn parse_upstream_head(raw: const u8[:], res: TunnelHandshakeResult&) -> bool {
    let line_end = parse_upstream_status_line(raw, res);
    if line_end < 0 {
        return false;
    }
    var pos = line_end + 2;
    while pos + 1 < raw.len {
        if raw[pos] == '\r' && raw[pos + 1] == '\n' {
            break;
        }
        var next_end = pos;
        while next_end + 1 < raw.len && !(raw[next_end] == '\r' && raw[next_end + 1] == '\n') {
            next_end += 1;
        }
        var colon = pos;
        while colon < next_end && raw[colon] != ':' {
            colon += 1;
        }
        if colon <= pos || colon >= next_end {
            return false;
        }
        let name = raw[pos..colon];
        var vstart = colon + 1;
        while vstart < next_end && (raw[vstart] == ' ' || raw[vstart] == '\t') {
            vstart += 1;
        }
        var vend = next_end;
        while vend > vstart && (raw[vend - 1] == ' ' || raw[vend - 1] == '\t') {
            vend -= 1;
        }
        let val = raw[vstart..vend];
        if res.fields.len < res.fields.cap
            && name.len + val.len <= res.header_bytes.cap - res.header_bytes.len {
                let ns = res.header_bytes.len;
                res.header_bytes.append(name);
                let vs = res.header_bytes.len;
                res.header_bytes.append(val);
                res.fields.push(silly::HeaderField {
                    name_start: ns,
                    name_bytes: name.len,
                    value_start: vs,
                    value_bytes: val.len,
                });
        }
        pos = next_end + 2;
    }
    return true;
}

fn find_hs_header(res: TunnelHandshakeResult&, name: const u8[:]) -> const u8[:], bool {
    for i in res.fields.len {
        let view = silly::header_view(res.fields, res.header_bytes, i);
        if request_name_equal(view.name, name) {
            return view.value, true;
        }
    }
    return "", false;
}

fn parse_decimal_len(text: const u8[:]) -> i64 {
    if text.len == 0 || text.len > 12 {
        return -1;
    }
    var v: i64 = 0;
    for ch in text {
        if ch < '0' || ch > '9' {
            return -1;
        }
        v = v * 10 + (ch - '0');
    }
    return v;
}
