namespace http3_wire;

let H3_PRIORITY_DEFAULT_URGENCY: i64 = 3;
let H3_PRIORITY_MIN_URGENCY: i64 = 0;
let H3_PRIORITY_MAX_URGENCY: i64 = 7;

struct H3Priority {
    urgency: i64 = H3_PRIORITY_DEFAULT_URGENCY,
    incremental: bool = false,
}

struct H3PriorityUpdateResult {
    ok: bool = true,
    error_code: u64 = H3_NO_ERROR,
    stream_id: u64 = 0,
    priority: H3Priority = H3Priority {
    },
}

fn is_ows(b: u8) -> bool {
    return b == ' ' || b == '\t';
}

fn trim_ows_start(raw: const u8[:], start: i64, end: i64) -> i64 {
    var s = start;
    while s < end && is_ows(raw[s]) {
        s = s + 1;
    }
    return s;
}

fn trim_ows_end(raw: const u8[:], start: i64, end: i64) -> i64 {
    var e = end;
    while e > start && is_ows(raw[e - 1]) {
        e = e - 1;
    }
    return e;
}

fn bytes_eq_ascii(raw: const u8[:], start: i64, end: i64, lit: const u8[:]) -> bool {
    if (end - start) != lit.len {
        return false;
    }
    for i in lit.len {
        if raw[start + i] != lit[i] {
            return false;
        }
    }
    return true;
}

fn parse_urgency_value(raw: const u8[:], start: i64, end: i64) -> i64 {
    if (end - start) != 1 {
        return -1;
    }
    let ch = raw[start];
    if ch < '0' || ch > '7' {
        return -1;
    }
    return ch - '0';
}

fn apply_priority_member(pri: H3Priority&, raw: const u8[:], start: i64, end: i64) {
    let ms = trim_ows_start(raw, start, end);
    let me = trim_ows_end(raw, ms, end);
    if ms >= me {
        return;
    }
    var semi = me;
    var eq = -1;
    for i in ms..me {
        if raw[i] == ';' {
            semi = i;
            break;
        }
        if raw[i] == '=' && eq < 0 {
            eq = i;
        }
    }
    let key_end = if eq >= 0 {
        eq
    } else {
        semi
    };
    let ks = trim_ows_start(raw, ms, key_end);
    let ke = trim_ows_end(raw, ks, key_end);
    if bytes_eq_ascii(raw, ks, ke, "u") {
        if eq >= 0 {
            let vs = trim_ows_start(raw, eq + 1, semi);
            let ve = trim_ows_end(raw, vs, semi);
            let val = parse_urgency_value(raw, vs, ve);
            if val >= 0 {
                pri.urgency = val;
            }
        }
        return;
    }
    if bytes_eq_ascii(raw, ks, ke, "i") {
        if eq < 0 {
            pri.incremental = true;
            return;
        }
        let vs = trim_ows_start(raw, eq + 1, semi);
        let ve = trim_ows_end(raw, vs, semi);
        if bytes_eq_ascii(raw, vs, ve, "?1") {
            pri.incremental = true;
        } else if bytes_eq_ascii(raw, vs, ve, "?0") {
            pri.incremental = false;
        }
    }
}

fn h3_parse_priority_field(raw: const u8[:]) -> H3Priority {
    var pri = H3Priority {
    };
    var member_start: i64 = 0;
    var in_quotes = false;
    var escaped = false;
    var paren_depth: i64 = 0;

    for i in raw.len {
        let ch = raw[i];
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        if ch == '"' {
            in_quotes = true;
        } else if ch == '(' {
            paren_depth = paren_depth + 1;
        } else if ch == ')' && paren_depth > 0 {
            paren_depth = paren_depth - 1;
        } else if ch == ',' && paren_depth == 0 {
            apply_priority_member(pri, raw, member_start, i);
            member_start = i + 1;
        }
    }
    apply_priority_member(pri, raw, member_start, raw.len);
    return pri;
}

fn h3_decode_priority_update(payload: u8[:]) -> H3PriorityUpdateResult {
    let dec = decode_varint(payload);
    if dec.status != VarintStatus.Ok {
        return H3PriorityUpdateResult {
            ok: false,
            error_code: H3_FRAME_ERROR,
            ..
        };
    }
    if (dec.value % 4) != 0 {
        return H3PriorityUpdateResult {
            ok: false,
            error_code: H3_ID_ERROR,
            ..
        };
    }
    let pri = h3_parse_priority_field(payload[dec.consumed..payload.len]);
    return H3PriorityUpdateResult {
        ok: true,
        error_code: H3_NO_ERROR,
        stream_id: dec.value,
        priority: pri,
    };
}

fn h3_encode_priority_update(stream_id: u64, pri: H3Priority, out: u8[>..]&) -> bool {
    let encoded = encode_varint_bytes(stream_id);
    if encoded.len == 0 {
        return false;
    }
    for b in encoded {
        out.push(b);
    }
    var has_u = false;
    let in_range = pri.urgency >= H3_PRIORITY_MIN_URGENCY && pri.urgency <= H3_PRIORITY_MAX_URGENCY;
    if in_range && pri.urgency != H3_PRIORITY_DEFAULT_URGENCY {
        out.push('u');
        out.push('=');
        out.push(('0' + pri.urgency) as u8);
        has_u = true;
    }
    if pri.incremental {
        if has_u {
            out.push(',');
            out.push(' ');
        }
        out.push('i');
    }
    return true;
}
