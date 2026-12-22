namespace silly;

const PROM_LABEL_BYTES_MAX = 64;

fn prom_append_byte(out: u8[>..]&, cap: i64, value: u8) -> bool {
    if out.len >= cap {
        return false;
    }
    out.push(value);
    return true;
}

fn prom_append_text(out: u8[>..]&, cap: i64, text: const u8[:]) -> bool {
    if out.len + text.len > cap {
        return false;
    }
    for byte in text {
        out.push(byte);
    }
    return true;
}

fn prom_escape_label(out: u8[>..]&, cap: i64, value: const u8[:]) -> bool {
    for byte in value {
        if byte == '\\' {
            if !prom_append_byte(out, cap, '\\') || !prom_append_byte(out, cap, '\\') {
                return false;
            }
        } else if byte == '"' {
            if !prom_append_byte(out, cap, '\\') || !prom_append_byte(out, cap, '"') {
                return false;
            }
        } else if byte == '\n' {
            if !prom_append_byte(out, cap, '\\') || !prom_append_byte(out, cap, 'n') {
                return false;
            }
        } else if byte < 32 || byte == 127 {
            continue;
        } else {
            if !prom_append_byte(out, cap, byte) {
                return false;
            }
        }
    }
    return true;
}

fn prom_normalize_host(raw: const u8[:], out: u8[PROM_LABEL_BYTES_MAX]&) -> i64 {
    var start = 0;
    var end = raw.len;
    while start < end && (raw[start] == ' ' || raw[start] == '\t') {
        start += 1;
    }
    while end > start && (raw[end - 1] == ' ' || raw[end - 1] == '\t') {
        end -= 1;
    }
    if start < end && raw[start] == '[' {
        var close = start + 1;
        while close < end && raw[close] != ']' {
            close += 1;
        }
        if close < end {
            end = close + 1;
        }
    } else {
        var colon = start;
        while colon < end && raw[colon] != ':' {
            colon += 1;
        }
        if colon < end {
            end = colon;
        }
    }
    var count = 0;
    var index = start;
    while index < end && count < PROM_LABEL_BYTES_MAX {
        var byte = raw[index];
        index += 1;
        if byte < 32 || byte == 127 {
            continue;
        }
        if byte >= 'A' && byte <= 'Z' {
            byte = byte + 32;
        }
        out[count] = byte;
        count += 1;
    }
    return count;
}

fn prom_normalize_route(raw: const u8[:], out: u8[PROM_LABEL_BYTES_MAX]&) -> i64 {
    var count = 0;
    for byte in raw {
        if count >= PROM_LABEL_BYTES_MAX {
            break;
        }
        if byte == '?' {
            break;
        }
        if byte < 32 || byte == 127 {
            continue;
        }
        out[count] = byte;
        count += 1;
    }
    return count;
}
