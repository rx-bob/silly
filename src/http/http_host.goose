// URI authority syntax for Host and request targets; no DNS lookup or native parsing.
namespace silly;

fn valid_host(value: u8[:]) -> bool {
    if value.len == 0 {
        return false;
    }
    if value[0] == '[' {
        return valid_literal_host(value);
    }
    var end = value.len;
    for index in value.len {
        if value[index] == ':' {
            end = index;
            if !valid_host_port(value[index + 1..]) {
                return false;
            }
            break;
        }
    }
    return valid_reg_name(value[..end]);
}

// Name part of a validated authority: the reg-name before any port, or the whole
// bracketed literal. Callers validate the authority before splitting it.
fn host_name(value: u8[:]) -> const u8[:] {
    if value.len == 0 {
        return "";
    }
    if value[0] == '[' {
        for index in value.len {
            if value[index] == ']' {
                return value[..index + 1];
            }
        }
        return "";
    }
    for index in value.len {
        if value[index] == ':' {
            return value[..index];
        }
    }
    return value;
}

// Explicit port from a validated authority, or -1 when omitted or invalid.
fn host_port(value: u8[:]) -> i64 {
    if value.len == 0 {
        return -1;
    }
    var colon = -1;
    if value[0] == '[' {
        for index in value.len {
            if value[index] == ']' {
                if index + 1 < value.len && value[index + 1] == ':' {
                    colon = index + 1;
                }
                break;
            }
        }
    } else {
        for index in value.len {
            if value[index] == ':' {
                colon = index;
                break;
            }
        }
    }
    if colon < 0 {
        return -1;
    }
    return parse_host_port(value[colon + 1..]);
}

fn parse_host_port(port: u8[:]) -> i64 {
    if port.len == 0 {
        return -1;
    }
    var number: i64 = 0;
    for byte in port {
        if byte < '0' || byte > '9' {
            return -1;
        }
        let digit: i64 = byte - '0';
        if number > (65535 - digit) / 10 {
            return -1;
        }
        number = number * 10 + digit;
    }
    return number;
}

struct HostPattern {
    valid: bool = false,
    wildcard: bool = false,
    ip_literal: bool = false,
    port: i64 = -1,
    label_count: i64 = 0,
    key_len: i64 = 0,
}

fn ascii_lower_byte(byte: u8) -> u8 {
    return if byte >= 'A' && byte <= 'Z' {
        byte + 32
    } else {
        byte
    };
}

fn copy_lower_host_bytes(src: u8[:], out: u8[:]) -> bool {
    if src.len == 0 || src.len > out.len {
        return false;
    }
    for index in src.len {
        out[index] = ascii_lower_byte(src[index]);
    }
    return true;
}

fn dns_label_count(name: u8[:]) -> i64 {
    if name.len == 0 || name[0] == '.' || name[name.len - 1] == '.' {
        return 0;
    }
    var labels: i64 = 1;
    for index in name.len {
        if name[index] == '.' {
            if index > 0 && name[index - 1] == '.' {
                return 0;
            }
            labels += 1;
        }
    }
    return labels;
}

fn normalize_bracketed_host(raw: u8[:], out: u8[:]) -> HostPattern {
    let name = host_name(raw);
    if !copy_lower_host_bytes(name, out) {
        return HostPattern {
        };
    }
    return HostPattern {
        valid: true,
        ip_literal: true,
        port: host_port(raw),
        key_len: name.len,
        ..
    };
}

fn normalize_dns_or_ipv4(body: u8[:], wildcard: bool, port: i64, out: u8[:]) -> HostPattern {
    if !valid_host_name(body) {
        return HostPattern {
        };
    }
    let has_dot = body[body.len - 1] == '.';
    let trimmed = if has_dot {
        body[..body.len - 1]
    } else {
        body
    };
    let is_ip = valid_ipv_four(trimmed);
    if is_ip && (wildcard || has_dot) {
        return HostPattern {
        };
    }
    let labels = if is_ip {
        0
    } else {
        dns_label_count(trimmed)
    };
    if (!is_ip && labels == 0) || !copy_lower_host_bytes(trimmed, out) {
        return HostPattern {
        };
    }
    return HostPattern {
        valid: true,
        wildcard: wildcard,
        ip_literal: is_ip,
        port: port,
        label_count: labels,
        key_len: trimmed.len,
    };
}

// Normalizes a binding pattern (exact, *.suffix, IP literal, optional :port) into out.
fn parse_host_binding(raw: u8[:], out: u8[:]) -> HostPattern {
    if raw.len == 0 {
        return HostPattern {
        };
    }
    if raw[0] == '[' {
        if !valid_literal_host(raw) {
            return HostPattern {
            };
        }
        return normalize_bracketed_host(raw, out);
    }
    var host_part = raw;
    var port: i64 = -1;
    for index in raw.len {
        if raw[index] == ':' {
            port = parse_host_port(raw[index + 1..]);
            if port < 0 {
                return HostPattern {
                };
            }
            host_part = raw[..index];
            break;
        }
    }
    var wildcard = false;
    var body = host_part;
    if host_part.len >= 2 && host_part[0] == '*' && host_part[1] == '.' {
        wildcard = true;
        body = host_part[2..];
    }
    return normalize_dns_or_ipv4(body, wildcard, port, out);
}

// Normalizes a request authority (exact DNS or IP literal, optional :port) into out.
fn parse_request_authority(raw: u8[:], out: u8[:]) -> HostPattern {
    if !valid_host(raw) {
        return HostPattern {
        };
    }
    if raw[0] == '[' {
        return normalize_bracketed_host(raw, out);
    }
    return normalize_dns_or_ipv4(host_name(raw), false, host_port(raw), out);
}

// Exact host names are portless reg-names without wildcard or percent bytes.
fn valid_host_name(name: u8[:]) -> bool {
    if name.len == 0 || !valid_reg_name(name) {
        return false;
    }
    for byte in name {
        if byte == '*' || byte == '%' {
            return false;
        }
    }
    return true;
}

fn valid_literal_host(value: u8[:]) -> bool {
    var end = -1;
    for index in value.len {
        if value[index] == ']' {
            end = index;
            break;
        }
    }
    if end < 2 {
        return false;
    }
    if end + 1 < value.len {
        if value[end + 1] != ':' || !valid_host_port(value[end + 2..]) {
            return false;
        }
    }
    let literal = value[1..end];
    if literal[0] == 'v' || literal[0] == 'V' {
        return valid_ipv_future(literal);
    }
    return valid_ipv_six(literal);
}

fn valid_host_port(port: u8[:]) -> bool {
    if port.len == 0 {
        return false;
    }
    var number: i64 = 0;
    for byte in port {
        if byte < '0' || byte > '9' {
            return false;
        }
        let digit: i64 = byte - '0';
        if number > (65535 - digit) / 10 {
            return false;
        }
        number = number * 10 + digit;
    }
    return true;
}

fn valid_reg_name(name: u8[:]) -> bool {
    if name.len == 0 {
        return false;
    }
    var index = 0;
    while index < name.len {
        let byte = name[index];
        if byte == '%' {
            if name.len - index < 3 || !host_hex(name[index + 1]) || !host_hex(name[index + 2]) {
                return false;
            }
            index += 3;
        } else {
            if !host_name_byte(byte) {
                return false;
            }
            index += 1;
        }
    }
    return true;
}

fn host_name_byte(byte: u8) -> bool {
    if (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') || (byte >= '0' && byte <= '9') {
        return true;
    }
    for allowed in "-._~!$&'()*+;=" {
        if byte == allowed {
            return true;
        }
    }
    return false;
}

fn host_hex(byte: u8) -> bool {
    return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f') || (byte >= 'A' && byte <= 'F');
}

fn valid_ipv_future(value: u8[:]) -> bool {
    var dot = 1;
    while dot < value.len && host_hex(value[dot]) {
        dot += 1;
    }
    if dot == 1 || dot >= value.len || value[dot] != '.' || dot + 1 == value.len {
        return false;
    }
    for byte in value[dot + 1..] {
        if !host_name_byte(byte) && byte != ':' {
            return false;
        }
    }
    return true;
}

fn valid_ipv_six(value: u8[:]) -> bool {
    var index = 0;
    var groups = 0;
    var compressed = false;
    if value.len >= 2 && value[0] == ':' && value[1] == ':' {
        compressed = true;
        index = 2;
    }
    while index < value.len {
        let start = index;
        while index < value.len && value[index] != ':' {
            index += 1;
        }
        let group = value[start..index];
        if group.len == 0 {
            return false;
        }
        if ipv_four_candidate(group) {
            if index != value.len || !valid_ipv_four(group) {
                return false;
            }
            groups += 2;
        } else {
            if group.len > 4 {
                return false;
            }
            for byte in group {
                if !host_hex(byte) {
                    return false;
                }
            }
            groups += 1;
        }
        if groups > 8 {
            return false;
        }
        if index < value.len {
            index += 1;
            if index < value.len && value[index] == ':' {
                if compressed {
                    return false;
                }
                compressed = true;
                index += 1;
            } else if index == value.len {
                return false;
            }
        }
    }
    return if compressed {
        groups < 8
    } else {
        groups == 8
    };
}

fn ipv_four_candidate(value: u8[:]) -> bool {
    for byte in value {
        if byte == '.' {
            return true;
        }
    }
    return false;
}

fn valid_ipv_four(value: u8[:]) -> bool {
    var start = 0;
    var groups = 0;
    for end in value.len + 1 {
        if end < value.len && value[end] != '.' {
            continue;
        }
        let group = value[start..end];
        if group.len == 0 || group.len > 3 || (group.len > 1 && group[0] == '0') {
            return false;
        }
        var number = 0;
        for byte in group {
            if byte < '0' || byte > '9' {
                return false;
            }
            number = number * 10 + byte - '0';
        }
        if number > 255 {
            return false;
        }
        groups += 1;
        start = end + 1;
    }
    return groups == 4;
}
