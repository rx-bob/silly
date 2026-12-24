namespace silly;

import src.http.core.http_host;
import src.routing.redirect.redirect_types;
import src.routing.types.route_types;

struct WildcardCapture {
    matched: bool = false,
    capture_len: i64 = 0,
    full_len: i64 = 0,
}

struct RedirectSubInput {
    dest_url: const u8[:] = "",
    parsed_dest: ParsedRedirectUrl = ParsedRedirectUrl {
    },
    raw_target: const u8[:] = "",
    raw_suffix_start: i64 = -1,
    authority: const u8[:] = "",
    host_selection: HostSelection = HostSelection {
    },
}

fn redirect_append_bytes(out: u8[:], pos: i64&, data: const u8[:]) -> bool {
    if data.len == 0 {
        return true;
    }
    if pos < 0 || pos + data.len > out.len {
        return false;
    }
    for index in data.len {
        out[pos + index] = data[index];
    }
    pos += data.len;
    return true;
}

fn redirect_append_byte(out: u8[:], pos: i64&, byte: u8) -> bool {
    if pos < 0 || pos >= out.len {
        return false;
    }
    out[pos] = byte;
    pos += 1;
    return true;
}

fn redirect_append_port(out: u8[:], pos: i64&, port: i64) -> bool {
    if port < 0 {
        return true;
    }
    if !redirect_append_byte(out, pos, ':') {
        return false;
    }
    var digits: u8[8] = [0; 8];
    var count: i64 = 0;
    var value = port;
    if value == 0 {
        digits[0] = '0';
        count = 1;
    } else {
        while value > 0 && count < 8 {
            digits[count] = ('0' + (value % 10)) as u8;
            value /= 10;
            count += 1;
        }
    }
    var index = count - 1;
    while index >= 0 {
        if !redirect_append_byte(out, pos, digits[index]) {
            return false;
        }
        index -= 1;
    }
    return true;
}

fn valid_wildcard_capture_bytes(data: const u8[:]) -> bool {
    if data.len == 0 || data[0] == '.' || data[data.len - 1] == '.' {
        return false;
    }
    for index in data.len {
        let byte = data[index];
        let ok = (byte >= 'a' && byte <= 'z') || (byte >= '0' && byte <= '9')
            || byte == '-' || byte == '.';
        if !ok {
            return false;
        }
        if byte == '.' && index > 0 && data[index - 1] == '.' {
            return false;
        }
    }
    return true;
}

fn extract_wildcard_capture<R>(plan: RoutePlan<R>, sel: HostSelection, authority: const u8[:],
    capture_out: u8[:], full_host_out: u8[:]) -> WildcardCapture {
        var result = WildcardCapture {
        };
        if authority.len == 0 || full_host_out.len < 255 {
            return result;
        }
        let parsed = parse_request_authority(authority, full_host_out);
        if !parsed.valid || parsed.key_len <= 0 {
            return result;
        }
        result.full_len = parsed.key_len;
        if sel.status != HostSelectStatus.MatchedBinding || sel.binding_id < 0
            || sel.binding_id >= plan.host_bindings.len || parsed.ip_literal {
                return result;
        }
        let binding = plan.host_bindings[sel.binding_id];
        if binding.kind != HostPatternKind.Wildcard {
            return result;
        }
        let key = plan.bytes[binding.key_start..binding.key_start + binding.key_bytes];
        if parsed.key_len <= key.len + 1 {
            return result;
        }
        let dot_pos = parsed.key_len - key.len - 1;
        if full_host_out[dot_pos] != '.' || full_host_out[dot_pos + 1..parsed.key_len] != key {
            return result;
        }
        if dot_pos > capture_out.len || !valid_wildcard_capture_bytes(full_host_out[..dot_pos]) {
            return result;
        }
        for index in dot_pos {
            capture_out[index] = full_host_out[index];
        }
        result.matched = true;
        result.capture_len = dot_pos;
        return result;
    }

fn redirect_write_authority(input: RedirectSubInput, wc: WildcardCapture,
    capture: const u8[:], full_host: const u8[:], out: u8[:], pos: i64&) -> bool {
        let dest = input.parsed_dest;
        if !dest.absolute {
            return true;
        }
        let scheme: const u8[:] = if dest.is_https {
            "https://"
        } else {
            "http://"
        };
        if !redirect_append_bytes(out, pos, scheme) {
            return false;
        }
        let host_slice = input.dest_url[dest.host_start..dest.host_start + dest.host_bytes];
        if dest.host_kind == RedirectHostKind.Exact {
            if !redirect_append_bytes(out, pos, host_slice) {
                return false;
            }
        } else if dest.host_kind == RedirectHostKind.WildcardSubdomain {
            if !wc.matched || capture.len == 0 {
                return false;
            }
            if !redirect_append_bytes(out, pos, capture) || !redirect_append_byte(out, pos, '.')
                || !redirect_append_bytes(out, pos, host_slice) {
                    return false;
            }
        } else if dest.host_kind == RedirectHostKind.WildcardFull {
            if full_host.len == 0 {
                return false;
            }
            if !redirect_append_bytes(out, pos, full_host) {
                return false;
            }
        } else {
            return false;
        }
        return redirect_append_port(out, pos, dest.port);
    }

fn redirect_write_path_and_suffix(input: RedirectSubInput, wc: WildcardCapture,
    capture: const u8[:], suffix: const u8[:], out: u8[:], pos: i64&) -> bool {
        let dest = input.parsed_dest;
        let dest_path = input.dest_url[dest.path_start..dest.path_start + dest.path_bytes];
        if dest_path.len == 0 {
            if suffix.len == 0 {
                return redirect_append_byte(out, pos, '/');
            }
            if suffix[0] != '/' && !redirect_append_byte(out, pos, '/') {
                return false;
            }
            return redirect_append_bytes(out, pos, suffix);
        }
        if dest.has_path_wildcard && wc.matched && dest.path_wildcard_pos >= 0 {
            let wp = dest.path_wildcard_pos;
            if !redirect_append_bytes(out, pos, dest_path[..wp])
                || !redirect_append_bytes(out, pos, capture)
                || !redirect_append_bytes(out, pos, dest_path[wp + 1..]) {
                    return false;
            }
        } else if !redirect_append_bytes(out, pos, dest_path) {
            return false;
        }
        if suffix.len == 0 {
            return true;
        }
        let dest_ends_slash = pos > 0 && out[pos - 1] == '/';
        let suffix_starts_slash = suffix[0] == '/';
        if dest_ends_slash && suffix_starts_slash {
            return redirect_append_bytes(out, pos, suffix[1..]);
        }
        if !dest_ends_slash && !suffix_starts_slash {
            if !redirect_append_byte(out, pos, '/') {
                return false;
            }
        }
        return redirect_append_bytes(out, pos, suffix);
    }

fn substitute_redirect_target<R>(plan: RoutePlan<R>, input: RedirectSubInput, out: u8[:]) -> i64 {
    if !input.parsed_dest.valid || out.len == 0 {
        return -1;
    }
    var capture_buf: u8[256] = [0; 256];
    var full_host_buf: u8[256] = [0; 256];
    let wc = extract_wildcard_capture(plan, input.host_selection, input.authority, capture_buf, full_host_buf);
    var q_pos: i64 = -1;
    for index in input.raw_target.len {
        if input.raw_target[index] == '?' {
            q_pos = index;
            break;
        }
    }
    let raw_path_end = if q_pos >= 0 {
        q_pos
    } else {
        input.raw_target.len
    };
    let suffix: const u8[:] = if input.raw_suffix_start >= 0 && input.raw_suffix_start <= raw_path_end {
        input.raw_target[input.raw_suffix_start..raw_path_end]
    } else {
        ""
    };
    var pos: i64 = 0;
    let capture = capture_buf[..wc.capture_len];
    let full_host = full_host_buf[..wc.full_len];
    if !redirect_write_authority(input, wc, capture, full_host, out, pos) {
        return -1;
    }
    if !redirect_write_path_and_suffix(input, wc, capture, suffix, out, pos) {
        return -1;
    }
    let dest = input.parsed_dest;
    let has_dest_q = dest.query_start >= 0;
    let has_req_q = q_pos >= 0;
    if has_dest_q {
        let dest_q = input.dest_url[dest.query_start..dest.query_start + dest.query_bytes];
        if !redirect_append_byte(out, pos, '?') || !redirect_append_bytes(out, pos, dest_q) {
            return -1;
        }
        if has_req_q && q_pos + 1 < input.raw_target.len {
            if !redirect_append_byte(out, pos, '&')
                || !redirect_append_bytes(out, pos, input.raw_target[q_pos + 1..]) {
                    return -1;
            }
        }
    } else if has_req_q {
        if !redirect_append_byte(out, pos, '?')
            || !redirect_append_bytes(out, pos, input.raw_target[q_pos + 1..]) {
                return -1;
        }
    }
    for index in pos {
        let byte = out[index];
        if byte <= 32 || byte >= 127 || byte == '#' || byte == '\\' {
            return -1;
        }
    }
    return pos;
}

fn redirect_effective_method(status: i32, method: const u8[:]) -> const u8[:] {
    if status == 307 || status == 308 {
        return method;
    }
    if method == "GET" || method == "HEAD" {
        return method;
    }
    return "GET";
}

fn normalize_internal_target(raw: const u8[:], out: u8[:]) -> i64 {
    if raw.len == 0 || raw[0] != '/' || out.len == 0 {
        return -1;
    }
    var q_pos: i64 = -1;
    for index in raw.len {
        if raw[index] == '?' {
            q_pos = index;
            break;
        }
    }
    let path_end = if q_pos >= 0 {
        q_pos
    } else {
        raw.len
    };
    var seg_starts: i64[256] = [0; 256];
    var seg_count: i64 = 0;
    var pos: i64 = 0;
    var index: i64 = 0;
    var trailing_slash = false;
    while index < path_end {
        while index < path_end && raw[index] == '/' {
            index += 1;
        }
        if index >= path_end {
            trailing_slash = true;
            break;
        }
        let seg_start = index;
        while index < path_end && raw[index] != '/' {
            index += 1;
        }
        let seg = raw[seg_start..index];
        trailing_slash = index < path_end && raw[index] == '/';
        if seg == "." {
            continue;
        }
        if seg == ".." {
            if seg_count > 0 {
                seg_count -= 1;
                pos = seg_starts[seg_count];
            }
            continue;
        }
        if seg_count >= 256 {
            return -1;
        }
        seg_starts[seg_count] = pos;
        seg_count += 1;
        if !redirect_append_byte(out, pos, '/') || !redirect_append_bytes(out, pos, seg) {
            return -1;
        }
    }
    if pos == 0 {
        if !redirect_append_byte(out, pos, '/') {
            return -1;
        }
    } else if trailing_slash && out[pos - 1] != '/' {
        if !redirect_append_byte(out, pos, '/') {
            return -1;
        }
    }
    if q_pos >= 0 {
        if !redirect_append_bytes(out, pos, raw[q_pos..]) {
            return -1;
        }
    }
    return pos;
}
