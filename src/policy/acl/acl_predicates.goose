namespace silly;

import src.request.headers.request_headers;

fn acl_ascii_lower(b: u8) -> u8 {
    if b >= 65 && b <= 90 {
        return b + 32;
    }
    return b;
}

fn acl_bytes_eq(a: const u8[:], b: const u8[:], ignore_case: bool) -> bool {
    if a.len != b.len {
        return false;
    }
    var i: i64 = 0;
    while i < a.len {
        let ca = if ignore_case {
            acl_ascii_lower(a[i])
        } else {
            a[i]
        };
        let cb = if ignore_case {
            acl_ascii_lower(b[i])
        } else {
            b[i]
        };
        if ca != cb {
            return false;
        }
        i += 1;
    }
    return true;
}

fn acl_bytes_prefix(haystack: const u8[:], needle: const u8[:], ignore_case: bool) -> bool {
    if needle.len > haystack.len {
        return false;
    }
    return acl_bytes_eq(haystack[0..needle.len], needle, ignore_case);
}

fn acl_bytes_contains(haystack: const u8[:], needle: const u8[:], ignore_case: bool) -> bool {
    if needle.len == 0 {
        return true;
    }
    if needle.len > haystack.len {
        return false;
    }
    let limit = haystack.len - needle.len;
    var i: i64 = 0;
    while i <= limit {
        if acl_bytes_eq(haystack[i..i + needle.len], needle, ignore_case) {
            return true;
        }
        i += 1;
    }
    return false;
}

fn acl_request_path(target: const u8[:]) -> const u8[:] {
    var i: i64 = 0;
    while i < target.len {
        if target[i] == 63 {
            return target[0..i];
        }
        i += 1;
    }
    return target;
}

fn acl_match_path(req_path: const u8[:], pattern: const u8[:], mode: AclStringMatch) -> bool {
    if mode == AclStringMatch.Prefix {
        return acl_bytes_prefix(req_path, pattern, false);
    }
    return acl_bytes_eq(req_path, pattern, false);
}

fn acl_is_ows(b: u8) -> bool {
    return b == 32 || b == 9;
}

fn acl_match_methods(req_method: const u8[:], token_list: const u8[:]) -> bool {
    if req_method.len == 0 {
        return false;
    }
    var i: i64 = 0;
    while i < token_list.len {
        while i < token_list.len && (acl_is_ows(token_list[i]) || token_list[i] == 44) {
            i += 1;
        }
        if i >= token_list.len {
            break;
        }
        let start = i;
        while i < token_list.len && token_list[i] != 44 && !acl_is_ows(token_list[i]) {
            i += 1;
        }
        if acl_bytes_eq(req_method, token_list[start..i], false) {
            return true;
        }
        while i < token_list.len && token_list[i] != 44 {
            i += 1;
        }
    }
    return false;
}

fn acl_match_string(haystack: const u8[:], needle: const u8[:], mode: AclStringMatch, ignore_case: bool) -> bool {
    if mode == AclStringMatch.Present {
        return true;
    }
    if mode == AclStringMatch.Exact {
        return acl_bytes_eq(haystack, needle, ignore_case);
    }
    if mode == AclStringMatch.Prefix {
        return acl_bytes_prefix(haystack, needle, ignore_case);
    }
    return acl_bytes_contains(haystack, needle, ignore_case);
}

fn acl_match_header(
    request: Request,
    name: const u8[:],
    value: const u8[:],
    mode: AclStringMatch,
    ignore_case: bool
) -> bool {
    var iter = header_values(request, name);
    loop {
        let fv = next_header(iter);
        if !fv.present {
            break;
        }
        if acl_match_string(fv.value, value, mode, ignore_case) {
            return true;
        }
    }
    return false;
}

fn acl_is_tchar(b: u8) -> bool {
    if b >= 97 && b <= 122 {
        return true;
    }
    if b >= 65 && b <= 90 {
        return true;
    }
    if b >= 48 && b <= 57 {
        return true;
    }
    return b == 33 || b == 35 || b == 36 || b == 37 || b == 38 || b == 39 || b == 42 ||
        b == 43 || b == 45 || b == 46 || b == 94 || b == 95 || b == 96 || b == 124 || b == 126;
}

fn valid_acl_path(path: const u8[:]) -> bool {
    if path.len == 0 || path[0] != 47 {
        return false;
    }
    var i: i64 = 0;
    while i < path.len {
        let b = path[i];
        if b < 32 || b == 127 || b == 63 {
            return false;
        }
        i += 1;
    }
    return true;
}

fn valid_acl_method_list(methods: const u8[:]) -> bool {
    var count: i64 = 0;
    var i: i64 = 0;
    while i < methods.len {
        while i < methods.len && acl_is_ows(methods[i]) {
            i += 1;
        }
        if i >= methods.len {
            break;
        }
        if methods[i] == 44 {
            return false;
        }
        let start = i;
        while i < methods.len && acl_is_tchar(methods[i]) {
            i += 1;
        }
        if i == start {
            return false;
        }
        count += 1;
        while i < methods.len && acl_is_ows(methods[i]) {
            i += 1;
        }
        if i < methods.len {
            if methods[i] != 44 {
                return false;
            }
            i += 1;
            while i < methods.len && acl_is_ows(methods[i]) {
                i += 1;
            }
            if i >= methods.len {
                return false;
            }
        }
    }
    return count > 0;
}

fn valid_acl_respond_status(status: i32) -> bool {
    return status >= 200 && status <= 599;
}

fn valid_acl_redirect_status(status: i32) -> bool {
    return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

fn valid_acl_location(location: const u8[:]) -> bool {
    if location.len == 0 || location.len > ACL_LOCATION_BYTES_MAX {
        return false;
    }
    var i: i64 = 0;
    while i < location.len {
        let b = location[i];
        if b < 32 || b == 127 {
            return false;
        }
        i += 1;
    }
    return true;
}

fn acl_is_framing_header(name: const u8[:]) -> bool {
    return acl_bytes_eq(name, "content-length", true) ||
        acl_bytes_eq(name, "transfer-encoding", true) ||
        acl_bytes_eq(name, "connection", true) ||
        acl_bytes_eq(name, "trailer", true) ||
        acl_bytes_eq(name, "upgrade", true) ||
        acl_bytes_eq(name, "te", true) ||
        acl_bytes_eq(name, "keep-alive", true) ||
        acl_bytes_eq(name, "proxy-connection", true) ||
        acl_bytes_eq(name, "http2-settings", true);
}

fn valid_acl_response_header(name: const u8[:], value: const u8[:]) -> bool {
    if name.len == 0 {
        return false;
    }
    var i: i64 = 0;
    while i < name.len {
        if !acl_is_tchar(name[i]) {
            return false;
        }
        i += 1;
    }
    if acl_is_framing_header(name) {
        return false;
    }
    i = 0;
    while i < value.len {
        let b = value[i];
        if (b < 32 && b != 9) || b == 127 {
            return false;
        }
        i += 1;
    }
    return true;
}
