namespace silly_client;

import std;

import.types;

struct UnixBackendUrl {
    ok: bool = false,
    unix: bool = false,
    https: bool = false,
    socket_start: i64 = 0,
    socket_end: i64 = 0,
    path_start: i64 = 0,
}

fn parse_unix_backend_url(url: u8[:]) -> UnixBackendUrl {
    if url.len > 4096 || !proxy_target_safe(url) {
        return UnixBackendUrl {
            ..
        };
    }
    let https = starts_with(url, "https://");
    let scheme: i64 = if https {
        8
    } else if starts_with(url, "http://") {
        7
    } else {
        0
    };
    if scheme == 0 || url.len <= scheme {
        return UnixBackendUrl {
            ..
        };
    }
    let tail = url[scheme..];
    if !starts_with(tail, "[unix:") {
        return UnixBackendUrl {
            ok: true,
            unix: false,
            https: https,
            ..
        };
    }
    let close = find(tail, "]");
    if close <= 6 {
        return UnixBackendUrl {
            ..
        };
    }
    let socket_start = scheme + 6;
    let socket_end = scheme + close;
    let socket_path = url[socket_start..socket_end];
    if socket_path[0] != '/' || socket_path.len > 107
        || find(socket_path, "[") >= 0 || find(socket_path, "?") >= 0 {
        return UnixBackendUrl {
            ..
        };
    }
    let after = scheme + close + 1;
    if after < url.len && url[after] != '/' && url[after] != '?' {
        return UnixBackendUrl {
            ..
        };
    }
    return UnixBackendUrl {
        ok: true,
        unix: true,
        https: https,
        socket_start: socket_start,
        socket_end: socket_end,
        path_start: after,
    };
}

fn proxy_target(out: u8[>..]&, base: u8[:], path: u8[:], query: u8[:] = "") -> ClientError {
    if out.len != 0 || base.len == 0 || base.len > 4096 || path.len > 4096 || query.len > 4096 {
        return ClientError.Invalid;
    }
    let parsed = parse_unix_backend_url(base);
    if !parsed.ok {
        return ClientError.Invalid;
    }
    let authority: i64 = if parsed.https {
        8
    } else {
        7
    };
    if base[authority] == '/' {
        return ClientError.Invalid;
    }
    if find(base, "?") >= 0 || find(base, "#") >= 0 || find(path, "?") >= 0 || find(path, "#") >= 0 {
        return ClientError.Invalid;
    }
    if !proxy_target_safe(base) || !proxy_target_safe(path) || !proxy_target_safe(query) {
        return ClientError.Invalid;
    }
    var end = base.len;
    while end > 0 && base[end - 1] == '/' {
        end -= 1;
    }
    var start: i64 = 0;
    while start < path.len && path[start] == '/' {
        start += 1;
    }
    let query_start: i64 = if query.len > 0 && query[0] == '?' {
        1
    } else {
        0
    };
    let extra = if query.len > 0 {
        1 + query.len - query_start
    } else {
        0
    };
    let size = end + 1 + path.len - start + extra;
    if size > 4096 {
        return ClientError.Limit;
    }
    out.append(base[..end]);
    out.push('/');
    out.append(path[start..]);
    if query.len > 0 {
        out.push('?');
        out.append(query[query_start..]);
    }
    return ClientError.None;
}

fn proxy_target_safe(value: u8[:]) -> bool {
    for byte in value {
        if byte <= 32 || byte == 127 || byte == '#' || byte == '\\' {
            return false;
        }
    }
    return true;
}
