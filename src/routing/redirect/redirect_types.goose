namespace silly;

import src.http.core.http_host;
import src.routing.types.route_types;

const DEFAULT_MAX_REPROCESSES: i64 = 5;
const MAX_REPROCESSES_CAP: i64 = 64;
const REDIRECT_URL_BYTES_MAX: i64 = 4096;
const REDIRECT_TARGET_BYTES_MAX: i64 = 8192;
const REDIRECT_HISTORY_SLOTS: i64 = 8;
const REDIRECT_HISTORY_ENTRY_MAX: i64 = 128;

const ROUTE_REDIRECT_ENABLED_BIT: i64 = 1152921504606846976;
const ROUTE_MAX_REPROCESSES_SET_BIT: i64 = 72057594037927936;
const ROUTE_MAX_REPROCESSES_SHIFT: i64 = 48;
const ROUTE_MAX_REPROCESSES_MASK: i64 = 255;

const REDIRECT_FLAG_ACTIVE: i32 = 1;
const REDIRECT_FLAG_INTERNAL: i32 = 2;
const REDIRECT_FLAG_STATUS_SHIFT: i32 = 4;
const REDIRECT_FLAG_STATUS_MASK: i32 = 1023;

struct RedirectOptions {
    status: i32 = 302,
    internal: bool = false,
}

struct RedirectRule {
    url: const u8[:] = "",
    status: i32 = 302,
    internal: bool = false,
}

enum RedirectStatus {
    None,
    External,
    Internal,
    LimitExceeded,
    InvalidTarget,
    PathLimit,
}

struct RedirectHop {
    bytes: u8[REDIRECT_HISTORY_ENTRY_MAX] = [0; REDIRECT_HISTORY_ENTRY_MAX],
    len: i64 = 0,
    status: i32 = 0,
}

struct RedirectHistory {
    entries: RedirectHop[REDIRECT_HISTORY_SLOTS] = [RedirectHop {
    }; REDIRECT_HISTORY_SLOTS],
    count: i64 = 0,
    total_hops: i64 = 0,
    dropped: i64 = 0,
}

struct RedirectResolved {
    status: RedirectStatus = RedirectStatus.None,
    http_status: i32 = 0,
    hops: i64 = 0,
    route_id: i64 = -1,
    raw_suffix_start: i64 = -1,
    host_selection: HostSelection = HostSelection {
    },
    method_buf: u8[32] = [0; 32],
    method_len: i64 = 0,
    target_buf: u8[REDIRECT_TARGET_BYTES_MAX] = [0; REDIRECT_TARGET_BYTES_MAX],
    target_len: i64 = 0,
    host_buf: u8[256] = [0; 256],
    host_len: i64 = 0,
    is_tls: bool = false,
    history: RedirectHistory = RedirectHistory {
    },
}

struct InternalRedirectSlot {
    active: bool = false,
    reprocessed: bool = false,
    status: i32 = 302,
    hops: i64 = 0,
    target_buf: u8[REDIRECT_TARGET_BYTES_MAX] = [0; REDIRECT_TARGET_BYTES_MAX],
    target_len: i64 = 0,
    method_buf: u8[32] = [0; 32],
    method_len: i64 = 0,
    host_buf: u8[256] = [0; 256],
    host_len: i64 = 0,
    host_selection: HostSelection = HostSelection {
    },
    route_id: i64 = -1,
    raw_suffix_start: i64 = -1,
}

enum RedirectHostKind {
    None,
    Exact,
    WildcardSubdomain,
    WildcardFull,
}

struct ParsedRedirectUrl {
    valid: bool = false,
    absolute: bool = false,
    is_https: bool = false,
    host_kind: RedirectHostKind = RedirectHostKind.None,
    host_start: i64 = 0,
    host_bytes: i64 = 0,
    port: i64 = -1,
    path_start: i64 = 0,
    path_bytes: i64 = 0,
    query_start: i64 = -1,
    query_bytes: i64 = 0,
    has_path_wildcard: bool = false,
    path_wildcard_pos: i64 = -1,
}

fn valid_redirect_status(status: i32) -> bool {
    return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

fn valid_max_reprocesses(limit: i64) -> bool {
    return limit >= 0 && limit <= MAX_REPROCESSES_CAP;
}

fn pack_redirect_flags(status: i32, internal: bool) -> i32 {
    var flags: i32 = REDIRECT_FLAG_ACTIVE | ((status & REDIRECT_FLAG_STATUS_MASK) << REDIRECT_FLAG_STATUS_SHIFT);
    if internal {
        flags |= REDIRECT_FLAG_INTERNAL;
    }
    return flags;
}

fn entry_is_redirect(flags: i32) -> bool {
    return (flags & REDIRECT_FLAG_ACTIVE) != 0;
}

fn entry_redirect_internal(flags: i32) -> bool {
    return (flags & REDIRECT_FLAG_INTERNAL) != 0;
}

fn entry_redirect_status(flags: i32) -> i32 {
    return (flags >> REDIRECT_FLAG_STATUS_SHIFT) & REDIRECT_FLAG_STATUS_MASK;
}

fn plan_redirects_enabled<R>(plan: RoutePlan<R>) -> bool {
    return (plan.status_modules & ROUTE_REDIRECT_ENABLED_BIT) != 0;
}

fn plan_max_reprocesses<R>(plan: RoutePlan<R>) -> i64 {
    if (plan.status_modules & ROUTE_MAX_REPROCESSES_SET_BIT) == 0 {
        return DEFAULT_MAX_REPROCESSES;
    }
    return (plan.status_modules >> ROUTE_MAX_REPROCESSES_SHIFT) & ROUTE_MAX_REPROCESSES_MASK;
}

fn encode_max_reprocesses(status_modules: i64, limit: i64) -> i64 {
    let cleared = status_modules & ~(ROUTE_MAX_REPROCESSES_MASK << ROUTE_MAX_REPROCESSES_SHIFT);
    return cleared | ROUTE_MAX_REPROCESSES_SET_BIT
        | ((limit & ROUTE_MAX_REPROCESSES_MASK) << ROUTE_MAX_REPROCESSES_SHIFT);
}

fn redirect_url_bytes_safe(url: const u8[:]) -> bool {
    if url.len == 0 || url.len > REDIRECT_URL_BYTES_MAX {
        return false;
    }
    for byte in url {
        if byte <= 32 || byte >= 127 || byte == '#' || byte == '\\' {
            return false;
        }
    }
    return true;
}

fn redirect_scheme_len(url: const u8[:]) -> i64 {
    if url.len >= 7 && ascii_lower_byte(url[0]) == 'h' && ascii_lower_byte(url[1]) == 't'
        && ascii_lower_byte(url[2]) == 't' && ascii_lower_byte(url[3]) == 'p'
        && url[4] == ':' && url[5] == '/' && url[6] == '/' {
            return 7;
    }
    if url.len >= 8 && ascii_lower_byte(url[0]) == 'h' && ascii_lower_byte(url[1]) == 't'
        && ascii_lower_byte(url[2]) == 't' && ascii_lower_byte(url[3]) == 'p'
        && ascii_lower_byte(url[4]) == 's' && url[5] == ':' && url[6] == '/' && url[7] == '/' {
            return 8;
    }
    return 0;
}

fn scan_redirect_path_query(url: const u8[:], start: i64, out: ParsedRedirectUrl&) {
    var q_pos: i64 = -1;
    for index in start..url.len {
        if url[index] == '?' {
            q_pos = index;
            break;
        }
    }
    out.path_start = start;
    if q_pos >= 0 {
        out.path_bytes = q_pos - start;
        out.query_start = q_pos + 1;
        out.query_bytes = url.len - q_pos - 1;
    } else {
        out.path_bytes = url.len - start;
    }
    for index in out.path_start..out.path_start + out.path_bytes {
        if url[index] == '*' {
            if !out.has_path_wildcard {
                out.has_path_wildcard = true;
                out.path_wildcard_pos = index - out.path_start;
            }
        }
    }
}

fn parse_redirect_authority(url: const u8[:], start: i64, end: i64, out: ParsedRedirectUrl&) -> bool {
    let authority = url[start..end];
    if authority.len == 0 {
        return false;
    }
    if authority == "*" {
        out.host_kind = RedirectHostKind.WildcardFull;
        out.host_start = start;
        out.host_bytes = 1;
        return true;
    }
    if authority.len >= 2 && authority[0] == '*' && authority[1] == ':' {
        let port = parse_host_port(authority[2..]);
        if port < 0 {
            return false;
        }
        out.host_kind = RedirectHostKind.WildcardFull;
        out.host_start = start;
        out.host_bytes = 1;
        out.port = port;
        return true;
    }
    if authority.len >= 3 && authority[0] == '*' && authority[1] == '.' {
        let rest = authority[2..];
        if !valid_host(rest) || rest[0] == '[' {
            return false;
        }
        let name = host_name(rest);
        if name.len == 0 {
            return false;
        }
        out.host_kind = RedirectHostKind.WildcardSubdomain;
        out.host_start = start + 2;
        out.host_bytes = name.len;
        out.port = host_port(rest);
        return true;
    }
    if !valid_host(authority) {
        return false;
    }
    let name = host_name(authority);
    if name.len == 0 {
        return false;
    }
    out.host_kind = RedirectHostKind.Exact;
    out.host_start = start;
    out.host_bytes = name.len;
    out.port = host_port(authority);
    return true;
}

fn parse_redirect_url(url: const u8[:]) -> ParsedRedirectUrl {
    var out = ParsedRedirectUrl {
    };
    if !redirect_url_bytes_safe(url) {
        return out;
    }
    if url[0] == '/' {
        if url.len >= 2 && url[1] == '/' {
            return out;
        }
        scan_redirect_path_query(url, 0, out);
        out.valid = true;
        return out;
    }
    let scheme_len = redirect_scheme_len(url);
    if scheme_len == 0 {
        return out;
    }
    out.absolute = true;
    out.is_https = scheme_len == 8;
    var auth_end = url.len;
    for index in scheme_len..url.len {
        if url[index] == '/' || url[index] == '?' {
            auth_end = index;
            break;
        }
    }
    if !parse_redirect_authority(url, scheme_len, auth_end, out) {
        return ParsedRedirectUrl {
        };
    }
    scan_redirect_path_query(url, auth_end, out);
    out.valid = true;
    return out;
}
