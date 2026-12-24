namespace silly;

import src.http.core.http_headers;
import src.policy.header_rewrite.header_rewrite_types;
import src.routing.redirect.redirect_types;
import src.routing.types.route_types;

const ERROR_DOC_STATUS_MIN: i32 = 400;
const ERROR_DOC_STATUS_MAX: i32 = 599;
const ERROR_DOC_URL_BYTES_MAX: i64 = 4096;
const ERROR_DOC_PER_SCOPE_MAX: i64 = 200;
const ERROR_DOC_DECLS_MAX: i64 = 2048;
const ERROR_DOC_COMPILED_ENTRIES_MAX: i64 = 8192;
const ERROR_DOC_FALLBACK_BODY_MAX: i64 = 4096;
const ERROR_DOC_FALLBACK_HEADERS_MAX: i64 = 64;
const ERROR_DOC_FALLBACK_HEADER_BYTES_MAX: i64 = 4096;
const ERROR_DOC_POOL_MAX: i64 = 32;
const ROUTE_ERROR_DOC_ENABLED_BIT: i64 = 576460752303423488;

struct ErrorDocOptions {
    status: i32 = 0,
    url: const u8[:] = "",
}

struct ErrorDocMatch {
    found: bool = false,
    url: const u8[:] = "",
}

struct ErrorDocTargetInput {
    url: const u8[:] = "",
    orig_scope: i64 = 0,
    orig_method: const u8[:] = "",
    orig_host: HostContext = HostContext {
    },
    is_tls: bool = false,
    starting_hops: i64 = 0,
}

struct ErrorDocTarget {
    route_id: i64 = -1,
    raw_suffix_start: i64 = -1,
    host_selection: HostSelection = HostSelection {
    },
    target_buf: u8[REDIRECT_TARGET_BYTES_MAX] = [0; REDIRECT_TARGET_BYTES_MAX],
    target_len: i64 = 0,
    host_buf: u8[256] = [0; 256],
    host_len: i64 = 0,
    method_buf: u8[32] = [0; 32],
    method_len: i64 = 0,
    hops: i64 = 0,
}

const EMPTY_ERROR_DOC_HEADER_FIELD: HeaderField = HeaderField {
    name_start: 0,
    name_bytes: 0,
    value_start: 0,
    value_bytes: 0,
};

struct ErrorDocSlot {
    active: bool = false,
    owner_slot: i64 = -1,
    stream_id: i64 = -1,
    orig_status: i32 = 0,
    orig_hops: i64 = 0,
    orig_leaf: i64 = -1,
    orig_scope: i64 = 0,
    orig_route_id: i64 = -1,
    orig_method_buf: u8[32] = [0; 32],
    orig_method_len: i64 = 0,
    orig_fields: HeaderField[ERROR_DOC_FALLBACK_HEADERS_MAX] = [EMPTY_ERROR_DOC_HEADER_FIELD;
        ERROR_DOC_FALLBACK_HEADERS_MAX],
    orig_field_count: i64 = 0,
    orig_header_bytes: u8[ERROR_DOC_FALLBACK_HEADER_BYTES_MAX] = [0; ERROR_DOC_FALLBACK_HEADER_BYTES_MAX],
    orig_header_bytes_len: i64 = 0,
    orig_body: u8[ERROR_DOC_FALLBACK_BODY_MAX] = [0; ERROR_DOC_FALLBACK_BODY_MAX],
    orig_body_len: i64 = 0,
    orig_body_truncated: bool = false,
    target_route_id: i64 = -1,
    target_raw_suffix_start: i64 = -1,
    target_host_selection: HostSelection = HostSelection {
    },
    target_buf: u8[REDIRECT_TARGET_BYTES_MAX] = [0; REDIRECT_TARGET_BYTES_MAX],
    target_len: i64 = 0,
    target_host_buf: u8[256] = [0; 256],
    target_host_len: i64 = 0,
    fetch_method_buf: u8[32] = [0; 32],
    fetch_method_len: i64 = 0,
    hops: i64 = 0,
}

const EMPTY_ERROR_DOC_SLOTS: ErrorDocSlot[0] = [];

fn is_error_doc_op(op: HeaderRewrite) -> bool {
    return op == HeaderRewrite.ErrorDoc;
}

fn valid_error_doc_status(status: i32) -> bool {
    return status >= ERROR_DOC_STATUS_MIN && status <= ERROR_DOC_STATUS_MAX;
}

fn valid_error_doc_url(url: const u8[:]) -> bool {
    if url.len == 0 || url.len > ERROR_DOC_URL_BYTES_MAX {
        return false;
    }
    let parsed = parse_redirect_url(url);
    if !parsed.valid {
        return false;
    }
    if parsed.has_path_wildcard {
        return false;
    }
    if parsed.absolute && parsed.host_kind != RedirectHostKind.Exact {
        return false;
    }
    return true;
}

fn plan_error_docs_enabled<R>(plan: RoutePlan<R>) -> bool {
    return (plan.status_modules & ROUTE_ERROR_DOC_ENABLED_BIT) != 0;
}
