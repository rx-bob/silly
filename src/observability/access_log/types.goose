namespace silly;

import src.request.headers.header_index;

enum AccessLogEscape {
    Apache,
    JSON
}
struct AccessLog {
    path: const u8[:],
    format: const u8[:] = "",
    escape: AccessLogEscape = AccessLogEscape.Apache,
    has_format: bool = false,
}
struct AccessLogDeclaration {
    scope: i64,
    path_scope_id: i64,
    prefix_start: i64,
    prefix_bytes: i64,
    path_start: i64,
    path_bytes: i64,
    format_start: i64,
    format_bytes: i64,
    format_id: i64 = -1,
    identity: i64,
    escape: AccessLogEscape = AccessLogEscape.Apache,
}
struct AccessLogPathScope {
    id: i64,
    parent: i64,
    host_scope: i64,
    prefix_start: i64,
    prefix_bytes: i64
}
const EMPTY_ACCESS_LOG_PATH_SCOPES: AccessLogPathScope[0] = [];
const EMPTY_ACCESS_LOG_DECLARATIONS: AccessLogDeclaration[0] = [];
const EMPTY_ACCESS_LOG_FORMATS: AccessLogFormat[0] = [];
const EMPTY_ACCESS_LOG_ROUTE_SCOPES: i64[0] = [];
const EMPTY_ACCESS_LOG_SELECTIONS: AccessLogSelection[0] = [];
struct AccessLogPlan {
    declarations: const AccessLogDeclaration[:] = EMPTY_ACCESS_LOG_DECLARATIONS,
    bytes: const u8[:] = "",
    formats: const AccessLogFormat[:] = EMPTY_ACCESS_LOG_FORMATS,
    fields: i64 = 0,
    path_scopes: const AccessLogPathScope[:] = EMPTY_ACCESS_LOG_PATH_SCOPES,
    route_path_scopes: const i64[:] = EMPTY_ACCESS_LOG_ROUTE_SCOPES,
    global_selection: AccessLogSelection = AccessLogSelection {
    },
    route_selections: const AccessLogSelection[:] = EMPTY_ACCESS_LOG_SELECTIONS,
}
const ACCESS_LOG_SELECTION_MAX = 256;
const ACCESS_LOG_PATH_SCOPES_MAX = 512;
const ACCESS_LOG_ROUTES_MAX = 4096;
struct AccessLogSelection {
    ids: i64[..ACCESS_LOG_SELECTION_MAX] = [],
    fields: i64 = 0
}

enum AccessLogOpKind {
    Literal,
    Field,
    Header,
    QuotedHeader
}
enum AccessLogField {
    H,
    L,
    U,
    T,
    R,
    S,
    B,
    M,
    V,
    Duration,
    Error
}
struct AccessLogOperation {
    kind: AccessLogOpKind = AccessLogOpKind.Literal,
    field: AccessLogField = AccessLogField.H,
    start: i64 = 0,
    bytes: i64 = 0,
    quoted: bool = false
}
const ACCESS_LOG_OPS_MAX = 256;
struct AccessLogFormat {
    required_fields: i64 = 0,
    escape: AccessLogEscape = AccessLogEscape.Apache,
    valid: bool = false,
    error_token: u8[..32] = [],
    error_bytes: i64 = 0,
    op_count: i64 = 0,
    ops: AccessLogOperation[ACCESS_LOG_OPS_MAX] = [AccessLogOperation {
        }; ACCESS_LOG_OPS_MAX],
}
enum AccessLogRenderResult {
    Ok,
    Overflow
}
const ACCESS_FIELD_H = 1 << 0;
const ACCESS_FIELD_L = 1 << 1;
const ACCESS_FIELD_U = 1 << 2;
const ACCESS_FIELD_T = 1 << 3;
const ACCESS_FIELD_R = 1 << 4;
const ACCESS_FIELD_S = 1 << 5;
const ACCESS_FIELD_B = 1 << 6;
const ACCESS_FIELD_REFERER = 1 << 7;
const ACCESS_FIELD_AGENT = 1 << 8;
const ACCESS_FIELD_M = 1 << 9;
const ACCESS_FIELD_V = 1 << 10;
const ACCESS_FIELD_DURATION = 1 << 11;
const ACCESS_FIELD_ERROR = 1 << 12;
const ACCESS_FIELD_HEADERS = ACCESS_FIELD_REFERER | ACCESS_FIELD_AGENT;
struct AccessLogData {
    peer: const u8[:] = "",
    authority: const u8[:] = "",
    method: const u8[:] = "",
    request_line: const u8[:] = "",
    timestamp: const u8[:] = "",
    status: i64 = 0,
    payload_bytes: i64 = 0,
    duration_us: i64 = -1,
    error: const u8[:] = "",
    headers: const HeaderView[:] = EMPTY_REQUEST_HEADERS,
}
