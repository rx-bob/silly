namespace silly;

import src.observability.access_log.telemetry;
import src.policy.request_env.request_env_types;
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
    path_scope_id: i64,
    path_start: i64,
    path_bytes: i64,
    format_start: i64,
    format_bytes: i64,
    format_id: i64 = -1,
    escape: AccessLogEscape = AccessLogEscape.Apache,
}
struct AccessLogPathScope {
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
    path_selections: const AccessLogSelection[:] = EMPTY_ACCESS_LOG_SELECTIONS,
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
    RespHeader,
    OrigRespHeader,
    TimeFormat,
    EnvVar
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
    Error,
    LocalAddr,
    Protocol,
    UrlPath,
    ServerName,
    Port,
    LocalPort,
    RemotePort,
    Query,
    OrigStatus,
    ConnectionId,
    RequestId,
    Http1RequestIndex,
    RequestHeaderBytes,
    RequestHeaderCount,
    RequestHeaderTextBytes,
    RequestBodyBytes,
    ResponseHeaderBytes,
    ResponseHeaderCount,
    ResponseHeaderTextBytes,
    ConnectTime,
    RequestHeaderTime,
    RequestBodyTime,
    RequestTotalTime,
    ProcessTime,
    ResponseTime,
    TotalTime,
    CcName,
    DeliveryRate,
    SslBackend,
    SslProtocolVersion,
    SslCipher,
    SslCipherBits,
    SslSessionReused,
    SslSessionId,
    SslServerName,
    SslNegotiatedProtocol,
    SslEchConfigId,
    SslEchKem,
    SslEchCipher,
    SslEchCipherBits,
    Http2StreamId,
    Http2PriorityReceived,
    Http2PriorityReceivedExclusive,
    Http2PriorityReceivedParent,
    Http2PriorityReceivedWeight,
    Http2PriorityActual,
    Http2PriorityActualParent,
    Http2PriorityActualWeight,
    ExtensiblePriorities,
    Http3StreamId,
    Http3QpackBlocked,
    Http3QuicVersion,
    Http3QuicStats,
    Http3RequestStreamBytes,
    Http3ResponseStreamBytes,
    ProxyIdleTime,
    ProxyConnectTime,
    ProxyRequestTime,
    ProxyProcessTime,
    ProxyResponseTime,
    ProxyTotalTime,
    ProxyRequestBytes,
    ProxyRequestBytesHeader,
    ProxyRequestBytesBody,
    ProxyResponseBytes,
    ProxyResponseBytesHeader,
    ProxyResponseBytesBody,
    ProxySslBackend,
    ProxySslProtocolVersion,
    ProxySslCipher,
    ProxySslCipherBits,
    ProxySslSessionReused,
    ProxySslSessionId,
    ProxyProtocol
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
const ACCESS_CAP_LOCAL_ADDR: i64 = 1 << 13;
const ACCESS_CAP_PORTS: i64 = 1 << 14;
const ACCESS_CAP_HOST_NAME: i64 = 1 << 15;
const ACCESS_CAP_PROTOCOL: i64 = 1 << 16;
const ACCESS_CAP_URI_PARTS: i64 = 1 << 17;
const ACCESS_CAP_TIME_FMT: i64 = 1 << 18;
const ACCESS_CAP_RESP_HEADERS: i64 = 1 << 19;
const ACCESS_CAP_ORIG_RESP: i64 = 1 << 20;
const ACCESS_CAP_ENV_VARS: i64 = 1 << 21;
const ACCESS_CAP_REQ_IDS: i64 = 1 << 22;
const ACCESS_CAP_HDR_BYTES: i64 = 1 << 23;
const ACCESS_CAP_TIMING: i64 = 1 << 24;
const ACCESS_CAP_TCP_INFO: i64 = 1 << 25;
const ACCESS_CAP_TLS: i64 = 1 << 26;
const ACCESS_CAP_TLS_ECH: i64 = 1 << 27;
const ACCESS_CAP_H2_PRIORITY: i64 = 1 << 28;
const ACCESS_CAP_EXT_PRIORITY: i64 = 1 << 29;
const ACCESS_CAP_QUIC: i64 = 1 << 30;
const ACCESS_CAP_PROXY_TIMING: i64 = 1 << 31;
const ACCESS_CAP_PROXY_BYTES: i64 = 1 << 32;
const ACCESS_CAP_PROXY_TLS: i64 = 1 << 33;
const ACCESS_CAP_PROXY_PROTOCOL: i64 = 1 << 34;
const ACCESS_CAP_PROXY_ANY: i64 =
    ACCESS_CAP_PROXY_TIMING | ACCESS_CAP_PROXY_BYTES | ACCESS_CAP_PROXY_TLS | ACCESS_CAP_PROXY_PROTOCOL;
const ACCESS_CAP_ANY_TELEMETRY: i64 =
    ACCESS_CAP_LOCAL_ADDR | ACCESS_CAP_PORTS | ACCESS_CAP_HOST_NAME |
    ACCESS_CAP_PROTOCOL | ACCESS_CAP_URI_PARTS | ACCESS_CAP_TIME_FMT |
    ACCESS_CAP_RESP_HEADERS | ACCESS_CAP_ORIG_RESP | ACCESS_CAP_ENV_VARS |
    ACCESS_CAP_REQ_IDS | ACCESS_CAP_HDR_BYTES | ACCESS_CAP_TIMING |
    ACCESS_CAP_TCP_INFO | ACCESS_CAP_TLS | ACCESS_CAP_TLS_ECH |
    ACCESS_CAP_H2_PRIORITY | ACCESS_CAP_EXT_PRIORITY | ACCESS_CAP_QUIC |
    ACCESS_CAP_PROXY_ANY;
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
    telemetry: const AccessTelemetry? = null,
    request_env: RequestEnvView = RequestEnvView {
    },
}
