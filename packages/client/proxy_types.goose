namespace silly_client;

import silly from "../..";

import .backend_pool;
import .expect_policy;
import .header_forwarding;
import .http2_policy;
import .location_rewrite;
import .request;
import .response;
import .types;
import silly;

const EMPTY_PROXY_HEADERS: RequestHeader[0] = [];

enum TunnelPolicy {
    Off,
    On,
}

struct ProxyOptions {
    client: Client,
    target_url: const u8[:] = "",
    pool: BackendPool? = null,
    headers: const RequestHeader[:] = EMPTY_PROXY_HEADERS,
    authorization: ProxyAuthorization = ProxyAuthorization.None,
    authorization_value: const u8[:] = "",
    host: ProxyHost = ProxyHost.Target,
    host_value: const u8[:] = "",
    decoding: ContentDecoding = ContentDecoding.Raw,
    suppress_default_accept: bool = false,
    inspection_bytes_max: i64 = 0,
    poll_interval_ms: i64 = 1,
    pending_bytes_max: i64 = 4096,
    tag: u64 = 0,
    correlation: const u8[:] = "",
    forward_close_connection: bool = false,
    keepalive_timeout_ms: i64 = PROXY_KEEPALIVE_DEFAULT_MS,
    emit_via_header: bool = true,
    emit_x_forwarded_headers: bool = true,
    preserve_x_forwarded_proto: bool = false,
    proxy_protocol: bool = false,
    header_rules: silly::HeaderRewriteProgram = silly::HeaderRewriteProgram {
    },
    location_rewrite: LocationRewriteOptions = LocationRewriteOptions {
    },
    tls: UpstreamTlsOptions = UpstreamTlsOptions {
    },
    http2: UpstreamHttp2Options = UpstreamHttp2Options {
    },
    expect: UpstreamExpect = UpstreamExpect.Inherit,
    expect_timeout_ms: i64 = -1,
    tunnel: TunnelPolicy = TunnelPolicy.Off,
    tunnel_io_timeout_ms: i64 = 30000,
    http3: UpstreamHttp3Options = UpstreamHttp3Options {
    },
}
struct ProxyFailure {
    error: ClientError,
    phase: ClientPhase = ClientPhase.Queue,
    tag: u64 = 0,
}
struct ProxyErrorResponse {
    status: i32 = 502,
    body: u8[..4096] = [],
    content_type: u8[..128] = [],
}
struct ProxyInspection {
    status_code: i32,
    tag: u64 = 0,
    decoded: bool = false,
    buffered: bool = false,
}
struct ProxyTransfer {
    upstream: ClientRequest = ClientRequest {
    },
    method: u8[..32] = [],
    tag: u64 = 0,
    poll_interval_ms: i64 = 1,
    inspection_bytes_max: i64 = 0,
    capture_timing: bool = false,
    capture_proxy_bytes: bool = false,
    capture_proxy_tls: bool = false,
    proxy_timing: silly::ProxyTimingFacts = silly::ProxyTimingFacts {
    },
    proxy_telemetry: silly::AccessProxyTelemetry = silly::AccessProxyTelemetry {
    },
    input_enabled: bool = false,
    input_ended: bool = true,
    upload_finished: bool = true,
    expect_active: bool = false,
    awaiting_continue: bool = false,
    input: u8[..4096] = [],
    input_sent: i64 = 0,
    head: ClientResponse = ClientResponse {
    },
    head_ready: bool = false,
    forward_close_connection: bool = false,
    upstream_close: bool = false,
    published: bool = false,
    inspected: bool = false,
    trailers_done: bool = false,
    failed: bool = false,
    done: bool = false,
    body: u8[..32768] = [],
    body_sent: i64 = 0,
    failure: ProxyFailure = ProxyFailure {
        error: ClientError.None,
        ..
    },
    error_response: ProxyErrorResponse = ProxyErrorResponse {
    },
    location_mode: LocationRewriteMode = LocationRewriteMode.Auto,
    location_host_mode: ProxyHost = ProxyHost.Target,
    location_has_pool: bool = false,
    location_public_scheme_end: i64 = 0,
    location_public_auth_end: i64 = 0,
    location_mount_end: i64 = 0,
    location_incoming_end: i64 = 0,
    upstream_http_version: ClientHttpVersion = ClientHttpVersion.Unknown,
    location_upstream_end: i64 = 0,
    location_bytes: u8[..4096] = [],
}

fn default_proxy_error(failure: ProxyFailure) -> ProxyErrorResponse {
    return ProxyErrorResponse {
        status: if failure.error == ClientError.Timeout {
            504
        } else {
            502
        },
        ..
    };
}

fn default_proxy_inspect(info: ProxyInspection, head: ClientResponse&, body: u8[:]) -> i32 {
    return 0;
}
