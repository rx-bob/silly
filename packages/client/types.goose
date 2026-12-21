namespace silly_client;

import quill from "../../vendors/quill";
import silly from "../..";

import .errors;
import .expect_policy;
import .http2_policy;

enum ClientStatus {
    Queued,
    Active,
    Complete,
    Failed
}
enum ClientPhase {
    Queue,
    Connect,
    Response,
    Body,
    Complete,
    Upload
}
const DEFAULT_UPSTREAM_TLS_CACHE_CAPACITY: i64 = 4096;
const DEFAULT_UPSTREAM_TLS_CACHE_LIFETIME_SECONDS: i64 = 86400;
const MAX_UPSTREAM_TLS_CACHE_CAPACITY: i64 = 1048576;
const MAX_UPSTREAM_TLS_CACHE_LIFETIME_SECONDS: i64 = 315360000;
const CLIENT_CA_FILE_BYTES_MAX: i64 = 4096;

enum UpstreamTlsVerify {
    Inherit,
    Verify,
    Skip,
}
enum UpstreamTlsSessionCacheMode {
    Inherit,
    Enabled,
    Disabled,
}
enum UpstreamTlsSessionCacheScope {
    Default,
    Client,
    Listener,
    Host,
    Path,
}
struct UpstreamTlsSessionCache {
    mode: UpstreamTlsSessionCacheMode = UpstreamTlsSessionCacheMode.Inherit,
    capacity: i64 = 0,
    lifetime_seconds: i64 = 0,
    scope: UpstreamTlsSessionCacheScope = UpstreamTlsSessionCacheScope.Default,
    scope_id: i64 = 0,
}
struct UpstreamTlsOptions {
    verify_peer: UpstreamTlsVerify = UpstreamTlsVerify.Inherit,
    ca_file: const u8[:] = "",
    session_cache: UpstreamTlsSessionCache = UpstreamTlsSessionCache {
    },
}
struct UpstreamTlsStats {
    cache_lookups: i64 = 0,
    cache_hits: i64 = 0,
    cache_misses: i64 = 0,
    cache_evictions: i64 = 0,
    cache_expiries: i64 = 0,
    entries_live: i64 = 0,
}
struct UpstreamTlsStatsResult {
    ok: bool,
    stats: UpstreamTlsStats = UpstreamTlsStats {
    },
    error: ClientError = ClientError.None,
}
struct ResolvedUpstreamTls {
    verify_peer: UpstreamTlsVerify = UpstreamTlsVerify.Verify,
    ca_file: const u8[:] = "",
    cache_mode: UpstreamTlsSessionCacheMode = UpstreamTlsSessionCacheMode.Enabled,
    cache_capacity: i64 = DEFAULT_UPSTREAM_TLS_CACHE_CAPACITY,
    cache_lifetime_seconds: i64 = DEFAULT_UPSTREAM_TLS_CACHE_LIFETIME_SECONDS,
    cache_scope: UpstreamTlsSessionCacheScope = UpstreamTlsSessionCacheScope.Default,
    cache_scope_id: i64 = 0,
}
struct UpstreamTlsResolveResult {
    ok: bool,
    policy: ResolvedUpstreamTls = ResolvedUpstreamTls {
    },
    error: ClientError = ClientError.None,
}
struct ClientOptions {
    logger: const quill::Logger? = null,
    concurrency_max: i64 = 4,
    queue_max: i64 = 16,
    response_header_bytes_max: i64 = 16384,
    response_body_bytes_max: i64 = 64 * 1024 * 1024,
    queue_timeout_ms: i64 = 30000,
    connect_timeout_ms: i64 = 10000,
    first_byte_timeout_ms: i64 = 30000,
    idle_timeout_ms: i64 = 30000,
    total_timeout_ms: i64 = 0,
    poll_timeout_ms: i64 = 100,
    ca_file: const u8[:] = "",
    request_header_bytes_max: i64 = 16384,
    request_body_bytes_max: i64 = 64 * 1024 * 1024,
    tls: UpstreamTlsOptions = UpstreamTlsOptions {
    },
    http2: UpstreamHttp2Options = UpstreamHttp2Options {
    },
    expect: UpstreamExpect = UpstreamExpect.Off,
    expect_timeout_ms: i64 = DEFAULT_EXPECT_TIMEOUT_MS,
    http3: UpstreamHttp3Options = UpstreamHttp3Options {
    },
}
const CLIENT_CAPTURE_PROXY_BYTES: i64 = 16;
const CLIENT_CAPTURE_PROXY_TLS: i64 = 32;

struct ClientProxyTelemetry {
    ok: bool = false,
    capture_bytes: bool = false,
    capture_tls: bool = false,
    req_header_bytes: i64 = 0,
    req_body_bytes: i64 = 0,
    resp_header_bytes: i64 = 0,
    resp_body_bytes: i64 = 0,
    tls_session_reused: bool = false,
    tls_protocol: const u8[:] = "",
    tls_cipher: const u8[:] = "",
    tls_cipher_bits: i64 = 0,
}
struct Client {
    epoch: i64 = 0,
    logger: quill::Logger = default<quill::Logger>(),
    has_logger: bool = false,
    proxy_owned: bool = false,
    expect_default: UpstreamExpect = UpstreamExpect.Off,
}
struct ClientRequest {
    pool_owned: bool = false,
    epoch: i64 = 0,
    token: i64 = 0,
    redirect_hops: i64 = 0,
    logger: quill::Logger = default<quill::Logger>(),
    has_logger: bool = false,
    proxy_owned: bool = false,
}
struct ClientStartResult {
    ok: bool,
    client: Client = Client {
    },
    error: ClientError = ClientError.None,
}
struct ClientSubmitResult {
    ok: bool,
    request: ClientRequest = ClientRequest {
    },
    error: ClientError = ClientError.None,
}
struct ClientOperation {
    ok: bool,
    error: ClientError = ClientError.None
}
struct ClientReadResult {
    ok: bool,
    count: i64 = 0,
    error: ClientError = ClientError.None,
}
struct ClientFinishResult {
    complete: bool,
    error: ClientError = ClientError.None
}
struct ClientSnapshot {
    ok: bool,
    status: ClientStatus = ClientStatus.Queued,
    error: ClientError = ClientError.None,
    phase: ClientPhase = ClientPhase.Queue,
    native_code: i64 = 0,
    status_code: i32 = 0,
    pending_bytes: i64 = 0,
    received_bytes: i64 = 0,
    new_connections: i64 = 0,
    pauses: i64 = 0,
    informational_pending: i64 = 0,
    http_version: ClientHttpVersion = ClientHttpVersion.Unknown,
    expect_state: ExpectUploadState = ExpectUploadState.None,
    proxy_timing: silly::ProxyTimingFacts = silly::ProxyTimingFacts {
    },
}

fn valid_tls_ca_file(ca_file: const u8[:]) -> bool {
    if ca_file.len > CLIENT_CA_FILE_BYTES_MAX {
        return false;
    }
    for byte in ca_file {
        if byte == 0 {
            return false;
        }
    }
    return true;
}

fn resolve_client_tls_options(options: ClientOptions) -> UpstreamTlsResolveResult {
    if !valid_tls_ca_file(options.ca_file) || !valid_tls_ca_file(options.tls.ca_file) {
        return UpstreamTlsResolveResult {
            ok: false,
            error: ClientError.Invalid,
            ..
        };
    }
    if options.ca_file.len > 0 && options.tls.ca_file.len > 0 && options.ca_file != options.tls.ca_file {
        return UpstreamTlsResolveResult {
            ok: false,
            error: ClientError.Invalid,
            ..
        };
    }
    let resolved_ca = if options.tls.ca_file.len > 0 {
        options.tls.ca_file
    } else {
        options.ca_file
    };
    let resolved = resolve_override_tls_options(UpstreamTlsOptions {
        verify_peer: if options.tls.verify_peer == UpstreamTlsVerify.Skip {
            UpstreamTlsVerify.Skip
        } else {
            UpstreamTlsVerify.Verify
        },
        ca_file: resolved_ca,
        session_cache: UpstreamTlsSessionCache {
            mode: if options.tls.session_cache.mode == UpstreamTlsSessionCacheMode.Disabled {
                UpstreamTlsSessionCacheMode.Disabled
            } else {
                UpstreamTlsSessionCacheMode.Enabled
            },
            capacity: if options.tls.session_cache.mode == UpstreamTlsSessionCacheMode.Inherit {
                DEFAULT_UPSTREAM_TLS_CACHE_CAPACITY
            } else {
                options.tls.session_cache.capacity
            },
            lifetime_seconds: if options.tls.session_cache.mode == UpstreamTlsSessionCacheMode.Inherit {
                DEFAULT_UPSTREAM_TLS_CACHE_LIFETIME_SECONDS
            } else {
                options.tls.session_cache.lifetime_seconds
            },
            scope: options.tls.session_cache.scope,
            scope_id: options.tls.session_cache.scope_id,
        },
    });
    return resolved;
}

fn resolve_override_tls_options(tls: UpstreamTlsOptions) -> UpstreamTlsResolveResult {
    if !valid_tls_ca_file(tls.ca_file) || tls.session_cache.scope_id < 0 {
        return UpstreamTlsResolveResult {
            ok: false,
            error: ClientError.Invalid,
            ..
        };
    }
    var capacity = 0;
    var lifetime = 0;
    if tls.session_cache.mode == UpstreamTlsSessionCacheMode.Enabled {
        if tls.session_cache.capacity < 1 || tls.session_cache.capacity > MAX_UPSTREAM_TLS_CACHE_CAPACITY
            || tls.session_cache.lifetime_seconds < 1
            || tls.session_cache.lifetime_seconds > MAX_UPSTREAM_TLS_CACHE_LIFETIME_SECONDS {
                return UpstreamTlsResolveResult {
                    ok: false,
                    error: ClientError.Invalid,
                    ..
                };
        }
        capacity = tls.session_cache.capacity;
        lifetime = tls.session_cache.lifetime_seconds;
    }
    return UpstreamTlsResolveResult {
        ok: true,
        policy: ResolvedUpstreamTls {
            verify_peer: tls.verify_peer,
            ca_file: tls.ca_file,
            cache_mode: tls.session_cache.mode,
            cache_capacity: capacity,
            cache_lifetime_seconds: lifetime,
            cache_scope: tls.session_cache.scope,
            cache_scope_id: tls.session_cache.scope_id,
        },
        error: ClientError.None,
    };
}

fn upstream_tls_verify_code(verify: UpstreamTlsVerify) -> i64 {
    return match verify {
        Inherit => -1,
        Verify => 1,
        Skip => 0,
    };
}

fn upstream_tls_cache_mode_code(mode: UpstreamTlsSessionCacheMode) -> i64 {
    return match mode {
        Inherit => -1,
        Enabled => 1,
        Disabled => 0,
    };
}

fn upstream_tls_scope_code(scope: UpstreamTlsSessionCacheScope) -> i64 {
    return match scope {
        Default => 0,
        Client => 1,
        Listener => 2,
        Host => 3,
        Path => 4,
    };
}

fn pack_upstream_tls_fields(policy: ResolvedUpstreamTls) -> i64[6] {
    return [
        upstream_tls_verify_code(policy.verify_peer),
        upstream_tls_cache_mode_code(policy.cache_mode),
        policy.cache_capacity,
        policy.cache_lifetime_seconds,
        upstream_tls_scope_code(policy.cache_scope),
        policy.cache_scope_id,
    ];
}
