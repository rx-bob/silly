namespace standalone;

import client from "../../../packages/client";
import silly from "../../..";

import client.request;
import client.types;

const CONFIG_ACTIONS_MAX = 4096;
const CONFIG_EXTENSIONS_MAX = 4096;
const CONFIG_PATHS_MAX = 1024;
const CONFIG_EXTENSION_SCOPE_MAX = 128;
const CONFIG_MATERIALIZED_RULES_MAX = 65536;
const CONFIG_HEADER_REWRITES_MAX = 4096;
const CONFIG_HEADER_REWRITE_BYTES_MAX = 65536;
const CONFIG_MIME_MAPS_MAX = 256;
const CONFIG_MIME_ENTRIES_PER_MAP_MAX = 512;
const CONFIG_MIME_ENTRIES_TOTAL_MAX = 16384;
const CONFIG_INDEX_LISTS_MAX = 256;
const CONFIG_INDEX_ENTRIES_TOTAL_MAX = 4096;
const FASTCGI_SPAWN_MAX: i64 = 16;

const UNIX_PATH_STORAGE = 255;
const ACCOUNT_NAME_BYTES_MAX = 255;
const PERMISSION_BITS_MAX = 511;

enum ListenKind {
    Tcp,
    Unix,
    Quic,
}

enum ActionKind {
    File,
    Proxy,
    Status,
    Prometheus,
    Redirect,
    FastCgi,
}

enum FastCgiConnectKind {
    Tcp,
    Unix,
}

struct FastCgiEndpointConfig {
    kind: FastCgiConnectKind = FastCgiConnectKind.Tcp,
    host: u8[..255] = [],
    port: i32 = 0,
    unix_path: u8[..103] = [],
    io_timeout_ms: i64 = 30000,
    keepalive_timeout_ms: i64 = 0,
    document_root: u8[..512] = [],
    document_root_explicit: bool = false,
    send_delegated_uri: bool = false,
    send_delegated_uri_explicit: bool = false,
    spawn_index: i64 = -1,
}

struct FastCgiSpawnConfig {
    command: u8[..4096] = [],
    user: u8[..255] = [],
    has_user: bool = false,
}

struct ConfigSource {
    path: u8[..4096] = [],
    parent_path: u8[..4096] = [],
    parent_line: i64 = 0,
}

struct ConfigMark {
    source: i64 = -1,
    line: i64 = 0,
    column: i64 = 0,
    offset: i64 = -1,
}

struct AcmeConfig {
    enabled: bool = false,
    mark: ConfigMark = ConfigMark {
    },
    email: u8[..254] = [],
    state_dir: u8[..4096] = [],
    directory_url: u8[..4096] = [],
    directory_ca_file: u8[..4096] = [],
    loader: u8[..4096] = [],
    challenge_port: i32 = 80,
}

struct TicketSettings {
    enabled: bool = true,
    lifetime_seconds: i64 = 3600,
    store_file: bool = false,
    service_uid: i64 = -1,
    file_path: u8[..4096] = [],
    file_mark: ConfigMark = ConfigMark {
    },
}

struct OcspSettings {
    source: u8[..4096] = [],
    interval_seconds: i64 = 14400,
    max_failures: i64 = 3,
    command: u8[..4096] = [],
    mark: ConfigMark = ConfigMark {
    },
}

struct Http3Settings {
    alt_svc: bool = false,
    alt_svc_explicit: bool = false,
    alt_svc_mark: ConfigMark = ConfigMark {
    },
    max_field_section_size: i64 = 16384,
    max_field_section_size_mark: ConfigMark = ConfigMark {
    },
    max_streams: i64 = 100,
    max_streams_mark: ConfigMark = ConfigMark {
    },
    qpack_encoder_table_capacity: i64 = 4096,
    qpack_encoder_table_capacity_mark: ConfigMark = ConfigMark {
    },
    qpack_decoder_table_capacity: i64 = 4096,
    qpack_decoder_table_capacity_mark: ConfigMark = ConfigMark {
    },
    qpack_blocked_streams: i64 = 16,
    qpack_blocked_streams_mark: ConfigMark = ConfigMark {
    },
    idle_timeout_ms: i64 = 30000,
    idle_timeout_mark: ConfigMark = ConfigMark {
    },
    graceful_shutdown_timeout_ms: i64 = 5000,
    graceful_shutdown_timeout_mark: ConfigMark = ConfigMark {
    },
    retry: bool = false,
    retry_mark: ConfigMark = ConfigMark {
    },
    amp_limit: i64 = 3,
    amp_limit_mark: ConfigMark = ConfigMark {
    },
    handshake_timeout_rtt_multiplier: i64 = 400,
    handshake_timeout_rtt_multiplier_mark: ConfigMark = ConfigMark {
    },
    max_initial_handshake_packets: i64 = 1000,
    max_initial_handshake_packets_mark: ConfigMark = ConfigMark {
    },
    max_concurrent_handshakes: i64 = 64,
    max_concurrent_handshakes_mark: ConfigMark = ConfigMark {
    },
    retry_token_lifetime_ms: i64 = 10000,
    retry_token_lifetime_mark: ConfigMark = ConfigMark {
    },
    allow_early_data: bool = false,
    allow_early_data_mark: ConfigMark = ConfigMark {
    },
    active_migration: bool = true,
    active_migration_mark: ConfigMark = ConfigMark {
    },
    key_update_packets: i64 = 0,
    key_update_packets_mark: ConfigMark = ConfigMark {
    },
    input_window_size: i64 = 262144,
    input_window_size_mark: ConfigMark = ConfigMark {
    },
    max_concurrent_streaming_requests: i64 = 1,
    max_concurrent_streaming_requests_mark: ConfigMark = ConfigMark {
    },
    max_quic_connections: i64 = 128,
    max_quic_connections_mark: ConfigMark = ConfigMark {
    },
    num_quic_threads: i64 = 1,
    num_quic_threads_mark: ConfigMark = ConfigMark {
    },
}

struct HostConfig {
    ocsp: OcspSettings = OcspSettings {
    },
    acme_name: u8[..253] = [],
    tls_chain_path: u8[..4096] = [],
    tls_key_path: u8[..4096] = [],
    mark: ConfigMark = ConfigMark {
    },
    name: u8[..255] = [],
    path_start: i64 = 0,
    path_count: i64 = 0,
    header_start: i64 = 0,
    header_count: i64 = 0,
    proxy_header_start: i64 = 0,
    proxy_header_count: i64 = 0,
    access_log_start: i64 = 0,
    access_log_count: i64 = 0,
    compression: silly::CompressionOptions = silly::CompressionOptions {
    },
    compression_declared: bool = false,
    min_size_declared: bool = false,
    expiry: silly::ExpiryPolicy = silly::ExpiryPolicy {
    },
    expiry_declared: bool = false,
    expiry_mark: ConfigMark = ConfigMark {
    },
    env_start: i64 = 0,
    env_count: i64 = 0,
    error_doc_start: i64 = 0,
    error_doc_count: i64 = 0,
    reproxy_declared: bool = false,
    reproxy_enabled: bool = false,
    reproxy_mark: ConfigMark = ConfigMark {
    },
    acl_start: i64 = 0,
    acl_count: i64 = 0,
    acl_trusted_start: i64 = 0,
    acl_trusted_count: i64 = 0,
    acl_trusted_declared: bool = false,
    acl_trusted_mark: ConfigMark = ConfigMark {
    },
    basic_auth_id: i64 = -1,
    dos_detector_id: i64 = -1,
    throttle_response_id: i64 = -1,
}

struct PathConfig {
    mark: ConfigMark = ConfigMark {
    },
    prefix: u8[..8192] = [],
    action_start: i64 = 0,
    action_count: i64 = 0,
    header_start: i64 = 0,
    header_count: i64 = 0,
    proxy_header_start: i64 = 0,
    proxy_header_count: i64 = 0,
    access_log_start: i64 = 0,
    access_log_count: i64 = 0,
    compression: silly::CompressionOptions = silly::CompressionOptions {
    },
    compression_declared: bool = false,
    min_size_declared: bool = false,
    expiry: silly::ExpiryPolicy = silly::ExpiryPolicy {
    },
    expiry_declared: bool = false,
    expiry_mark: ConfigMark = ConfigMark {
    },
    env_start: i64 = 0,
    env_count: i64 = 0,
    error_doc_start: i64 = 0,
    error_doc_count: i64 = 0,
    reproxy_declared: bool = false,
    reproxy_enabled: bool = false,
    reproxy_mark: ConfigMark = ConfigMark {
    },
    acl_start: i64 = 0,
    acl_count: i64 = 0,
    acl_trusted_start: i64 = 0,
    acl_trusted_count: i64 = 0,
    acl_trusted_declared: bool = false,
    acl_trusted_mark: ConfigMark = ConfigMark {
    },
    basic_auth_id: i64 = -1,
    dos_detector_id: i64 = -1,
    throttle_response_id: i64 = -1,
}

const CONFIG_ERROR_DOCS_MAX: i64 = 2048;
const CONFIG_ERROR_DOC_BYTES_MAX: i64 = 65536;

struct ErrorDocRuleConfig {
    status: i32 = 0,
    url_start: i64 = 0,
    url_bytes: i64 = 0,
    mark: ConfigMark = ConfigMark {
    },
}

const CONFIG_ENV_RULES_MAX: i64 = 2048;
const CONFIG_ENV_BYTES_MAX: i64 = 65536;

struct RequestEnvRuleConfig {
    unset: bool = false,
    name_start: i64 = 0,
    name_bytes: i64 = 0,
    value_start: i64 = 0,
    value_bytes: i64 = 0,
    mark: ConfigMark = ConfigMark {
    },
}

struct AccessLogRuleConfig {
    path_start: i64 = 0,
    path_bytes: i64 = 0,
    format_start: i64 = 0,
    format_bytes: i64 = 0,
    has_format: bool = false,
    escape: silly::AccessLogEscape = silly::AccessLogEscape.Apache,
    mark: ConfigMark = ConfigMark {
    },
}

struct HeaderNameConfig {
    start: i64 = 0,
    bytes: i64 = 0,
}

struct HeaderRewriteConfig {
    operation: silly::HeaderRewrite = silly::HeaderRewrite.Set,
    phase: silly::HeaderRewritePhase = silly::HeaderRewritePhase.Final,
    names_start: i64 = 0,
    names_count: i64 = 0,
    value_start: i64 = 0,
    value_bytes: i64 = 0,
    mark: ConfigMark = ConfigMark {
    },
}

struct BackendMemberConfig {
    start: i64,
    length: i64,
    weight: i64,
}

struct BackendPoolConfig {
    name: u8[..64] = [],
    first: i64 = 0,
    count: i64 = 0,
    least: bool = false,
    anonymous: bool = false,
}

struct TlsCaSpan {
    start: i64 = 0,
    len: i64 = 0,
}

struct CompiledMimeSpan {
    entry_start: i64 = 0,
    entry_count: i64 = 0,
    default_type: u8[..256] = [],
    default_attributes: silly::MimeAttributes = silly::MimeAttributes {
    },
}

struct CompiledIndexSpan {
    entry_start: i64 = 0,
    entry_count: i64 = 0,
}

struct CompiledExtensionSpan {
    entry_start: i64 = 0,
    entry_count: i64 = 0,
    env_rule_start: i64 = 0,
    env_rule_count: i64 = 0,
    env_byte_start: i64 = 0,
    env_byte_count: i64 = 0,
    has_dynamic: bool = false,
    default_index: i64 = -1,
}

struct ActionConfig {
    pool: i64 = -1,
    mark: ConfigMark = ConfigMark {
    },
    keepalive_timeout_ms: i64 = silly_client::PROXY_KEEPALIVE_DEFAULT_MS,
    tunnel: bool = false,
    tunnel_io_timeout_ms: i64 = 30000,
    expect: bool = false,
    forward_close_connection: bool = false,
    preserve_host: bool = false,
    proxy_protocol: bool = false,
    tls_verify: silly_client::UpstreamTlsVerify = silly_client::UpstreamTlsVerify.Verify,
    tls_ca_index: i64 = -1,
    tls_cache_mode: silly_client::UpstreamTlsSessionCacheMode = silly_client::UpstreamTlsSessionCacheMode.Enabled,
    tls_cache_capacity: i64 = silly_client::DEFAULT_UPSTREAM_TLS_CACHE_CAPACITY,
    tls_cache_lifetime: i64 = silly_client::DEFAULT_UPSTREAM_TLS_CACHE_LIFETIME_SECONDS,
    tls_cache_scope: silly_client::UpstreamTlsSessionCacheScope = silly_client::UpstreamTlsSessionCacheScope.Client,
    tls_cache_scope_id: i64 = 0,
    http2_ratio: i64 = 0,
    http2_force_cleartext: bool = false,
    http2_max_concurrent_streams: i64 = 100,
    http3_ratio: i64 = 0,
    http3_ecn: bool = false,
    http3_max_concurrent_streams: i64 = 100,
    root_path: u8[..4096] = [],
    directory_policy: silly::DirectoryPolicy = silly::DirectoryPolicy.Reject,
    extension_start: i64 = 0,
    extension_count: i64 = 0,
    kind: ActionKind = ActionKind.File,
    status_modules: i64 = 0,
    status_duration_stats: bool = false,
    prom_max_hosts: i64 = 32,
    prom_max_routes: i64 = 64,
    mime_map_id: i64 = -1,
    index_list_id: i64 = -1,
    send_compressed: bool = true,
    send_compressed_policy: silly::SidecarPolicy = silly::SidecarPolicy.On,
    redirect_url_start: i64 = -1,
    redirect_url_bytes: i64 = 0,
    redirect_status: i32 = 302,
    redirect_internal: bool = false,
    ext_map_id: i64 = -1,
    fastcgi_endpoint: i64 = -1,
    fastcgi_doc_root_id: i64 = -1,
    fastcgi_send_delegated_uri: bool = false,
    fastcgi_send_delegated_uri_set: bool = false,
}

root struct Settings {
    has_listener: bool = false,
    listing: silly::DirectoryPolicy = silly::DirectoryPolicy.Reject,
    keepalive_timeout_ms: i64 = silly_client::PROXY_KEEPALIVE_DEFAULT_MS,
    tunnel: bool = false,
    tunnel_io_timeout_ms: i64 = 30000,
    expect: bool = false,
    forward_close_connection: bool = false,
    preserve_host: bool = false,
    proxy_protocol: bool = false,
    upstream_tls_verify: silly_client::UpstreamTlsVerify = silly_client::UpstreamTlsVerify.Verify,
    upstream_tls_ca_index: i64 = -1,
    upstream_tls_cache_mode: silly_client::UpstreamTlsSessionCacheMode =
        silly_client::UpstreamTlsSessionCacheMode.Enabled,
    upstream_tls_cache_capacity: i64 = silly_client::DEFAULT_UPSTREAM_TLS_CACHE_CAPACITY,
    upstream_tls_cache_lifetime: i64 =
        silly_client::DEFAULT_UPSTREAM_TLS_CACHE_LIFETIME_SECONDS,
    upstream_tls_cache_scope: silly_client::UpstreamTlsSessionCacheScope =
        silly_client::UpstreamTlsSessionCacheScope.Client,
    upstream_tls_cache_scope_id: i64 = 0,
    http2_ratio: i64 = 0,
    http2_force_cleartext: bool = false,
    http2_max_concurrent_streams: i64 = 100,
    http3_ratio: i64 = 0,
    http3_ecn: bool = false,
    http3_max_concurrent_streams: i64 = 100,
    mime_customized: bool = false,
    mime_map: silly::MimeMap = silly::MimeMap {
    },
    index_customized: bool = false,
    index_list: silly::IndexList = silly::IndexList {
    },
    extensions: silly::StaticExtension[>..] = [],
    send_compressed: bool = true,
    compression: silly::CompressionOptions = silly::CompressionOptions {
    },
    send_compressed_policy: silly::SidecarPolicy = silly::SidecarPolicy.On,
    expiry: silly::ExpiryPolicy = silly::ExpiryPolicy {
    },
    ext_customized: bool = false,
    ext_map: silly::ExtensionHandlerMap = silly::extension_handler_map_empty(),
    fastcgi_timeout_io_ms: i64 = 30000,
    fastcgi_timeout_keepalive_ms: i64 = 0,
    fastcgi_document_root: u8[..512] = [],
    fastcgi_send_delegated_uri: bool = false,
    fastcgi_send_delegated_uri_set: bool = false,
}

const CONFIG_ACL_RULES_MAX: i64 = 1024;
const CONFIG_ACL_PREDICATES_MAX: i64 = 4096;
const CONFIG_ACL_HEADERS_MAX: i64 = 2048;
const CONFIG_ACL_TRUSTED_PROXIES_MAX: i64 = 256;
const CONFIG_ACL_BYTES_MAX: i64 = 131072;

struct AclHeaderConfig {
    name_start: i64 = 0,
    name_bytes: i64 = 0,
    value_start: i64 = 0,
    value_bytes: i64 = 0,
    mark: ConfigMark = ConfigMark {
    },
}

struct AclPredicateConfig {
    kind: silly::AclPredicateKind = silly::AclPredicateKind.Path,
    match_mode: silly::AclStringMatch = silly::AclStringMatch.Exact,
    addr_source: silly::AclAddrSource = silly::AclAddrSource.Forwarded,
    negated: bool = false,
    ignore_case: bool = false,
    name_start: i64 = 0,
    name_bytes: i64 = 0,
    value_start: i64 = 0,
    value_bytes: i64 = 0,
    mark: ConfigMark = ConfigMark {
    },
}

struct AclRuleConfig {
    action: silly::AclAction = silly::AclAction.Allow,
    status: i32 = 0,
    location_start: i64 = 0,
    location_bytes: i64 = 0,
    body_start: i64 = 0,
    body_bytes: i64 = 0,
    header_start: i64 = 0,
    header_count: i64 = 0,
    predicate_start: i64 = 0,
    predicate_count: i64 = 0,
    use_node_id: i64 = -1,
    use_action_id: i64 = -1,
    mark: ConfigMark = ConfigMark {
    },
}
