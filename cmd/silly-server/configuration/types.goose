namespace standalone;

import client from "../../../packages/client";
import silly from "../../..";

import client.request;

const CONFIG_ACTIONS_MAX = 4096;
const CONFIG_EXTENSIONS_MAX = 4096;
const CONFIG_PATHS_MAX = 1024;
const CONFIG_EXTENSION_SCOPE_MAX = 128;
const CONFIG_MATERIALIZED_RULES_MAX = 65536;
const CONFIG_HEADER_REWRITES_MAX = 4096;
const CONFIG_HEADER_REWRITE_BYTES_MAX = 65536;

const UNIX_PATH_STORAGE = 255;
const ACCOUNT_NAME_BYTES_MAX = 255;
const PERMISSION_BITS_MAX = 511;

enum ListenKind {
    Tcp,
    Unix,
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

struct ActionConfig {
    pool: i64 = -1,
    mark: ConfigMark = ConfigMark {
    },
    keepalive_timeout_ms: i64 = silly_client::PROXY_KEEPALIVE_DEFAULT_MS,
    forward_close_connection: bool = false,
    preserve_host: bool = false,
    proxy_protocol: bool = false,
    root_path: u8[..4096] = [],
    directory_policy: silly::DirectoryPolicy = silly::DirectoryPolicy.Reject,
    extension_start: i64 = 0,
    extension_count: i64 = 0,
}

struct Settings {
    has_listener: bool = false,
    listing: silly::DirectoryPolicy = silly::DirectoryPolicy.Reject,
    keepalive_timeout_ms: i64 = silly_client::PROXY_KEEPALIVE_DEFAULT_MS,
    forward_close_connection: bool = false,
    preserve_host: bool = false,
    proxy_protocol: bool = false,
    extensions: silly::StaticExtension[>..] = [],
}
