namespace standalone;

import quill from "../../vendors/quill";
import silly from "../..";

import os;

import configuration.dos_detector.types;
import configuration.error_doc.types;
import configuration.request_env.types;
import configuration.scopes;
import configuration.throttle_response.types;
import configuration.types;
import directives;
import yaml.reader;

let CONFIG_BYTES_MAX = 65536;
let CONFIG_PATH_BYTES_MAX = 4096;
let ADDRESS_BYTES_MAX = 255;
let HOST_BYTES_MAX = 255;
let SERVER_NAME_BYTES_MAX = 255;

root struct Config {
    backend_pools: BackendPoolConfig[>..] = [],
    backend_members: BackendMemberConfig[>..] = [],
    backend_bytes: u8[>..] = [],
    backend_name_bytes: i64 = 0,
    proxy_actions: i64 = 0,
    acme: AcmeConfig = AcmeConfig {
    },
    listen_kind: ListenKind = ListenKind.Tcp,
    unix_path: u8[..UNIX_PATH_STORAGE] = [],
    unix_owner: u8[..ACCOUNT_NAME_BYTES_MAX] = [],
    unix_group: u8[..ACCOUNT_NAME_BYTES_MAX] = [],
    unix_permission: i32 = -1,
    unix_path_mark: ConfigMark = ConfigMark {
    },
    unix_owner_mark: ConfigMark = ConfigMark {
    },
    unix_group_mark: ConfigMark = ConfigMark {
    },
    unix_permission_mark: ConfigMark = ConfigMark {
    },
    address: u8[..ADDRESS_BYTES_MAX] = [],
    port: i32 = 0,
    max_connections: i64 = default_connections_max(),
    max_connections_mark: ConfigMark = ConfigMark {
    },
    has_listener: bool = false,
    has_address: bool = false,
    listen_mark: ConfigMark = ConfigMark {
    },
    sources: ConfigSource[>..] = [],
    hosts: HostConfig[>..] = [],
    paths: PathConfig[>..] = [],
    actions: ActionConfig[>..] = [],
    header_rewrites: HeaderRewriteConfig[>..] = [],
    proxy_header_rewrites: HeaderRewriteConfig[>..] = [],
    header_names: HeaderNameConfig[>..] = [],
    header_bytes: u8[>..] = [],
    global_header_start: i64 = 0,
    global_header_count: i64 = 0,
    global_proxy_header_start: i64 = 0,
    global_proxy_header_count: i64 = 0,
    access_logs: AccessLogRuleConfig[>..] = [],
    access_log_bytes: u8[>..] = [],
    global_access_log_start: i64 = 0,
    global_access_log_count: i64 = 0,
    extensions: silly::StaticExtension[>..] = [],
    materialized_rules: i64 = 0,
    tls_enabled: bool = false,
    proxy_protocol: bool = false,
    tickets: TicketSettings = TicketSettings {
    },
    ocsp_updaters: i64 = 10,
    ocsp: OcspSettings = OcspSettings {
    },
    http3: Http3Settings = Http3Settings {
    },
    quic_enabled: bool = false,
    quic_address: u8[..ADDRESS_BYTES_MAX] = [],
    quic_port: i32 = 0,
    quic_tls_chain_path: u8[..CONFIG_PATH_BYTES_MAX] = [],
    quic_tls_key_path: u8[..CONFIG_PATH_BYTES_MAX] = [],
    quic_mark: ConfigMark = ConfigMark {
    },
    max_tickets: i64 = 4,
    tls_mark: ConfigMark = ConfigMark {
    },
    tls_chain_path: u8[..CONFIG_PATH_BYTES_MAX] = [],
    tls_key_path: u8[..CONFIG_PATH_BYTES_MAX] = [],
    error_log: u8[..CONFIG_PATH_BYTES_MAX] = [],
    pid_path: u8[..CONFIG_PATH_BYTES_MAX] = [],
    pid_mark: ConfigMark = ConfigMark {
    },
    crash_path: u8[..CONFIG_PATH_BYTES_MAX] = [],
    crash_mark: ConfigMark = ConfigMark {
    },
    crash_wait: bool = false,
    crash_wait_mark: ConfigMark = ConfigMark {
    },
    user_name: u8[..ACCOUNT_NAME_BYTES_MAX] = [],
    user_mark: ConfigMark = ConfigMark {
    },
    capabilities_explicit: bool = false,
    retain_bind_service: bool = false,
    capabilities_mark: ConfigMark = ConfigMark {
    },
    response_name: u8[..SERVER_NAME_BYTES_MAX] = [],
    response_name_explicit: bool = false,
    response_name_mark: ConfigMark = ConfigMark {
    },
    response_name_mode: silly::ServerNameMode = silly::ServerNameMode.On,
    response_name_mode_mark: ConfigMark = ConfigMark {
    },
    emit_missing_proxy_date: bool = true,
    emit_missing_proxy_date_mark: ConfigMark = ConfigMark {
    },
    emit_via_header: bool = true,
    emit_x_forwarded_headers: bool = true,
    preserve_x_forwarded_proto: bool = false,
    upstream_tls_ca_bytes: u8[>..] = [],
    upstream_tls_ca_spans: TlsCaSpan[>..] = [],
    next_tls_cache_scope_id: i64 = 1,
    duration_stats: bool = false,
    status_actions: i64 = 0,
    mime_maps: CompiledMimeSpan[>..] = [],
    mime_entries: silly::MimeEntry[>..] = [],
    index_lists: CompiledIndexSpan[>..] = [],
    index_entries: silly::IndexEntry[>..] = [],
    compression: silly::CompressionOptions = silly::CompressionOptions {
    },
    compression_declared: bool = false,
    min_size_declared: bool = false,
    expiry: silly::ExpiryPolicy = silly::ExpiryPolicy {
    },
    expiry_declared: bool = false,
    expiry_mark: ConfigMark = ConfigMark {
    },
    env_rules: RequestEnvRuleConfig[>..] = [],
    env_bytes: u8[>..] = [],
    global_env_start: i64 = 0,
    global_env_count: i64 = 0,
    max_reprocesses: i64 = silly::DEFAULT_MAX_REPROCESSES,
    max_reprocesses_mark: ConfigMark = ConfigMark {
    },
    redirect_actions: i64 = 0,
    redirect_urls: u8[>..] = [],
    error_docs: ErrorDocRuleConfig[>..] = [],
    error_doc_bytes: u8[>..] = [],
    global_error_doc_start: i64 = 0,
    global_error_doc_count: i64 = 0,
    max_delegations: i64 = silly::DEFAULT_MAX_DELEGATIONS,
    max_delegations_mark: ConfigMark = ConfigMark {
    },
    reproxy_declared: bool = false,
    reproxy_enabled: bool = false,
    reproxy_mark: ConfigMark = ConfigMark {
    },
    ext_maps: CompiledExtensionSpan[>..] = [],
    ext_entries: silly::ExtensionHandlerEntry[>..] = [],
    ext_env_rules: silly::ExtensionEnvRule[>..] = [],
    ext_env_bytes: u8[>..] = [],
    fastcgi_endpoints: FastCgiEndpointConfig[>..] = [],
    fastcgi_timeout_io_ms: i64 = 30000,
    fastcgi_timeout_keepalive_ms: i64 = 0,
    fastcgi_timeout_io_mark: ConfigMark = ConfigMark {
    },
    fastcgi_timeout_keepalive_mark: ConfigMark = ConfigMark {
    },
    fastcgi_spawns: FastCgiSpawnConfig[>..] = [],
    fastcgi_doc_roots: u8[..512][>..] = [],
    acl_rules: AclRuleConfig[>..] = [],
    acl_predicates: AclPredicateConfig[>..] = [],
    acl_headers: AclHeaderConfig[>..] = [],
    acl_trusted_proxies: AclTrustedProxyConfig[>..] = [],
    acl_bytes: u8[>..] = [],
    global_acl_start: i64 = 0,
    acl_use_depth: i64 = 0,
    global_acl_count: i64 = 0,
    global_acl_trusted_start: i64 = 0,
    global_acl_trusted_count: i64 = 0,
    global_acl_trusted_declared: bool = false,
    global_acl_trusted_mark: ConfigMark = ConfigMark {
    },
    basic_auth_configs: BasicAuthRuleConfig[>..] = [],
    basic_auth_bytes: u8[>..] = [],
    global_basic_auth_id: i64 = -1,
    dos_detector_configs: DosDetectorRuleConfig[>..] = [],
    dos_detector_headers: DosHeaderConfig[>..] = [],
    dos_detector_bytes: u8[>..] = [],
    global_dos_detector_id: i64 = -1,
    throttle_response_configs: ThrottleResponseRuleConfig[>..] = [],
    global_throttle_response_id: i64 = -1,
    name_resolution_threads: i64 = silly::RESOLVER_THREADS_DEFAULT,
    name_resolution_threads_mark: ConfigMark = ConfigMark {
    },
    connect_actions: i64 = 0,
    connect_rules: silly::ConnectAclRule[>..] = [],
}

const CONFIG_BASIC_AUTH_RULES_MAX: i64 = 1024;
const CONFIG_BASIC_AUTH_BYTES_MAX: i64 = 4194304;

struct BasicAuthRuleConfig {
    off: bool = false,
    realm_start: i64 = 0,
    realm_bytes: i64 = 0,
    file_bytes_start: i64 = 0,
    file_bytes_len: i64 = 0,
    mark: ConfigMark = ConfigMark {
    },
}

struct ConfigResult {
    ok: bool = false,
    error: const u8[:] = "",
    offset: i64 = -1,
    source: u8[..CONFIG_PATH_BYTES_MAX] = [],
    line: i64 = 0,
    column: i64 = 0,
    parent_source: u8[..4096] = [],
    parent_line: i64 = 0,
}

fn config_error(message: const u8[:], offset: i64 = -1) -> ConfigResult {
    return ConfigResult {
        error: message,
        offset: offset,
    };
}

fn default_connections_max() -> i64 {
    let options = silly::ServerOptions {
    };
    return options.connections_max;
}

fn read_max_connections(doc: YamlDocument&, id: i64) -> i64 {
    let number = read_bounded_decimal(doc, id, silly_transport::POLL_MAX - 2);
    if number < 0 {
        return 0;
    }
    return number;
}

fn read_bounded_decimal(doc: YamlDocument&, id: i64, upper: i64) -> i64 {
    if !is_scalar(doc, id) || (doc.sources[doc.nodes[id].source].json_flow && doc.nodes[id].quoted) {
        return -1;
    }
    let bytes = yaml_text(doc, id);
    if bytes.len == 0 {
        return -1;
    }
    var value: i64 = 0;
    for byte in bytes {
        if byte < '0' || byte > '9' {
            return -1;
        }
        let digit = (byte - '0') as i64;
        if digit > upper || value > (upper - digit) / 10 {
            return -1;
        }
        value = value * 10 + digit;
    }
    return value;
}

fn contains_nul(bytes: u8[:]) -> bool {
    for byte in bytes {
        if byte == 0 {
            return true;
        }
    }
    return false;
}

fn copy_bounded<Buffer>(output: Buffer&, input: const u8[:], maximum: i64) -> bool {
    if input.len == 0 || input.len > maximum || contains_nul(input) {
        return false;
    }
    output.clear();
    output.append(input);
    return true;
}

fn config_dir(path: const u8[:]) -> const u8[:] {
    var slash: i64 = -1;
    for index in path.len {
        if path[index] == '/' {
            slash = index;
        }
    }
    return if slash < 0 {
        ""
    } else {
        path[..slash + 1]
    };
}

fn resolve_config_path<Buffer>(output: Buffer&, base: const u8[:], path: const u8[:]) -> bool {
    if path.len == 0 || contains_nul(path) || path.len > CONFIG_PATH_BYTES_MAX {
        return false;
    }
    output.clear();
    if path[0] != '/' {
        if base.len > CONFIG_PATH_BYTES_MAX - path.len {
            return false;
        }
        output.append(base);
    }
    if path.len > CONFIG_PATH_BYTES_MAX - output.len {
        return false;
    }
    output.append(path);
    return true;
}

fn load_config(path: const u8[:], config: Config&) -> ConfigResult {
    clear_config(config);
    if path.len == 0 || path.len > CONFIG_PATH_BYTES_MAX || contains_nul(path) {
        return config_error("configuration path is empty, too long, or contains NUL");
    }
    var bytes: u8[>..] = [];
    let count = read_file(path, 0, CONFIG_BYTES_MAX + 1, bytes);
    if count < 0 {
        return config_error("cannot read configuration file");
    }
    if count > CONFIG_BYTES_MAX {
        return config_error("configuration exceeds the 65536 byte limit");
    }
    return parse_config(path, bytes, config);
}

struct AclTrustedProxyConfig {
    cidr_start: i64 = 0,
    cidr_bytes: i64 = 0,
    mark: ConfigMark = ConfigMark {
    },
}

fn parse_config(path: const u8[:], input: const u8[:], config: Config&) -> ConfigResult {
    clear_config(config);
    var document = YamlDocument {
    };
    if !read_yaml(document, path, input) {
        return ConfigResult {
            error: document.error,
            offset: document.error_offset,
            source: document.error_path,
            line: document.error_line,
            column: document.error_column,
            parent_source: document.error_parent_path,
            parent_line: document.error_parent_line,
        };
    }
    return compile_config(document, config);
}
