namespace standalone;

import client from "../../../packages/client";
import silly from "../../..";

import std;

import client.types;
import config;
import configuration.members;
import configuration.types;
import directives;
import yaml.reader;

const UPSTREAM_TLS_CA_ARENA_MAX = 65536;

fn intern_upstream_tls_cafile(config: Config&, path: u8[:]) -> i64 {
    for index in config.upstream_tls_ca_spans.len {
        let span = config.upstream_tls_ca_spans[index];
        if config.upstream_tls_ca_bytes[span.start..span.start + span.len] == path {
            return index;
        }
    }
    if config.upstream_tls_ca_bytes.len + path.len > UPSTREAM_TLS_CA_ARENA_MAX {
        return -1;
    }
    let start = config.upstream_tls_ca_bytes.len;
    config.upstream_tls_ca_bytes.append(path);
    config.upstream_tls_ca_spans.push(TlsCaSpan {
        start: start,
        len: path.len,
    });
    return config.upstream_tls_ca_spans.len - 1;
}

fn read_upstream_tls_cafile(doc: YamlDocument&, id: i64, settings: Settings&, config: Config&,
    result: ConfigResult&) -> bool {
        let ca_node = member(doc, id, "proxy.ssl.cafile");
        if ca_node < 0 {
            return true;
        }
        if !is_scalar(doc, ca_node) {
            return compile_error(result, doc, ca_node, "proxy.ssl.cafile requires a file path");
        }
        let path = yaml_text(doc, ca_node);
        if path.len == 0 || path.len > silly_client::CLIENT_CA_FILE_BYTES_MAX
            || !silly_client::valid_tls_ca_file(path) {
                return compile_error(result, doc, ca_node, "proxy.ssl.cafile requires a valid non-empty file path");
        }
        var probe: u8[>..] = [];
        if read_file(path, 0, 1, probe) < 0 {
            return compile_error(result, doc, ca_node, "proxy.ssl.cafile is missing or unreadable");
        }
        let ca_index = intern_upstream_tls_cafile(config, path);
        if ca_index < 0 {
            return compile_error(result, doc, ca_node, "proxy.ssl.cafile storage limit exceeded");
        }
        settings.upstream_tls_ca_index = ca_index;
        return true;
    }

fn scope_to_tls_cache_scope(scope: DirectiveScope) -> silly_client::UpstreamTlsSessionCacheScope {
    return match scope {
        Global => silly_client::UpstreamTlsSessionCacheScope.Client,
        Host => silly_client::UpstreamTlsSessionCacheScope.Host,
        Path => silly_client::UpstreamTlsSessionCacheScope.Path,
        _ => silly_client::UpstreamTlsSessionCacheScope.Default,
    };
}

fn read_upstream_tls_session_cache(doc: YamlDocument&, id: i64, scope: DirectiveScope,
    settings: Settings&, config: Config&, result: ConfigResult&) -> bool {
        let node = member(doc, id, "proxy.ssl.session-cache");
        if node < 0 {
            return true;
        }
        if is_scalar(doc, node) {
            let value = yaml_text(doc, node);
            if value == "ON" {
                settings.upstream_tls_cache_mode = silly_client::UpstreamTlsSessionCacheMode.Enabled;
                settings.upstream_tls_cache_capacity = silly_client::DEFAULT_UPSTREAM_TLS_CACHE_CAPACITY;
                settings.upstream_tls_cache_lifetime =
                    silly_client::DEFAULT_UPSTREAM_TLS_CACHE_LIFETIME_SECONDS;
            } else if value == "OFF" {
                settings.upstream_tls_cache_mode = silly_client::UpstreamTlsSessionCacheMode.Disabled;
                settings.upstream_tls_cache_capacity = 0;
                settings.upstream_tls_cache_lifetime = 0;
            } else {
                return compile_error(result, doc, node,
                    "proxy.ssl.session-cache requires ON, OFF, or a { lifetime, capacity } mapping");
            }
        } else if is_mapping(doc, node) {
            if !allowed_members(doc, node, ["lifetime", "capacity"]) {
                return compile_error(result, doc, node,
                    "proxy.ssl.session-cache mapping allows only lifetime and capacity");
            }
            let life_node = member(doc, node, "lifetime");
            let cap_node = member(doc, node, "capacity");
            if life_node < 0 || cap_node < 0 {
                return compile_error(result, doc, node,
                    "proxy.ssl.session-cache mapping requires both lifetime and capacity");
            }
            let life = read_bounded_decimal(doc, life_node,
                silly_client::MAX_UPSTREAM_TLS_CACHE_LIFETIME_SECONDS);
            let cap = read_bounded_decimal(doc, cap_node,
                silly_client::MAX_UPSTREAM_TLS_CACHE_CAPACITY);
            if life < 1 || cap < 1 {
                return compile_error(result, doc, node,
                    "proxy.ssl.session-cache lifetime and capacity must be positive integers");
            }
            settings.upstream_tls_cache_mode = silly_client::UpstreamTlsSessionCacheMode.Enabled;
            settings.upstream_tls_cache_capacity = cap;
            settings.upstream_tls_cache_lifetime = life;
        } else {
            return compile_error(result, doc, node,
                "proxy.ssl.session-cache requires ON, OFF, or a { lifetime, capacity } mapping");
        }
        settings.upstream_tls_cache_scope = scope_to_tls_cache_scope(scope);
        settings.upstream_tls_cache_scope_id = config.next_tls_cache_scope_id;
        config.next_tls_cache_scope_id += 1;
        return true;
    }

fn read_upstream_tls_policy(doc: YamlDocument&, id: i64, scope: DirectiveScope,
    settings: Settings&, config: Config&, result: ConfigResult&) -> bool {
        var verify_on = settings.upstream_tls_verify == silly_client::UpstreamTlsVerify.Verify;
        if !read_on_off_flag(doc, id, "proxy.ssl.verify-peer",
            "proxy.ssl.verify-peer requires ON or OFF", result, verify_on) {
                return false;
            }
        settings.upstream_tls_verify = if verify_on {
            silly_client::UpstreamTlsVerify.Verify
        } else {
            silly_client::UpstreamTlsVerify.Skip
        };
        if !read_upstream_tls_cafile(doc, id, settings, config, result) {
            return false;
        }
        return read_upstream_tls_session_cache(doc, id, scope, settings, config, result);
    }
