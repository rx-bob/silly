namespace standalone;

import client from "../../../packages/client";

import std;

import backends.http2_policy;
import backends.http3_policy;
import client.backend_pool;
import config;
import configuration.connect.parse;
import configuration.members;
import configuration.types;
import yaml.reader;

fn clear_backend_config(config: Config&) {
    config.backend_pools.clear();
    config.backend_members.clear();
    config.backend_bytes.clear();
    config.backend_name_bytes = 0;
    config.proxy_actions = 0;
    clear_connect_config(config);
}

fn pool_index(config: Config&, name: u8[:]) -> i64 {
    for index in config.backend_pools.len {
        if config.backend_pools[index].name == name {
            return index;
        }
    }
    return -1;
}

fn read_backend_member(doc: YamlDocument&, id: i64, config: Config&, result: ConfigResult&) -> bool {
    var url = id;
    var weight: i64 = 1;
    if is_mapping(doc, id) {
        if !allowed_members(doc, id, ["url", "weight"]) {
            return compile_error(result, doc, id, "backend requires url and optional weight");
        }
        url = member(doc, id, "url");
        let value = member(doc, id, "weight");
        if value >= 0 {
            weight = read_bounded_decimal(doc, value, 256);
            if weight < 1 {
                return compile_error(result, doc, value, "backend weight requires an integer from 1 through 256");
            }
        }
    }
    if !is_string(doc, url) {
        return compile_error(result, doc, id, "backend requires an HTTP or HTTPS URL");
    }
    let bytes = yaml_text(doc, url);
    if !silly_client::valid_backend_url(bytes) {
        return compile_error(result, doc, url, "invalid backend URL");
    }
    if config.backend_members.len >= 1024 || bytes.len > 262144 - config.backend_name_bytes - config.backend_bytes.len {
        return compile_error(result, doc, id, "backend member or byte limit exceeded");
    }
    config.backend_members.push(BackendMemberConfig {
        start: config.backend_bytes.len,
        length: bytes.len,
        weight: weight
    });
    config.backend_bytes.append(bytes);
    return true;
}

fn read_backend_list(doc: YamlDocument&, id: i64, pool: BackendPoolConfig&, config: Config&,
    result: ConfigResult&) -> bool {
        if !is_sequence(doc, id) {
            if !is_string(doc, id) {
                return compile_error(result, doc, id, "backends requires a URL or a nonempty sequence");
            }
            return read_backend_member(doc, id, config, result);
        }
        var edge = doc.nodes[id].first;
        if edge < 0 {
            return compile_error(result, doc, id, "backend pool is empty");
        }
        while edge >= 0 {
            let item = doc.edges[edge].value;
            if config.backend_members.len - pool.first >= 64 {
                return compile_error(result, doc, item, "backend pool exceeds 64 members");
            }
            if !read_backend_member(doc, item, config, result) {
                return false;
            }
            edge = doc.edges[edge].next;
        }
        return true;
    }

fn read_backend_pool(doc: YamlDocument&, id: i64, name: u8[:], anonymous: bool, config: Config&,
    result: ConfigResult&) -> bool {
        if config.backend_pools.len >= 64 || name.len > 262144 - config.backend_name_bytes - config.backend_bytes.len {
            return compile_error(result, doc, id, "backend pool or byte limit exceeded");
        }
        var pool = BackendPoolConfig {
            first: config.backend_members.len,
            anonymous: anonymous,
            ..
        };
        pool.name.append(name);
        config.backend_name_bytes += name.len;
        var list = id;
        if is_mapping(doc, id) {
            list = member(doc, id, "backends");
            if !allowed_members(doc, id, ["backends", "balancer"]) || list < 0 {
                return compile_error(result, doc, id, "pool requires backends and optional balancer");
            }
            let algorithm = member(doc, id, "balancer");
            if algorithm >= 0 {
                let value = yaml_text(doc, algorithm);
                if !is_string(doc, algorithm) || (value != "least-conn" && value != "round-robin") {
                    return compile_error(result, doc, algorithm, "balancer requires round-robin or least-conn");
                }
                pool.least = value == "least-conn";
            }
        }
        if !read_backend_list(doc, list, pool, config, result) {
            return false;
        }
        pool.count = config.backend_members.len - pool.first;
        config.backend_pools.push(pool);
        return true;
    }

fn read_named_pools(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    let id = member(doc, doc.root, "proxy.pools");
    if id < 0 {
        return true;
    }
    var edge = doc.nodes[id].first;
    while edge >= 0 {
        let key = doc.edges[edge].key;
        let name = yaml_text(doc, key);
        if !silly_client::valid_backend_name(name) || pool_index(config, name) >= 0 {
            return compile_error(result, doc, key, "invalid or duplicate backend pool name");
        }
        if !read_backend_pool(doc, doc.edges[edge].value, name, false, config, result) {
            return false;
        }
        edge = doc.edges[edge].next;
    }
    return true;
}

fn compile_proxy_action(doc: YamlDocument&, id: i64, proxy: i64, settings: Settings&,
    config: Config&, result: ConfigResult&) -> bool {
        if member(doc, id, "file.dir") >= 0 || config.actions.len >= CONFIG_ACTIONS_MAX {
            return compile_error(result, doc, id, "proxy requires one action within the action limit");
        }
        let ref = member(doc, proxy, "pool");
        var index = config.backend_pools.len;
        if ref >= 0 {
            index = pool_index(config, yaml_text(doc, ref));
            if !is_string(doc, ref) || !allowed_members(doc, proxy, ["pool"])
                || index < 0 || config.backend_pools[index].anonymous {
                    return compile_error(result, doc, ref, "invalid named backend pool reference");
            }
        } else {
            var serial = index;
            var name = str("inline-", serial);
            while pool_index(config, name) >= 0 {
                serial += 1;
                name = str("inline-", serial);
            }
            if !read_backend_pool(doc, proxy, name, true, config, result) {
                return false;
            }
        }
        if settings.proxy_protocol && settings.keepalive_timeout_ms != 0 {
            return compile_error(result, doc, proxy,
                "proxy.proxy-protocol requires proxy.timeout.keepalive to be 0");
        }
        var action = ActionConfig {
            pool: index,
            mark: config_mark(doc, proxy),
            keepalive_timeout_ms: settings.keepalive_timeout_ms,
            tunnel: settings.tunnel,
            tunnel_io_timeout_ms: settings.tunnel_io_timeout_ms,
            expect: settings.expect,
            forward_close_connection: settings.forward_close_connection,
            preserve_host: settings.preserve_host,
            proxy_protocol: settings.proxy_protocol,
            tls_verify: settings.upstream_tls_verify,
            tls_ca_index: settings.upstream_tls_ca_index,
            tls_cache_mode: settings.upstream_tls_cache_mode,
            tls_cache_capacity: settings.upstream_tls_cache_capacity,
            tls_cache_lifetime: settings.upstream_tls_cache_lifetime,
            tls_cache_scope: settings.upstream_tls_cache_scope,
            tls_cache_scope_id: settings.upstream_tls_cache_scope_id,
            http2_ratio: settings.http2_ratio,
            http2_force_cleartext: settings.http2_force_cleartext,
            http2_max_concurrent_streams: settings.http2_max_concurrent_streams,
            http3_ratio: settings.http3_ratio,
            http3_ecn: settings.http3_ecn,
            http3_max_concurrent_streams: settings.http3_max_concurrent_streams,
            ..
        };
        if !retain_mime_map(config, action, settings, doc, proxy, result) {
            return false;
        }
        config.actions.push(action);
        config.proxy_actions += 1;
        return true;
    }

fn read_proxy_policy(doc: YamlDocument&, id: i64, settings: Settings&, result: ConfigResult&) -> bool {
    let keepalive = member(doc, id, "proxy.timeout.keepalive");
    if keepalive >= 0 {
        let value = read_bounded_decimal(doc, keepalive, silly_client::PROXY_KEEPALIVE_MAX_MS);
        if value < 0 {
            return compile_error(result, doc, keepalive,
                "proxy.timeout.keepalive requires a decimal integer from 0 through 2147483647 milliseconds");
        }
        settings.keepalive_timeout_ms = value;
    }
    let io_timeout = member(doc, id, "proxy.timeout.io");
    if io_timeout >= 0 {
        let value = read_bounded_decimal(doc, io_timeout, 2147483647);
        if value < 1 {
            return compile_error(result, doc, io_timeout,
                "proxy.timeout.io requires a decimal integer from 1 through 2147483647 milliseconds");
        }
        settings.tunnel_io_timeout_ms = value;
    }
    if !read_on_off_flag(doc, id, "proxy.tunnel",
        "proxy.tunnel requires ON or OFF", result, settings.tunnel) {
            return false;
        }
    if !read_on_off_flag(doc, id, "proxy.expect",
        "proxy.expect requires ON or OFF", result, settings.expect) {
            return false;
        }
    if !read_on_off_flag(doc, id, "proxy.forward.close-connection",
        "proxy.forward.close-connection requires ON or OFF", result,
        settings.forward_close_connection) {
            return false;
        }
    if !read_on_off_flag(doc, id, "proxy.preserve-host",
        "proxy.preserve-host requires ON or OFF", result, settings.preserve_host) {
            return false;
        }
    if !read_on_off_flag(doc, id, "proxy.proxy-protocol",
        "proxy.proxy-protocol requires ON or OFF", result, settings.proxy_protocol) {
            return false;
        }
    if !read_upstream_http2_policy(doc, id, settings, result) {
        return false;
    }
    if !read_connect_happy_eyeballs_policy(doc, id, settings, result) {
        return false;
    }
    return read_upstream_http3_policy(doc, id, settings, result);
}
