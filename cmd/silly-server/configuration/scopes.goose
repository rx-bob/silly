namespace standalone;

import client from "../../../packages/client";
import silly from "../../..";

import std;

import backends.configuration;
import client.request;
import config;
import configuration.acme;
import configuration.extensions;
import configuration.header_rewrites;
import configuration.listen;
import configuration.members;
import configuration.ocsp;
import configuration.tickets;
import configuration.types;
import directives;
import yaml.reader;

fn read_on_off_flag(doc: YamlDocument&, id: i64, name: const u8[:], error_msg: const u8[:],
    result: ConfigResult&, value_out: bool&) -> bool {
        let node = member(doc, id, name);
        if node < 0 {
            return true;
        }
        if !is_scalar(doc, node) {
            return compile_error(result, doc, node, error_msg);
        }
        let value = yaml_text(doc, node);
        if silly::header_name_equal(value, "ON") {
            value_out = true;
            return true;
        }
        if silly::header_name_equal(value, "OFF") {
            value_out = false;
            return true;
        }
        return compile_error(result, doc, node, error_msg);
    }

fn read_response_identity(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    let name = member(doc, doc.root, "server-name");
    if name >= 0 {
        config.response_name_mark = config_mark(doc, name);
        let value = yaml_text(doc, name);
        if !is_scalar(doc, name) || value.len > SERVER_NAME_BYTES_MAX || !silly::valid_header_value(value) {
            return compile_error(result, doc, name,
                "server-name requires a valid header field value within the 255 byte limit");
        }
        config.response_name.clear();
        config.response_name.append(value);
        config.response_name_explicit = true;
    }
    let mode = member(doc, doc.root, "send-server-name");
    if mode >= 0 {
        config.response_name_mode_mark = config_mark(doc, mode);
        if !is_scalar(doc, mode) {
            return compile_error(result, doc, mode, "send-server-name requires ON, OFF or PRESERVE");
        }
        let value = yaml_text(doc, mode);
        if silly::header_name_equal(value, "ON") {
            config.response_name_mode = silly::ServerNameMode.On;
        } else if silly::header_name_equal(value, "OFF") {
            config.response_name_mode = silly::ServerNameMode.Off;
        } else if silly::header_name_equal(value, "PRESERVE") {
            config.response_name_mode = silly::ServerNameMode.Preserve;
        } else {
            return compile_error(result, doc, mode, "send-server-name requires ON, OFF or PRESERVE");
        }
    }
    let missing_date = member(doc, doc.root, "proxy.emit-missing-date-header");
    if missing_date >= 0 {
        config.emit_missing_proxy_date_mark = config_mark(doc, missing_date);
        if !read_on_off_flag(doc, doc.root, "proxy.emit-missing-date-header",
            "proxy.emit-missing-date-header requires ON or OFF", result,
            config.emit_missing_proxy_date) {
                return false;
            }
    }
    return read_on_off_flag(doc, doc.root, "proxy.emit-via-header",
        "proxy.emit-via-header requires ON or OFF", result, config.emit_via_header)
        && read_on_off_flag(doc, doc.root, "proxy.emit-x-forwarded-headers",
        "proxy.emit-x-forwarded-headers requires ON or OFF", result,
        config.emit_x_forwarded_headers)
        && read_on_off_flag(doc, doc.root, "proxy.preserve-x-forwarded-proto",
        "proxy.preserve-x-forwarded-proto requires ON or OFF", result,
        config.preserve_x_forwarded_proto);
}

fn read_process_policy(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    let log = member(doc, doc.root, "error-log");
    if log >= 0 {
        let text = yaml_text(doc, log);
        if !is_string(doc, log) || !copy_bounded(config.error_log, text, CONFIG_PATH_BYTES_MAX - 1)
            || starts_with(text, "|") {
                return compile_error(result, doc, log, "error-log requires a file path; pipes are unsupported");
        }
    }
    let pid = member(doc, doc.root, "pid-file");
    if pid >= 0 {
        config.pid_mark = config_mark(doc, pid);
        if !is_string(doc, pid) || !copy_bounded(config.pid_path, yaml_text(doc, pid), CONFIG_PATH_BYTES_MAX - 1) {
            return compile_error(result, doc, pid, "pid-file requires a nonempty path without NUL");
        }
    }
    let handler = member(doc, doc.root, "crash-handler");
    if handler >= 0 {
        config.crash_mark = config_mark(doc, handler);
        if !is_string(doc, handler)
            || !resolve_config_path(config.crash_path, config_dir(yaml_source(doc, handler)), yaml_text(doc, handler))
            || config.crash_path.len >= CONFIG_PATH_BYTES_MAX {
                return compile_error(result, doc, handler,
                    "crash-handler requires a nonempty executable path without NUL");
        }
    }
    let wait = member(doc, doc.root, "crash-handler.wait-pipe-close");
    if wait >= 0 {
        config.crash_wait_mark = config_mark(doc, wait);
        if !is_string(doc, wait) {
            return compile_error(result, doc, wait, "crash-handler.wait-pipe-close requires ON or OFF");
        }
        var value: u8[..3] = [];
        let input = yaml_text(doc, wait);
        if input.len > 3 {
            return compile_error(result, doc, wait, "crash-handler.wait-pipe-close requires ON or OFF");
        }
        for byte in input {
            value.push(if byte >= 'a' && byte <= 'z' {
                byte - 32
            } else {
                byte
            });
        }
        if value != "ON" && value != "OFF" {
            return compile_error(result, doc, wait, "crash-handler.wait-pipe-close requires ON or OFF");
        }
        config.crash_wait = value == "ON";
    }
    return true;
}

fn read_privilege_policy(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    let user = member(doc, doc.root, "user");
    if user >= 0 {
        config.user_mark = config_mark(doc, user);
        if !is_string(doc, user) || !copy_bounded(config.user_name, yaml_text(doc, user), ACCOUNT_NAME_BYTES_MAX) {
            return compile_error(result, doc, user, "user requires a nonempty account name within the 255 byte limit");
        }
    }
    let capabilities = member(doc, doc.root, "capabilities");
    if capabilities >= 0 {
        config.capabilities_explicit = true;
        config.capabilities_mark = config_mark(doc, capabilities);
        if !capability_directive_supported() {
            return compile_error(result, doc, capabilities, "capabilities directive is supported only on Linux");
        }
        if !is_sequence(doc, capabilities) {
            return compile_error(result, doc, capabilities, "capabilities requires a sequence of supported names");
        }
        var edge = doc.nodes[capabilities].first;
        while edge >= 0 {
            let item = doc.edges[edge].value;
            if !is_string(doc, item) {
                return compile_error(result, doc, item, "capability names must be strings");
            }
            let name = yaml_text(doc, item);
            if name == "CAP_NET_BIND_SERVICE" || name == "cap_net_bind_service" {
                config.retain_bind_service = true;
            } else {
                return compile_error(result, doc, item,
                    "unsupported capability name; supported name is CAP_NET_BIND_SERVICE");
            }
            edge = doc.edges[edge].next;
        }
    }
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
    if !read_on_off_flag(doc, id, "proxy.forward.close-connection",
        "proxy.forward.close-connection requires ON or OFF", result,
        settings.forward_close_connection) {
            return false;
        }
    return read_on_off_flag(doc, id, "proxy.proxy-protocol",
        "proxy.proxy-protocol requires ON or OFF", result, settings.proxy_protocol);
}

fn read_settings(doc: YamlDocument&, id: i64, scope: DirectiveScope, settings: Settings&,
    result: ConfigResult&) -> bool {
        if !is_mapping(doc, id) {
            return compile_error(result, doc, id, "scope must be a mapping");
        }
        var edge = doc.nodes[id].first;
        while edge >= 0 {
            let key = doc.edges[edge].key;
            if !directive_allowed(yaml_text(doc, key), scope, doc.nodes[doc.edges[edge].value].kind) {
                return compile_error(result, doc, key, "unknown, wrong-scope or wrong-shape directive");
            }
            edge = doc.edges[edge].next;
        }
        let listing = member(doc, id, "file.dirlisting");
        if listing >= 0 {
            if !is_scalar(doc, listing) {
                return compile_error(result, doc, listing, "file.dirlisting requires ON or OFF");
            }
            let value = yaml_text(doc, listing);
            if value != "ON" && value != "OFF" {
                return compile_error(result, doc, listing, "file.dirlisting requires ON or OFF");
            }
            settings.listing = if value == "ON" {
                silly::DirectoryPolicy.List
            } else {
                silly::DirectoryPolicy.Reject
            };
        }
        if !read_proxy_policy(doc, id, settings, result) {
            return false;
        }
        let handler = member(doc, id, "file.custom-handler");
        if !read_extensions(doc, handler, settings) {
            return compile_error(result, doc, handler, "invalid file.custom-handler declaration");
        }
        return true;
    }

fn compile_action(doc: YamlDocument&, id: i64, parent: Settings&, config: Config&, result: ConfigResult&) -> bool {
    var settings = inherit_settings(parent);
    if !read_settings(doc, id, DirectiveScope.Path, settings, result) {
        return false;
    }
    if !read_header_rules(doc, id, config, result) {
        return false;
    }
    let proxy = member(doc, id, "proxy.reverse.url");
    if proxy >= 0 {
        return compile_proxy_action(doc, id, proxy, settings, config, result);
    }
    var action = ActionConfig {
        mark: config_mark(doc, member(doc, id, "file.dir")),
        directory_policy: settings.listing,
        keepalive_timeout_ms: settings.keepalive_timeout_ms,
        forward_close_connection: settings.forward_close_connection,
    };
    let root = member(doc, id, "file.dir");
    if !read_resource(doc, root, action.root_path) {
        return compile_error(result, doc, id, "path requires nonempty file.dir");
    }
    if config.actions.len >= CONFIG_ACTIONS_MAX || !retain_extensions(config, action, settings) {
        return compile_error(result, doc, id, "compiled action or extension budget exceeded");
    }
    config.actions.push(action);
    return true;
}

fn compile_path(doc: YamlDocument&, key: i64, id: i64, settings: Settings&,
    config: Config&, result: ConfigResult&) -> bool {
        var path = PathConfig {
            mark: config_mark(doc, key),
            action_start: config.actions.len,
            header_start: config.header_rewrites.len,
            proxy_header_start: config.proxy_header_rewrites.len,
        };
        if !copy_bounded(path.prefix, yaml_text(doc, key), path.prefix.cap) || path.prefix[0] != '/' {
            return compile_error(result, doc, key, "invalid path prefix");
        }
        if config.paths.len >= CONFIG_PATHS_MAX {
            return compile_error(result, doc, key, "compiled path budget exceeded");
        }
        if doc.nodes[id].kind == YamlKind.Sequence {
            var edge = doc.nodes[id].first;
            while edge >= 0 {
                if config.actions.len - path.action_start >= 64 {
                    return compile_error(result, doc, id, "path action chain budget exceeded");
                }
                if !compile_action(doc, doc.edges[edge].value, settings, config, result) {
                    return false;
                }
                edge = doc.edges[edge].next;
            }
        } else if !compile_action(doc, id, settings, config, result) {
            return false;
        }
        path.action_count = config.actions.len - path.action_start;
        end_path_header_scope(path, config);
        if path.action_count == 0 {
            return compile_error(result, doc, id, "path requires at least one action");
        }
        config.paths.push(path);
        return true;
    }

fn compile_host(doc: YamlDocument&, key: i64, id: i64, global: Settings&,
    config: Config&, result: ConfigResult&) -> bool {
        var settings = inherit_settings(global);
        if !read_settings(doc, id, DirectiveScope.Host, settings, result) {
            return false;
        }
        var host = HostConfig {
            mark: config_mark(doc, key),
            path_start: config.paths.len,
            header_start: config.header_rewrites.len,
            proxy_header_start: config.proxy_header_rewrites.len,
        };
        if !read_header_rules(doc, id, config, result) {
            return false;
        }
        let listen = member(doc, id, "listen");
        if listen < 0 && !global.has_listener {
            return compile_error(result, doc, id, "host requires a compatible listener");
        }
        if !copy_bounded(host.name, yaml_text(doc, key), HOST_BYTES_MAX) || config.hosts.len >= 8 {
            return compile_error(result, doc, key, "invalid host or host budget exceeded");
        }
        if listen >= 0 {
            if !merge_listener(doc, listen, config, host, result) {
                return false;
            }
        } else {
            host.ocsp = config.ocsp;
            host.tls_chain_path = config.tls_chain_path;
            host.tls_key_path = config.tls_key_path;
        }
        let paths = member(doc, id, "paths");
        if !is_mapping(doc, paths) || doc.nodes[paths].first < 0 {
            return compile_error(result, doc, id, "host requires nonempty paths");
        }
        end_host_header_scope(host, config);
        var edge = doc.nodes[paths].first;
        while edge >= 0 {
            if !compile_path(doc, doc.edges[edge].key, doc.edges[edge].value, settings, config, result) {
                return false;
            }
            edge = doc.edges[edge].next;
        }
        host.path_count = config.paths.len - host.path_start;
        config.hosts.push(host);
        return true;
    }

fn compile_config(doc: YamlDocument&, config: Config&) -> ConfigResult {
    clear_config(config);
    let result = compile_candidate(doc, config);
    if !result.ok {
        clear_config(config);
    }
    return result;
}

fn clear_config(config: Config&) {
    config.acme = AcmeConfig {
    };
    config.listen_kind = ListenKind.Tcp;
    config.unix_path.clear();
    config.unix_owner.clear();
    config.unix_group.clear();
    config.unix_permission = -1;
    config.unix_path_mark = ConfigMark {
    };
    config.unix_owner_mark = ConfigMark {
    };
    config.unix_group_mark = ConfigMark {
    };
    config.unix_permission_mark = ConfigMark {
    };
    config.address.clear();
    config.has_listener = false;
    config.has_address = false;
    config.listen_mark = ConfigMark {
    };
    config.port = 0;
    config.max_connections = default_connections_max();
    config.max_connections_mark = ConfigMark {
    };
    config.sources.clear();
    config.hosts.clear();
    config.paths.clear();
    config.actions.clear();
    clear_backend_config(config);
    clear_header_rewrites(config);
    config.extensions.clear();
    config.materialized_rules = 0;
    config.tls_enabled = false;
    config.proxy_protocol = false;
    config.tickets = TicketSettings {
    };
    config.ocsp_updaters = 10;
    config.ocsp = OcspSettings {
    };
    config.max_tickets = 4;
    config.tls_mark = ConfigMark {
    };
    config.tls_chain_path.clear();
    config.tls_key_path.clear();
    config.error_log.clear();
    config.pid_path.clear();
    config.pid_mark = ConfigMark {
    };
    config.crash_path.clear();
    config.crash_mark = ConfigMark {
    };
    config.crash_wait = false;
    config.crash_wait_mark = ConfigMark {
    };
    config.user_name.clear();
    config.user_mark = ConfigMark {
    };
    config.capabilities_explicit = false;
    config.retain_bind_service = false;
    config.capabilities_mark = ConfigMark {
    };
    clear_response_identity_config(config);
}

fn clear_response_identity_config(config: Config&) {
    config.response_name.clear();
    config.response_name_explicit = false;
    config.response_name_mark = ConfigMark {
    };
    config.response_name_mode = silly::ServerNameMode.On;
    config.response_name_mode_mark = ConfigMark {
    };
    config.emit_missing_proxy_date = true;
    config.emit_missing_proxy_date_mark = ConfigMark {
    };
    config.emit_via_header = true;
    config.emit_x_forwarded_headers = true;
    config.preserve_x_forwarded_proto = false;
}

fn compile_candidate(doc: YamlDocument&, config: Config&) -> ConfigResult {
    retain_sources(doc, config);
    var result = ConfigResult {
    };
    var global = Settings {
    };
    if !read_settings(doc, doc.root, DirectiveScope.Global, global, result) {
        return result;
    }
    if !read_header_rules(doc, doc.root, config, result) {
        return result;
    }
    end_global_header_scope(config);
    if !read_named_pools(doc, config, result)
        || !read_response_identity(doc, config, result)
        || !read_acme(doc, config.acme, result)
        || !read_process_policy(doc, config, result) || !read_privilege_policy(doc, config, result)
        || !read_ticket_settings(doc, config.tickets, result)
        || !read_ocsp_cap(doc, config, result) {
            return result;
    }
    let listener = member(doc, doc.root, "listen");
    global.has_listener = listener >= 0;
    var global_host = HostConfig {
    };
    if listener >= 0 && !merge_listener(doc, listener, config, global_host, result) {
        return result;
    }
    let max_connections = member(doc, doc.root, "max-connections");
    if max_connections >= 0 {
        config.max_connections_mark = config_mark(doc, max_connections);
        let value = read_max_connections(doc, max_connections);
        if value <= 0 {
            compile_error(result, doc, max_connections,
                "max-connections requires a positive decimal integer within the poll limit");
            return result;
        }
        config.max_connections = value;
    }
    let hosts = member(doc, doc.root, "hosts");
    if !is_mapping(doc, hosts) || doc.nodes[hosts].first < 0 {
        compile_error(result, doc, doc.root, "configuration requires nonempty hosts");
        return result;
    }
    var edge = doc.nodes[hosts].first;
    while edge >= 0 {
        if !compile_host(doc, doc.edges[edge].key, doc.edges[edge].value, global, config, result) {
            return result;
        }
        edge = doc.edges[edge].next;
    }
    result.ok = validate_acme_hosts(doc, hosts, config, result);
    return result;
}
