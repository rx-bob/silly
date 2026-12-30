namespace standalone;

import client from "../../../packages/client";
import silly from "../../..";

import std;

import access_log.config;
import backends.configuration;
import backends.tls_policy;
import client.request;
import config;
import configuration.acme;
import configuration.compression.parse;
import configuration.custom_handler.compile;
import configuration.custom_handler.parse;
import configuration.error_doc.parse;
import configuration.expiry.parse;
import configuration.extensions;
import configuration.fastcgi.compile;
import configuration.fastcgi.parse;
import configuration.header_rewrites;
import configuration.index.compile;
import configuration.listen;
import configuration.members;
import configuration.mime.compile;
import configuration.ocsp;
import configuration.redirect.parse;
import configuration.reproxy.parse;
import configuration.request_env.parse;
import configuration.scopes.policy;
import configuration.status.compile;
import configuration.tickets;
import configuration.types;
import directives;
import http3.config;
import response_identity;
import yaml.reader;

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

fn read_settings(doc: YamlDocument&, id: i64, scope: DirectiveScope, settings: Settings&,
    config: Config&, result: ConfigResult&) -> bool {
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
        if !read_upstream_tls_policy(doc, id, scope, settings, config, result) {
            return false;
        }
        if !read_mime_directives(doc, id, settings, result)
            || !read_custom_handlers(doc, member(doc, id, "file.custom-handler"), settings, config, result)
            || !read_index_directive(doc, id, settings, result)
            || !read_send_compressed_directives(doc, id, settings, result) {
                return false;
        }
        return read_fastcgi_settings(doc, id, settings, result);
    }

fn compile_file_action(doc: YamlDocument&, id: i64, settings: Settings&,
    config: Config&, result: ConfigResult&) -> bool {
        var action = ActionConfig {
            mark: config_mark(doc, member(doc, id, "file.dir")),
            keepalive_timeout_ms: settings.keepalive_timeout_ms,
            tunnel: settings.tunnel,
            tunnel_io_timeout_ms: settings.tunnel_io_timeout_ms,
            expect: settings.expect,
            forward_close_connection: settings.forward_close_connection,
            directory_policy: settings.listing,
            send_compressed: settings.send_compressed,
            send_compressed_policy: settings.send_compressed_policy,
        };
        apply_file_action_fastcgi(action, settings, config);
        let root = member(doc, id, "file.dir");
        if !read_resource(doc, root, action.root_path) {
            return compile_error(result, doc, id, "path requires nonempty file.dir");
        }
        if config.actions.len >= CONFIG_ACTIONS_MAX || !retain_extensions(config, action, settings) {
            return compile_error(result, doc, id, "compiled action or extension budget exceeded");
        }
        if !retain_compiled_extensions(config, action, settings, doc, id, result)
            || !retain_mime_map(config, action, settings, doc, id, result)
            || !retain_index_list(config, action, settings, doc, id, result) {
                return false;
        }
        config.actions.push(action);
        return true;
    }

fn compile_action(doc: YamlDocument&, id: i64, parent: Settings&, path: PathConfig&,
    config: Config&, result: ConfigResult&) -> bool {
        var settings = Settings {
        };
        inherit_settings(parent, settings);
        if !read_settings(doc, id, DirectiveScope.Path, settings, config, result) {
            return false;
        }
        var declared_compress = false;
        var declared_min_size = false;
        if !read_compression_directives(doc, id, settings, declared_compress, declared_min_size, result) {
            return false;
        }
        if declared_compress {
            path.compression_declared = true;
        }
        if declared_min_size {
            path.min_size_declared = true;
        }
        path.compression = settings.compression;
        if !apply_path_expiry(doc, id, settings, path, result)
            || !read_path_policy_extras(doc, id, config, path, result) {
                return false;
        }
        if !read_header_rules(doc, id, config, result)
            || !read_env_rules(doc, id, config, result)
            || !read_error_doc_rules(doc, id, config, result) {
                return false;
        }
        if member(doc, id, "fastcgi.connect") >= 0 || member(doc, id, "fastcgi.spawn") >= 0 {
            return compile_fastcgi_any_action(doc, id, settings, config, result);
        }
        let redirect_node = member(doc, id, "redirect");
        if redirect_node >= 0 {
            return compile_redirect_action(doc, id, redirect_node, config, result);
        }
        let status_node = member(doc, id, "status");
        let prom_node = member(doc, id, "prometheus");
        if status_node >= 0 && prom_node >= 0 {
            return compile_error(result, doc, prom_node, "path cannot declare both status and prometheus");
        }
        if status_node >= 0 || prom_node >= 0 {
            return compile_status_or_prometheus_action(doc, id,
                if status_node >= 0 {
                    status_node
                } else {
                    prom_node
                }, prom_node >= 0, config, result);
        }
        let proxy = member(doc, id, "proxy.reverse.url");
        if proxy >= 0 {
            return compile_proxy_action(doc, id, proxy, settings, config, result);
        }
        return compile_file_action(doc, id, settings, config, result);
    }

fn compile_path(doc: YamlDocument&, key: i64, id: i64, settings: Settings&,
    config: Config&, result: ConfigResult&) -> bool {
        var path = PathConfig {
            mark: config_mark(doc, key),
            action_start: config.actions.len,
            header_start: config.header_rewrites.len,
            proxy_header_start: config.proxy_header_rewrites.len,
            access_log_start: config.access_logs.len,
            compression: settings.compression,
            env_start: config.env_rules.len,
            error_doc_start: config.error_docs.len,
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
                if !compile_action(doc, doc.edges[edge].value, settings, path, config, result) {
                    return false;
                }
                edge = doc.edges[edge].next;
            }
        } else if !compile_action(doc, id, settings, path, config, result) {
            return false;
        }
        path.action_count = config.actions.len - path.action_start;
        end_path_header_scope(path, config);
        end_path_access_log_scope(path, config);
        end_path_env_scope(path, config);
        end_path_error_doc_scope(path, config);
        if path.action_count == 0 {
            return compile_error(result, doc, id, "path requires at least one action");
        }
        config.paths.push(path);
        return true;
    }

fn read_host_rules(doc: YamlDocument&, id: i64, config: Config&, result: ConfigResult&) -> bool {
    return read_header_rules(doc, id, config, result)
        && read_access_log_rules(doc, id, config, result)
        && read_env_rules(doc, id, config, result)
        && read_error_doc_rules(doc, id, config, result);
}

fn compile_host(doc: YamlDocument&, key: i64, id: i64, global: Settings&,
    config: Config&, result: ConfigResult&) -> bool {
        var settings = Settings {
        };
        inherit_settings(global, settings);
        if !read_settings(doc, id, DirectiveScope.Host, settings, config, result) {
            return false;
        }
        var host_compress_declared = false;
        var host_min_size_declared = false;
        if !read_compression_directives(doc, id, settings, host_compress_declared, host_min_size_declared, result) {
            return false;
        }
        var host_expiry = ExpiryScopeState {
        };
        if !apply_host_expiry(doc, id, settings, host_expiry, result) {
            return false;
        }
        var host = HostConfig {
            mark: config_mark(doc, key),
            path_start: config.paths.len,
            header_start: config.header_rewrites.len,
            proxy_header_start: config.proxy_header_rewrites.len,
            access_log_start: config.access_logs.len,
            compression: settings.compression,
            compression_declared: host_compress_declared,
            min_size_declared: host_min_size_declared,
            expiry: host_expiry.policy,
            expiry_declared: host_expiry.declared,
            expiry_mark: host_expiry.mark,
            env_start: config.env_rules.len,
            error_doc_start: config.error_docs.len,
        };
        if !read_host_rules(doc, id, config, result) || !read_host_policy_extras(doc, id, config, host, result) {
            return false;
        }
        let listen = member(doc, id, "listen");
        if listen < 0 && !global.has_listener {
            return compile_error(result, doc, id, "host requires a compatible listener");
        }
        if !copy_bounded(host.name, yaml_text(doc, key), HOST_BYTES_MAX) || config.hosts.len >= 8 {
            return compile_error(result, doc, key, "invalid host or host budget exceeded");
        }
        if listen >= 0 && !merge_listener(doc, listen, config, host, result) {
            return false;
        }
        if listen < 0 {
            host.ocsp = config.ocsp;
            host.tls_chain_path = config.tls_chain_path;
            host.tls_key_path = config.tls_key_path;
        }
        let paths = member(doc, id, "paths");
        if !is_mapping(doc, paths) || doc.nodes[paths].first < 0 {
            return compile_error(result, doc, id, "host requires nonempty paths");
        }
        end_host_header_scope(host, config);
        end_host_access_log_scope(host, config);
        end_host_env_scope(host, config);
        end_host_error_doc_scope(host, config);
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

fn clear_config_process(config: Config&) {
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
}

fn clear_config(config: Config&) {
    config.ext_maps.clear();
    config.ext_entries.clear();
    config.ext_env_rules.clear();
    config.ext_env_bytes.clear();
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
    clear_access_logs(config);
    config.extensions.clear();
    config.mime_maps.clear();
    config.mime_entries.clear();
    config.index_lists.clear();
    config.index_entries.clear();
    clear_fastcgi_config(config);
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
    clear_config_process(config);
    clear_expiry_config(config);
    clear_env_config(config);
    clear_error_doc_config(config);
    clear_policy_extras(config);
    clear_redirect_config(config);
    clear_response_identity_config(config);
}

fn read_global_policy_rules(doc: YamlDocument&, global: Settings&, config: Config&,
    result: ConfigResult&) -> bool {
        if !apply_global_expiry(doc, global, config, result)
            || !read_header_rules(doc, doc.root, config, result)
            || !read_access_log_rules(doc, doc.root, config, result)
            || !read_env_rules(doc, doc.root, config, result)
            || !read_error_doc_rules(doc, doc.root, config, result)
            || !read_global_policy_extras(doc, config, result) {
                return false;
        }
        config.global_access_log_count = config.access_logs.len - config.global_access_log_start;
        end_global_header_scope(config);
        end_global_env_scope(config);
        end_global_error_doc_scope(config);
        return true;
    }

fn compile_candidate(doc: YamlDocument&, config: Config&) -> ConfigResult {
    retain_sources(doc, config);
    var result = ConfigResult {
    };
    var global = Settings {
    };
    if !read_settings(doc, doc.root, DirectiveScope.Global, global, config, result) {
        return result;
    }
    if !read_compression_directives(doc, doc.root, global, config.compression_declared,
        config.min_size_declared, result) {
            return result;
        }
    config.compression = global.compression;
    if !read_global_policy_rules(doc, global, config, result) {
        return result;
    }
    if !read_named_pools(doc, config, result)
        || !read_response_identity(doc, config, result)
        || !read_acme(doc, config.acme, result)
        || !read_process_policy(doc, config, result) || !read_privilege_policy(doc, config, result)
        || !read_ticket_settings(doc, config.tickets, result)
        || !read_ocsp_cap(doc, config, result)
        || !read_http3_settings(doc, config.http3, result)
        || !read_max_reprocesses(doc, config, result) {
            return result;
    }
    let listener = member(doc, doc.root, "listen");
    global.has_listener = listener >= 0;
    var global_host = default<HostConfig>();
    if listener >= 0 && !merge_listener(doc, listener, config, global_host, result) {
        return result;
    }
    if !config.http3.alt_svc_explicit {
        config.http3.alt_svc = config.quic_enabled && config.tls_enabled
            && config.listen_kind == ListenKind.Tcp && config.port == config.quic_port;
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
