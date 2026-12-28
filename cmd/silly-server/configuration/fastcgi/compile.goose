namespace standalone;

import config;
import configuration.fastcgi.parse;
import configuration.fastcgi.spawn_manager;
import configuration.members;
import configuration.types;
import yaml.reader;

const FASTCGI_ENDPOINTS_MAX = 64;

fn clear_fastcgi_config(config: Config&) {
    config.fastcgi_spawns.clear();
    config.fastcgi_doc_roots.clear();
}

fn register_fastcgi_endpoint(config: Config&, endpoint: FastCgiEndpointConfig) -> i64 {
    let idx = config.fastcgi_endpoints.len;
    config.fastcgi_endpoints.push(endpoint);
    return idx;
}

fn register_fastcgi_spawn(config: Config&, spawn: FastCgiSpawnConfig) -> i64 {
    let idx = config.fastcgi_spawns.len;
    config.fastcgi_spawns.push(spawn);
    return idx;
}

fn retain_fastcgi_doc_root(config: Config&, root: u8[..512]) -> i64 {
    if root.len == 0 {
        return -1;
    }
    var i: i64 = 0;
    while i < config.fastcgi_doc_roots.len {
        if config.fastcgi_doc_roots[i] == root {
            return i;
        }
        i += 1;
    }
    let idx = config.fastcgi_doc_roots.len;
    config.fastcgi_doc_roots.push(root);
    return idx;
}

fn apply_fastcgi_endpoint_settings(settings: Settings&, endpoint: FastCgiEndpointConfig&) {
    if settings.fastcgi_document_root.len > 0 {
        endpoint.document_root.clear();
        endpoint.document_root.append(settings.fastcgi_document_root);
        endpoint.document_root_explicit = true;
    }
    if settings.fastcgi_send_delegated_uri_set {
        endpoint.send_delegated_uri = settings.fastcgi_send_delegated_uri;
        endpoint.send_delegated_uri_explicit = true;
    }
}

fn has_other_path_handler(doc: YamlDocument&, id: i64) -> bool {
    return member(doc, id, "file.dir") >= 0 || member(doc, id, "proxy.reverse.url") >= 0
        || member(doc, id, "redirect") >= 0 || member(doc, id, "status") >= 0
        || member(doc, id, "prometheus") >= 0;
}

fn compile_fastcgi_action(doc: YamlDocument&, id: i64, fcgi_node: i64, settings: Settings&,
    config: Config&, result: ConfigResult&) -> bool {
        if has_other_path_handler(doc, id) || member(doc, id, "fastcgi.spawn") >= 0 {
            return compile_error(result, doc, fcgi_node,
                "fastcgi.connect cannot be combined with another handler in the same action");
        }
        if config.actions.len >= CONFIG_ACTIONS_MAX {
            return compile_error(result, doc, fcgi_node, "action limit exceeded");
        }
        if config.fastcgi_endpoints.len >= FASTCGI_ENDPOINTS_MAX {
            return compile_error(result, doc, fcgi_node, "fastcgi endpoint limit exceeded");
        }
        var endpoint = FastCgiEndpointConfig {
        };
        if !parse_fastcgi_connect(doc, fcgi_node, settings.fastcgi_timeout_io_ms,
            settings.fastcgi_timeout_keepalive_ms, endpoint, result) {
                return false;
            }
        apply_fastcgi_endpoint_settings(settings, endpoint);
        let endpoint_id = register_fastcgi_endpoint(config, endpoint);
        config.actions.push(ActionConfig {
            mark: config_mark(doc, fcgi_node),
            kind: ActionKind.FastCgi,
            fastcgi_endpoint: endpoint_id,
        });
        config.proxy_actions += 1;
        return true;
    }

fn compile_fastcgi_spawn_action(doc: YamlDocument&, id: i64, spawn_node: i64, settings: Settings&,
    config: Config&, result: ConfigResult&) -> bool {
        if has_other_path_handler(doc, id) || member(doc, id, "fastcgi.connect") >= 0 {
            return compile_error(result, doc, spawn_node,
                "fastcgi.spawn cannot be combined with another handler in the same action");
        }
        if config.actions.len >= CONFIG_ACTIONS_MAX {
            return compile_error(result, doc, spawn_node, "action limit exceeded");
        }
        if config.fastcgi_spawns.len >= FASTCGI_SPAWN_MAX {
            return compile_error(result, doc, spawn_node, "fastcgi.spawn limit exceeded");
        }
        if config.fastcgi_endpoints.len >= FASTCGI_ENDPOINTS_MAX {
            return compile_error(result, doc, spawn_node, "fastcgi endpoint limit exceeded");
        }
        var spawn = FastCgiSpawnConfig {
        };
        if !parse_fastcgi_spawn(doc, spawn_node, spawn, result) {
            return false;
        }
        let spawn_idx = register_fastcgi_spawn(config, spawn);
        var endpoint = FastCgiEndpointConfig {
            kind: FastCgiConnectKind.Unix,
            io_timeout_ms: settings.fastcgi_timeout_io_ms,
            keepalive_timeout_ms: settings.fastcgi_timeout_keepalive_ms,
            spawn_index: spawn_idx,
        };
        apply_fastcgi_endpoint_settings(settings, endpoint);
        let endpoint_id = register_fastcgi_endpoint(config, endpoint);
        config.actions.push(ActionConfig {
            mark: config_mark(doc, spawn_node),
            kind: ActionKind.FastCgi,
            fastcgi_endpoint: endpoint_id,
        });
        config.proxy_actions += 1;
        return true;
    }

fn apply_file_action_fastcgi(action: ActionConfig&, settings: const Settings&, config: Config&) {
    action.fastcgi_doc_root_id = retain_fastcgi_doc_root(config, settings.fastcgi_document_root);
    action.fastcgi_send_delegated_uri = settings.fastcgi_send_delegated_uri;
    action.fastcgi_send_delegated_uri_set = settings.fastcgi_send_delegated_uri_set;
}

fn compile_fastcgi_any_action(doc: YamlDocument&, id: i64, settings: Settings&,
    config: Config&, result: ConfigResult&) -> bool {
        let fcgi_node = member(doc, id, "fastcgi.connect");
        if fcgi_node >= 0 {
            return compile_fastcgi_action(doc, id, fcgi_node, settings, config, result);
        }
        return compile_fastcgi_spawn_action(doc, id, member(doc, id, "fastcgi.spawn"), settings, config, result);
    }
