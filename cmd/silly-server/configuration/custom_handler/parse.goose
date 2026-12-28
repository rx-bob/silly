namespace standalone;

import silly from "../../../..";

import config;
import configuration.custom_handler.compile;
import configuration.extensions;
import configuration.fastcgi.compile;
import configuration.fastcgi.parse;
import configuration.members;
import configuration.request_env.parse;
import configuration.types;
import directives;
import silly.src.files.static.static_extensions;
import yaml.nodes;
import yaml.reader;

fn add_custom_handler_extensions(doc: YamlDocument&, selector: i64, media: const u8[:],
    entries: silly::StaticExtension[>..]&, result: ConfigResult&) -> bool {
        if doc.nodes[selector].kind == YamlKind.Sequence {
            var seq_edge = doc.nodes[selector].first;
            if seq_edge < 0 {
                return compile_error(result, doc, selector, "extension sequence cannot be empty");
            }
            while seq_edge >= 0 {
                let item = doc.edges[seq_edge].value;
                if !add_extension(doc, item, media, entries) {
                    return compile_error(result, doc, item, "invalid or duplicate extension");
                }
                seq_edge = doc.edges[seq_edge].next;
            }
            return true;
        }
        if !add_extension(doc, selector, media, entries) {
            return compile_error(result, doc, selector, "invalid extension");
        }
        return true;
    }

fn read_custom_handler_fastcgi_options(doc: YamlDocument&, id: i64, settings: Settings&,
    endpoint: FastCgiEndpointConfig&, result: ConfigResult&) -> bool {
        endpoint.io_timeout_ms = settings.fastcgi_timeout_io_ms;
        endpoint.keepalive_timeout_ms = settings.fastcgi_timeout_keepalive_ms;
        let io_node = member(doc, id, "fastcgi.timeout.io");
        if io_node >= 0 && !parse_fastcgi_timeout(doc, io_node, 1, endpoint.io_timeout_ms, result) {
            return false;
        }
        let ka_node = member(doc, id, "fastcgi.timeout.keepalive");
        if ka_node >= 0 && !parse_fastcgi_timeout(doc, ka_node, 0, endpoint.keepalive_timeout_ms, result) {
            return false;
        }
        let doc_root_node = member(doc, id, "fastcgi.document_root");
        if doc_root_node >= 0 {
            if !parse_fastcgi_document_root(doc, doc_root_node, endpoint.document_root, result) {
                return false;
            }
            endpoint.document_root_explicit = true;
        } else if settings.fastcgi_document_root.len > 0 {
            endpoint.document_root.append(settings.fastcgi_document_root);
        }
        let sdu_node = member(doc, id, "fastcgi.send-delegated-uri");
        if sdu_node >= 0 {
            if !parse_fastcgi_send_delegated_uri(doc, sdu_node, endpoint.send_delegated_uri, result) {
                return false;
            }
            endpoint.send_delegated_uri_explicit = true;
        } else if settings.fastcgi_send_delegated_uri_set {
            endpoint.send_delegated_uri = settings.fastcgi_send_delegated_uri;
        }
        return true;
    }

fn read_custom_handler_fastcgi(doc: YamlDocument&, id: i64, fcgi: i64, settings: Settings&,
    config: Config&, result: ConfigResult&) -> i64 {
        if config.fastcgi_endpoints.len >= FASTCGI_ENDPOINTS_MAX {
            compile_error(result, doc, fcgi, "fastcgi endpoint limit exceeded");
            return -1;
        }
        var endpoint = FastCgiEndpointConfig {
        };
        if !read_custom_handler_fastcgi_options(doc, id, settings, endpoint, result) {
            return -1;
        }
        if !parse_fastcgi_connect(doc, fcgi, endpoint.io_timeout_ms,
            endpoint.keepalive_timeout_ms, endpoint, result) {
                return -1;
            }
        return register_fastcgi_endpoint(config, endpoint);
    }

fn read_custom_handler_fastcgi_spawn(doc: YamlDocument&, id: i64, spawn_node: i64, settings: Settings&,
    config: Config&, result: ConfigResult&) -> i64 {
        if config.fastcgi_spawns.len >= FASTCGI_SPAWN_MAX {
            compile_error(result, doc, spawn_node, "fastcgi.spawn limit exceeded");
            return -1;
        }
        if config.fastcgi_endpoints.len >= FASTCGI_ENDPOINTS_MAX {
            compile_error(result, doc, spawn_node, "fastcgi endpoint limit exceeded");
            return -1;
        }
        var endpoint = FastCgiEndpointConfig {
            kind: FastCgiConnectKind.Unix,
        };
        if !read_custom_handler_fastcgi_options(doc, id, settings, endpoint, result) {
            return -1;
        }
        var spawn = FastCgiSpawnConfig {
        };
        if !parse_fastcgi_spawn(doc, spawn_node, spawn, result) {
            return -1;
        }
        endpoint.spawn_index = register_fastcgi_spawn(config, spawn);
        return register_fastcgi_endpoint(config, endpoint);
    }

fn read_custom_handler_block(doc: YamlDocument&, id: i64, settings: Settings&,
    entries: silly::StaticExtension[>..]&, result: ConfigResult&) -> bool {
        if !is_mapping(doc, id) {
            return compile_error(result, doc, id, "file.custom-handler entry must be a mapping");
        }
        var edge = doc.nodes[id].first;
        while edge >= 0 {
            let item = doc.edges[edge];
            let key_name = yaml_text(doc, item.key);
            if !directive_allowed(key_name, DirectiveScope.Extension, doc.nodes[item.value].kind) {
                return compile_error(result, doc, item.key, "unsupported directive in file.custom-handler");
            }
            edge = item.next;
        }
        let set_node = member(doc, id, "setenv");
        if set_node >= 0 && !validate_setenv_node(doc, set_node, result) {
            return false;
        }
        let unset_node = member(doc, id, "unsetenv");
        if unset_node >= 0 && !validate_unsetenv_node(doc, unset_node, result) {
            return false;
        }
        let selector = member(doc, id, "extension");
        if selector < 0 {
            return compile_error(result, doc, id, "file.custom-handler requires extension");
        }
        let handler = member(doc, id, "silly.file");
        let fcgi = member(doc, id, "fastcgi.connect");
        let spawn = member(doc, id, "fastcgi.spawn");
        if handler >= 0 && (fcgi >= 0 || spawn >= 0) {
            let conflict = if fcgi >= 0 {
                fcgi
            } else {
                spawn
            };
            return compile_error(result, doc, conflict,
                "file.custom-handler cannot combine silly.file with fastcgi");
        }
        if fcgi >= 0 && spawn >= 0 {
            return compile_error(result, doc, spawn,
                "file.custom-handler cannot declare both fastcgi.connect and fastcgi.spawn");
        }
        if handler < 0 && fcgi < 0 && spawn < 0 {
            return compile_error(result, doc, id,
                "file.custom-handler requires silly.file, fastcgi.connect, or fastcgi.spawn");
        }
        if handler >= 0 {
            if !is_scalar(doc, handler) {
                return compile_error(result, doc, id, "file.custom-handler requires silly.file");
            }
            let media = yaml_text(doc, handler);
            if media.len > 480 || !silly::valid_body_type(media) {
                return compile_error(result, doc, handler, "invalid silly.file media type");
            }
            return add_custom_handler_extensions(doc, selector, media, entries, result);
        }
        let media: const u8[:] = "";
        return add_custom_handler_extensions(doc, selector, media, entries, result);
    }

fn merge_custom_handler_entries(doc: YamlDocument&, id: i64, local: silly::StaticExtension[>..]&,
    settings: Settings&, result: ConfigResult&) -> bool {
        for rule in local {
            var found = false;
            for i in settings.extensions.len {
                if settings.extensions[i].suffix == rule.suffix {
                    settings.extensions[i] = rule;
                    found = true;
                    break;
                }
            }
            if !found {
                if settings.extensions.len >= CONFIG_EXTENSION_SCOPE_MAX {
                    return compile_error(result, doc, id, "file.custom-handler rule budget exceeded");
                }
                settings.extensions.push(rule);
            }
        }
        sort_extensions(settings.extensions);
        return true;
    }

fn apply_custom_handler_block(
    doc: YamlDocument&,
    entry: i64,
    local: silly::StaticExtension[>..]&,
    settings: Settings&,
    config: Config&,
    result: ConfigResult&,
) -> bool {
    var block_entries: silly::StaticExtension[>..] = [];
    if !read_custom_handler_block(doc, entry, settings, block_entries, result) {
        return false;
    }
    var handler_id: i64 = -1;
    let fcgi = member(doc, entry, "fastcgi.connect");
    let spawn = member(doc, entry, "fastcgi.spawn");
    if fcgi >= 0 {
        handler_id = read_custom_handler_fastcgi(doc, entry, fcgi, settings, config, result);
        if handler_id < 0 {
            return false;
        }
    } else if spawn >= 0 {
        handler_id = read_custom_handler_fastcgi_spawn(doc, entry, spawn, settings, config, result);
        if handler_id < 0 {
            return false;
        }
    }
    let applied = if handler_id >= 0 {
        apply_custom_handler_dynamic_rules(settings, block_entries, handler_id)
    } else {
        apply_custom_handler_rules(settings, block_entries)
    };
    if !applied || !apply_block_env(doc, entry, block_entries, settings) {
        return compile_error(result, doc, entry, "file.custom-handler rule or env budget exceeded");
    }
    if handler_id < 0 {
        for rule in block_entries {
            local.push(rule);
        }
    }
    return true;
}

fn read_custom_handlers(doc: YamlDocument&, id: i64, settings: Settings&, config: Config&,
    result: ConfigResult&) -> bool {
        if id < 0 {
            return true;
        }
        var local: silly::StaticExtension[>..] = [];
        if is_sequence(doc, id) {
            var edge = doc.nodes[id].first;
            if edge < 0 {
                return compile_error(result, doc, id, "file.custom-handler sequence cannot be empty");
            }
            while edge >= 0 {
                if !apply_custom_handler_block(doc, doc.edges[edge].value, local, settings, config, result) {
                    return false;
                }
                edge = doc.edges[edge].next;
            }
            return merge_custom_handler_entries(doc, id, local, settings, result);
        }
        if !apply_custom_handler_block(doc, id, local, settings, config, result) {
            return false;
        }
        return merge_custom_handler_entries(doc, id, local, settings, result);
    }
