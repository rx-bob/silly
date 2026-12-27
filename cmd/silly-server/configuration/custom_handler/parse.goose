namespace standalone;

import silly from "../../../..";

import std;

import config;
import configuration.custom_handler.compile;
import configuration.extensions;
import configuration.members;
import configuration.types;
import directives;
import silly.src.files.static.static_extensions;
import yaml.nodes;
import yaml.reader;

fn validate_ext_unsetenv(doc: YamlDocument&, node: i64, result: ConfigResult&) -> bool {
    if is_string(doc, node) {
        if !silly::valid_request_env_name(yaml_text(doc, node)) {
            return compile_error(result, doc, node, "invalid request environment variable name");
        }
        return true;
    }
    if is_sequence(doc, node) {
        var edge = doc.nodes[node].first;
        while edge >= 0 {
            let item = doc.edges[edge].value;
            if !is_string(doc, item) {
                return compile_error(result, doc, item, "unsetenv sequence entries must be strings");
            }
            if !silly::valid_request_env_name(yaml_text(doc, item)) {
                return compile_error(result, doc, item, "invalid request environment variable name");
            }
            edge = doc.edges[edge].next;
        }
        return true;
    }
    return compile_error(result, doc, node, "unsetenv requires a string or sequence of strings");
}

fn validate_ext_setenv(doc: YamlDocument&, node: i64, result: ConfigResult&) -> bool {
    if !is_mapping(doc, node) {
        return compile_error(result, doc, node, "setenv requires a mapping of name to string value");
    }
    var edge = doc.nodes[node].first;
    while edge >= 0 {
        let key = doc.edges[edge].key;
        let val = doc.edges[edge].value;
        if !is_string(doc, key) {
            return compile_error(result, doc, key, "setenv keys must be strings");
        }
        if !is_string(doc, val) {
            return compile_error(result, doc, val, "setenv values must be strings");
        }
        if !silly::valid_request_env_name(yaml_text(doc, key)) {
            return compile_error(result, doc, key, "invalid request environment variable name");
        }
        if !silly::valid_request_env_value(yaml_text(doc, val)) {
            return compile_error(result, doc, val, "invalid request environment variable value");
        }
        edge = doc.edges[edge].next;
    }
    return true;
}

fn read_custom_handler_block(doc: YamlDocument&, id: i64, entries: silly::StaticExtension[>..]&,
    result: ConfigResult&) -> bool {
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
        if set_node >= 0 && !validate_ext_setenv(doc, set_node, result) {
            return false;
        }
        let unset_node = member(doc, id, "unsetenv");
        if unset_node >= 0 && !validate_ext_unsetenv(doc, unset_node, result) {
            return false;
        }
        let selector = member(doc, id, "extension");
        if selector < 0 {
            return compile_error(result, doc, id, "file.custom-handler requires extension");
        }
        let handler = member(doc, id, "silly.file");
        if !is_scalar(doc, handler) {
            return compile_error(result, doc, id, "file.custom-handler requires silly.file");
        }
        let media = yaml_text(doc, handler);
        if media.len > 480 || !silly::valid_body_type(media) {
            return compile_error(result, doc, handler, "invalid silly.file media type");
        }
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

fn read_custom_handlers(doc: YamlDocument&, id: i64, settings: Settings&, result: ConfigResult&) -> bool {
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
            var block_entries: silly::StaticExtension[>..] = [];
            let entry = doc.edges[edge].value;
            if !read_custom_handler_block(doc, entry, block_entries, result) {
                return false;
            }
            if !apply_custom_handler_rules(settings, block_entries)
                || !apply_block_env(doc, entry, block_entries, settings) {
                    return compile_error(result, doc, entry, "file.custom-handler rule or env budget exceeded");
            }
            for rule in block_entries {
                local.push(rule);
            }
            edge = doc.edges[edge].next;
        }
        return merge_custom_handler_entries(doc, id, local, settings, result);
    }
    if !read_custom_handler_block(doc, id, local, result) {
        return false;
    }
    return merge_custom_handler_entries(doc, id, local, settings, result)
        && apply_custom_handler_rules(settings, local)
        && apply_block_env(doc, id, local, settings);
}
