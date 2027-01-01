namespace standalone;

import silly from "../../../..";

import config;
import configuration.members;
import configuration.request_env.types;
import configuration.types;
import yaml.reader;

fn ensure_ext_map(settings: Settings&) {
    if !settings.ext_customized {
        settings.ext_map = silly::extension_handler_map_empty();
        settings.ext_customized = true;
    }
}

fn apply_custom_handler_rules(settings: Settings&, rules: const silly::StaticExtension[:]) -> bool {
    ensure_ext_map(settings);
    for rule in rules {
        let selector = if rule.suffix.len == 0 {
            "default"
        } else {
            rule.suffix[..]
        };
        let err = silly::extension_handler_add_static(settings.ext_map, selector, rule.media);
        if err != silly::ExtensionHandlerError.Ok {
            return false;
        }
    }
    return true;
}

fn apply_custom_handler_dynamic_rules(settings: Settings&, rules: const silly::StaticExtension[:],
    handler_id: i64) -> bool {
        ensure_ext_map(settings);
        for rule in rules {
            let selector = if rule.suffix.len == 0 {
                "default"
            } else {
                rule.suffix[..]
            };
            let err = silly::extension_handler_add_dynamic(settings.ext_map, selector, handler_id);
            if err != silly::ExtensionHandlerError.Ok {
                return false;
            }
        }
        return true;
    }

fn sync_ext_map_on_mime_settypes(settings: Settings&) {
    if settings.ext_customized {
        silly::extension_handler_clear_non_default(settings.ext_map);
    }
}

fn remove_ext_scalar(raw: const u8[:], settings: Settings&) {
    if raw.len == 0 {
        return;
    }
    if raw[0] != '.' {
        if raw.len >= 128 {
            return;
        }
        var selector: u8[..128] = [];
        selector.push('.');
        selector.append(raw);
        let _ = silly::extension_handler_remove(settings.ext_map, selector[..]);
        return;
    }
    let _ = silly::extension_handler_remove(settings.ext_map, raw);
}

fn remove_ext_from_node(doc: YamlDocument&, node_id: i64, settings: Settings&) {
    if node_id < 0 {
        return;
    }
    if is_scalar(doc, node_id) {
        remove_ext_scalar(yaml_text(doc, node_id), settings);
        return;
    }
    if is_sequence(doc, node_id) {
        var edge = doc.nodes[node_id].first;
        while edge >= 0 {
            let item = doc.edges[edge].value;
            if is_scalar(doc, item) {
                remove_ext_scalar(yaml_text(doc, item), settings);
            }
            edge = doc.edges[edge].next;
        }
    }
}

fn sync_ext_map_on_mime_keys(
    doc: YamlDocument&,
    node_id: i64,
    settings: Settings&,
    is_mapping_node: bool,
) {
    if !settings.ext_customized || node_id < 0 {
        return;
    }
    if !is_mapping_node {
        remove_ext_from_node(doc, node_id, settings);
        return;
    }
    var edge = doc.nodes[node_id].first;
    while edge >= 0 {
        let val = doc.edges[edge].value;
        if is_mapping(doc, val) {
            remove_ext_from_node(doc, member(doc, val, "extensions"), settings);
        } else {
            remove_ext_from_node(doc, val, settings);
        }
        edge = doc.edges[edge].next;
    }
}

fn apply_block_env(
    doc: YamlDocument&,
    block_id: i64,
    rules: const silly::StaticExtension[:],
    settings: Settings&,
) -> bool {
    let unset_id = member(doc, block_id, "unsetenv");
    let set_id = member(doc, block_id, "setenv");
    if unset_id < 0 && set_id < 0 {
        return true;
    }
    for rule in rules {
        let selector = if rule.suffix.len == 0 {
            "default"
        } else {
            rule.suffix[..]
        };
        if unset_id >= 0 && is_scalar(doc, unset_id) {
            let err = silly::extension_handler_add_env(settings.ext_map, selector, true, yaml_text(doc, unset_id), "");
            if err != silly::ExtensionHandlerError.Ok {
                return false;
            }
        } else if unset_id >= 0 && is_sequence(doc, unset_id) {
            var edge = doc.nodes[unset_id].first;
            while edge >= 0 {
                let err = silly::extension_handler_add_env(
                    settings.ext_map,
                    selector,
                    true,
                    yaml_text(doc, doc.edges[edge].value),
                    "",
                );
                if err != silly::ExtensionHandlerError.Ok {
                    return false;
                }
                edge = doc.edges[edge].next;
            }
        }
        if set_id >= 0 && is_mapping(doc, set_id) {
            var edge = doc.nodes[set_id].first;
            while edge >= 0 {
                let err = silly::extension_handler_add_env(
                    settings.ext_map,
                    selector,
                    false,
                    yaml_text(doc, doc.edges[edge].key),
                    yaml_text(doc, doc.edges[edge].value),
                );
                if err != silly::ExtensionHandlerError.Ok {
                    return false;
                }
                edge = doc.edges[edge].next;
            }
        }
    }
    return true;
}

fn same_compiled_extension_span(
    config: Config&,
    span: CompiledExtensionSpan&,
    compiled: silly::CompiledExtensionMap&,
) -> bool {
    if span.has_dynamic != compiled.has_dynamic
        || span.default_index != compiled.default_index
        || span.entry_count != compiled.entries.len
        || span.env_rule_count != compiled.env_rules.len
        || span.env_byte_count != compiled.env_bytes.len {
            return false;
    }
    for i in span.entry_count {
        let a = config.ext_entries[span.entry_start + i];
        let b = compiled.entries[i];
        if a.suffix != b.suffix
            || a.kind != b.kind
            || a.media != b.media
            || a.handler_id != b.handler_id
            || a.env_start != b.env_start
            || a.env_count != b.env_count {
                return false;
        }
    }
    for i in span.env_rule_count {
        let a = config.ext_env_rules[span.env_rule_start + i];
        let b = compiled.env_rules[i];
        if a.unset != b.unset
            || a.name_off != b.name_off
            || a.name_len != b.name_len
            || a.val_off != b.val_off
            || a.val_len != b.val_len {
                return false;
        }
    }
    for i in span.env_byte_count {
        if config.ext_env_bytes[span.env_byte_start + i] != compiled.env_bytes[i] {
            return false;
        }
    }
    return true;
}

fn retain_compiled_extensions(
    config: Config&,
    action: ActionConfig&,
    settings: Settings&,
    doc: YamlDocument&,
    id: i64,
    result: ConfigResult&,
) -> bool {
    if !settings.ext_customized {
        action.ext_map_id = -1;
        return true;
    }
    var compiled = silly::extension_handler_map_compile(settings.ext_map);
    for i in config.ext_maps.len {
        if same_compiled_extension_span(config, config.ext_maps[i], compiled) {
            action.ext_map_id = i;
            return true;
        }
    }
    if config.ext_maps.len >= CONFIG_EXTENSION_SCOPE_MAX
        || config.ext_entries.len + compiled.entries.len > CONFIG_EXTENSIONS_MAX
        || config.ext_env_rules.len + compiled.env_rules.len > CONFIG_ENV_RULES_MAX
        || config.ext_env_bytes.len + compiled.env_bytes.len > CONFIG_ENV_BYTES_MAX {
            return compile_error(result, doc, id, "compiled extension budget exceeded");
    }
    let span = CompiledExtensionSpan {
        entry_start: config.ext_entries.len,
        entry_count: compiled.entries.len,
        env_rule_start: config.ext_env_rules.len,
        env_rule_count: compiled.env_rules.len,
        env_byte_start: config.ext_env_bytes.len,
        env_byte_count: compiled.env_bytes.len,
        has_dynamic: compiled.has_dynamic,
        default_index: compiled.default_index,
    };
    config.ext_entries.append(compiled.entries);
    config.ext_env_rules.append(compiled.env_rules);
    config.ext_env_bytes.append(compiled.env_bytes);
    config.ext_maps.push(span);
    action.ext_map_id = config.ext_maps.len - 1;
    return true;
}

fn copy_ext(
    config: Config&,
    extensions: silly::StaticExtension[>..]&,
    mime_maps: CompiledMimeSpan[>..]&,
    mime_entries: silly::MimeEntry[>..]&,
) {
    extensions.append(config.extensions);
    mime_maps.append(config.mime_maps);
    mime_entries.append(config.mime_entries);
}

fn copy_ext_maps(
    config: Config&,
    ext_maps: CompiledExtensionSpan[>..]&,
    ext_entries: silly::ExtensionHandlerEntry[>..]&,
    ext_env_rules: silly::ExtensionEnvRule[>..]&,
    ext_env_bytes: u8[>..]&,
) {
    ext_maps.append(config.ext_maps);
    ext_entries.append(config.ext_entries);
    ext_env_rules.append(config.ext_env_rules);
    ext_env_bytes.append(config.ext_env_bytes);
}
