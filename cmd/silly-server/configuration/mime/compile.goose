namespace standalone;

import silly from "../../../..";

import config;
import configuration.custom_handler.compile;
import configuration.mime.parse;
import configuration.types;
import yaml.reader;

fn ensure_mime_map(settings: Settings&, is_settypes: bool) {
    if !settings.mime_customized {
        settings.mime_map = if is_settypes {
            silly::mime_map_empty()
        } else {
            silly::mime_map_default()
        };
        settings.mime_customized = true;
    } else if is_settypes {
        silly::mime_map_clear(settings.mime_map);
    }
}

fn read_mime_directives(doc: YamlDocument&, id: i64, settings: Settings&, result: ConfigResult&) -> bool {
    var edge = doc.nodes[id].first;
    while edge >= 0 {
        let item = doc.edges[edge];
        let k = yaml_text(doc, item.key);
        if k == "file.mime.settypes" {
            ensure_mime_map(settings, true);
            if !parse_mime_types_mapping(doc, item.value, settings.mime_map, result) {
                return false;
            }
            sync_ext_map_on_mime_settypes(settings);
        } else if k == "file.mime.addtypes" {
            ensure_mime_map(settings, false);
            if !parse_mime_types_mapping(doc, item.value, settings.mime_map, result) {
                return false;
            }
            sync_ext_map_on_mime_keys(doc, item.value, settings, true);
        } else if k == "file.mime.removetypes" {
            ensure_mime_map(settings, false);
            if !parse_mime_removetypes(doc, item.value, settings.mime_map, result) {
                return false;
            }
            sync_ext_map_on_mime_keys(doc, item.value, settings, false);
        } else if k == "file.mime.setdefaulttype" {
            ensure_mime_map(settings, false);
            if !parse_mime_setdefaulttype(doc, item.value, settings.mime_map, result) {
                return false;
            }
        }
        edge = item.next;
    }
    return true;
}

fn retain_mime_map(
    config: Config&,
    action: ActionConfig&,
    settings: Settings&,
    doc: YamlDocument&,
    id: i64,
    result: ConfigResult&,
) -> bool {
    if !settings.mime_customized {
        action.mime_map_id = -1;
        return true;
    }
    let compiled = silly::mime_map_compile(settings.mime_map);
    for i in config.mime_maps.len {
        let span = config.mime_maps[i];
        let existing = silly::CompiledMimeMap {
            entries: config.mime_entries[span.entry_start..span.entry_start + span.entry_count],
            default_type: config.mime_maps[i].default_type[..],
            default_attributes: span.default_attributes,
        };
        if silly::mime_map_equal(existing, compiled) {
            action.mime_map_id = i;
            return true;
        }
    }
    if config.mime_maps.len >= CONFIG_MIME_MAPS_MAX {
        return compile_error(result, doc, id, "mime map budget exceeded");
    }
    if config.mime_entries.len + compiled.entries.len > CONFIG_MIME_ENTRIES_TOTAL_MAX {
        return compile_error(result, doc, id, "total mime entries budget exceeded");
    }
    var span = CompiledMimeSpan {
        entry_start: config.mime_entries.len,
        entry_count: compiled.entries.len,
        default_attributes: compiled.default_attributes,
    };
    span.default_type.append(compiled.default_type);
    config.mime_entries.append(compiled.entries);
    config.mime_maps.push(span);
    action.mime_map_id = config.mime_maps.len - 1;
    return true;
}
