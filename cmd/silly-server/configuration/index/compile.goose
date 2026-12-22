namespace standalone;

import silly from "../../../..";

import config;
import configuration.index.parse;
import configuration.types;
import yaml.reader;

fn read_index_directive(doc: YamlDocument&, id: i64, settings: Settings&, result: ConfigResult&) -> bool {
    var edge = doc.nodes[id].first;
    while edge >= 0 {
        let item = doc.edges[edge];
        if yaml_text(doc, item.key) == "file.index" {
            settings.index_list = silly::index_list_empty();
            settings.index_customized = true;
            if !parse_index_directive(doc, item.value, settings.index_list, result) {
                return false;
            }
        }
        edge = item.next;
    }
    return true;
}

fn retain_index_list(
    config: Config&,
    action: ActionConfig&,
    settings: Settings&,
    doc: YamlDocument&,
    id: i64,
    result: ConfigResult&,
) -> bool {
    if !settings.index_customized {
        action.index_list_id = -1;
        return true;
    }
    if settings.index_list.entries.len == 0 {
        action.index_list_id = -2;
        return true;
    }
    let compiled = silly::index_list_compile(settings.index_list);
    for i in config.index_lists.len {
        let span = config.index_lists[i];
        let existing = config.index_entries[span.entry_start..span.entry_start + span.entry_count];
        if silly::index_list_equal(existing, compiled.entries) {
            action.index_list_id = i;
            return true;
        }
    }
    if config.index_lists.len >= CONFIG_INDEX_LISTS_MAX {
        return compile_error(result, doc, id, "index list budget exceeded");
    }
    if config.index_entries.len + compiled.entries.len > CONFIG_INDEX_ENTRIES_TOTAL_MAX {
        return compile_error(result, doc, id, "total index entries budget exceeded");
    }
    let span = CompiledIndexSpan {
        entry_start: config.index_entries.len,
        entry_count: compiled.entries.len,
    };
    config.index_entries.append(compiled.entries);
    config.index_lists.push(span);
    action.index_list_id = config.index_lists.len - 1;
    return true;
}

fn apply_mount_index_list(
    mount: silly::FileMount&,
    index_lists: CompiledIndexSpan[:],
    index_entries: silly::IndexEntry[:],
) {
    let id = mount.index_list_id;
    if id == -1 {
        mount.index_files = silly::DEFAULT_COMPILED_INDEX_LIST;
        return;
    }
    if id == -2 {
        mount.index_files = silly::EMPTY_COMPILED_INDEX_LIST;
        return;
    }
    if id >= 0 && id < index_lists.len {
        let span = index_lists[id];
        var compiled = silly::CompiledIndexList {
        };
        for j in span.entry_count {
            compiled.entries.push(index_entries[span.entry_start + j]);
        }
        mount.index_files = compiled;
    }
}
