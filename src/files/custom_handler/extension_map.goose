namespace silly;

import .extension_types;
import src.policy.request_env.request_env_types;

fn extension_ascii_lower(ch: u8) -> u8 {
    if ch >= 'A' && ch <= 'Z' {
        return ch + ('a' - 'A');
    }
    return ch;
}

fn extension_cmp_bytes(a: const u8[:], b: const u8[:]) -> i32 {
    var min_len = a.len;
    if b.len < min_len {
        min_len = b.len;
    }
    for i in min_len {
        if a[i] < b[i] {
            return -1;
        }
        if a[i] > b[i] {
            return 1;
        }
    }
    if a.len < b.len {
        return -1;
    }
    if a.len > b.len {
        return 1;
    }
    return 0;
}

fn extension_handler_map_empty() -> ExtensionHandlerMap {
    return ExtensionHandlerMap {
        entries: [],
        env_rules: [],
        env_bytes: [],
    };
}

fn extension_handler_map_clone(src: const ExtensionHandlerMap&) -> ExtensionHandlerMap {
    var out = extension_handler_map_empty();
    for i in src.entries.len {
        out.entries.append([src.entries[i]]);
    }
    for i in src.env_rules.len {
        out.env_rules.append([src.env_rules[i]]);
    }
    for i in src.env_bytes.len {
        out.env_bytes.append([src.env_bytes[i]]);
    }
    return out;
}

fn extension_normalize_selector(selector: const u8[:], out: u8[..256]&) -> bool {
    out.clear();
    if extension_cmp_bytes(selector, "default") == 0 {
        return true;
    }
    if selector.len < 2 || selector.len > EXTENSION_SUFFIX_BYTES_MAX {
        return false;
    }
    if selector[0] != '.' {
        return false;
    }
    out.append(['.']);
    for i in 1..selector.len {
        let ch = selector[i];
        if ch <= 0x20 || ch >= 0x7F {
            out.clear();
            return false;
        }
        if ch == '/' || ch == '\\' || ch == '.' {
            out.clear();
            return false;
        }
        out.append([extension_ascii_lower(ch)]);
    }
    return true;
}

fn extension_find_entry(map: const ExtensionHandlerMap&, suffix: const u8[:]) -> i64 {
    for i in map.entries.len {
        if extension_cmp_bytes(map.entries[i].suffix, suffix) == 0 {
            return i;
        }
    }
    return -1;
}

fn extension_handler_add_static(
    map: ExtensionHandlerMap&,
    selector: const u8[:],
    media: const u8[:]
) -> ExtensionHandlerError {
    var suffix: u8[..256] = [];
    if !extension_normalize_selector(selector, suffix) {
        return ExtensionHandlerError.InvalidSelector;
    }
    if media.len == 0 || media.len > EXTENSION_MEDIA_BYTES_MAX {
        return ExtensionHandlerError.InvalidMedia;
    }
    var media_buf: u8[..480] = [];
    for i in media.len {
        media_buf.append([media[i]]);
    }
    let idx = extension_find_entry(map, suffix);
    if idx >= 0 {
        map.entries[idx].kind = ExtensionHandlerKind.StaticMedia;
        map.entries[idx].media = media_buf;
        map.entries[idx].handler_id = -1;
        return ExtensionHandlerError.Ok;
    }
    if map.entries.len >= EXTENSION_ENTRIES_MAX {
        return ExtensionHandlerError.TooManyEntries;
    }
    var entry = ExtensionHandlerEntry {
        suffix: [],
        kind: ExtensionHandlerKind.StaticMedia,
        media: [],
        handler_id: -1,
        env_start: 0,
        env_count: 0,
    };
    for i in suffix.len {
        entry.suffix.append([suffix[i]]);
    }
    for i in media.len {
        entry.media.append([media[i]]);
    }
    map.entries.append([entry]);
    return ExtensionHandlerError.Ok;
}

fn extension_handler_add_dynamic(
    map: ExtensionHandlerMap&,
    selector: const u8[:],
    handler_id: i64
) -> ExtensionHandlerError {
    var suffix: u8[..256] = [];
    if !extension_normalize_selector(selector, suffix) {
        return ExtensionHandlerError.InvalidSelector;
    }
    let idx = extension_find_entry(map, suffix);
    if idx >= 0 {
        map.entries[idx].kind = ExtensionHandlerKind.Dynamic;
        map.entries[idx].media.clear();
        map.entries[idx].handler_id = handler_id;
        return ExtensionHandlerError.Ok;
    }
    if map.entries.len >= EXTENSION_ENTRIES_MAX {
        return ExtensionHandlerError.TooManyEntries;
    }
    map.entries.append([
        ExtensionHandlerEntry {
            suffix: suffix,
            kind: ExtensionHandlerKind.Dynamic,
            media: [],
            handler_id: handler_id,
            env_start: 0,
            env_count: 0,
        }
        ]);
    return ExtensionHandlerError.Ok;
}

fn extension_handler_set_env_span(
    map: ExtensionHandlerMap&,
    selector: const u8[:],
    env_start: i64,
    env_count: i64
) -> ExtensionHandlerError {
    var suffix: u8[..256] = [];
    if !extension_normalize_selector(selector, suffix) {
        return ExtensionHandlerError.InvalidSelector;
    }
    let idx = extension_find_entry(map, suffix);
    if idx < 0 {
        return ExtensionHandlerError.InvalidSelector;
    }
    map.entries[idx].env_start = env_start;
    map.entries[idx].env_count = env_count;
    return ExtensionHandlerError.Ok;
}

fn extension_handler_add_env(
    map: ExtensionHandlerMap&,
    selector: const u8[:],
    unset: bool,
    name: const u8[:],
    value: const u8[:]
) -> ExtensionHandlerError {
    if !valid_request_env_name(name) {
        return ExtensionHandlerError.InvalidEnv;
    }
    if !unset && !valid_request_env_value(value) {
        return ExtensionHandlerError.InvalidEnv;
    }
    var suffix: u8[..256] = [];
    if !extension_normalize_selector(selector, suffix) {
        return ExtensionHandlerError.InvalidSelector;
    }
    let idx = extension_find_entry(map, suffix);
    if idx < 0 {
        return ExtensionHandlerError.InvalidSelector;
    }
    let existing_count = map.entries[idx].env_count;
    var extra_rules: i64 = 1;
    if existing_count > 0 && map.entries[idx].env_start + existing_count != map.env_rules.len {
        extra_rules += existing_count;
    }
    if map.env_rules.len + extra_rules > EXTENSION_ENV_RULES_MAX {
        return ExtensionHandlerError.TooManyEnvRules;
    }
    let needed_bytes = name.len + (if unset {
        0
    } else {
        value.len
    });
    if map.env_bytes.len + needed_bytes > EXTENSION_ENV_BYTES_MAX {
        return ExtensionHandlerError.EnvBytesOverflow;
    }
    if extra_rules > 1 {
        let old_start = map.entries[idx].env_start;
        map.entries[idx].env_start = map.env_rules.len;
        for i in existing_count {
            map.env_rules.append([map.env_rules[old_start + i]]);
        }
    } else if existing_count == 0 {
        map.entries[idx].env_start = map.env_rules.len;
    }
    let name_off = map.env_bytes.len;
    for i in name.len {
        map.env_bytes.append([name[i]]);
    }
    let val_off = map.env_bytes.len;
    var val_len: i64 = 0;
    if !unset {
        val_len = value.len;
        for i in value.len {
            map.env_bytes.append([value[i]]);
        }
    }
    map.env_rules.append([
        ExtensionEnvRule {
            unset: unset,
            name_off: name_off,
            name_len: name.len,
            val_off: val_off,
            val_len: val_len,
        }
        ]);
    map.entries[idx].env_count += 1;
    return ExtensionHandlerError.Ok;
}

fn extension_handler_remove(map: ExtensionHandlerMap&, selector: const u8[:]) -> bool {
    var suffix: u8[..256] = [];
    if !extension_normalize_selector(selector, suffix) {
        return false;
    }
    let idx = extension_find_entry(map, suffix);
    if idx < 0 {
        return false;
    }
    var i = idx;
    while i + 1 < map.entries.len {
        map.entries[i] = map.entries[i + 1];
        i += 1;
    }
    map.entries.pop();
    return true;
}

fn extension_handler_clear_non_default(map: ExtensionHandlerMap&) {
    var def_idx: i64 = -1;
    for i in map.entries.len {
        if map.entries[i].suffix.len == 0 {
            def_idx = i;
            break;
        }
    }
    if def_idx >= 0 {
        let def_entry = map.entries[def_idx];
        map.entries.clear();
        map.entries.append([def_entry]);
    } else {
        map.entries.clear();
    }
}

fn compiled_extension_map_from_slices(
    entries: const ExtensionHandlerEntry[:],
    env_rules: const ExtensionEnvRule[:],
    env_bytes: const u8[:]
) -> CompiledExtensionMap {
    var default_index: i64 = -1;
    if entries.len > 0 && entries[0].suffix.len == 0 {
        default_index = 0;
    }
    var has_dynamic = false;
    for k in entries.len {
        if entries[k].kind == ExtensionHandlerKind.Dynamic {
            has_dynamic = true;
            break;
        }
    }
    return CompiledExtensionMap {
        entries: entries,
        env_rules: env_rules,
        env_bytes: env_bytes,
        has_dynamic: has_dynamic,
        default_index: default_index,
    };
}

fn extension_handler_map_compile(map: ExtensionHandlerMap&) -> CompiledExtensionMap {
    var i: i64 = 1;
    while i < map.entries.len {
        let key = map.entries[i];
        var j = i;
        while j > 0 && extension_cmp_bytes(map.entries[j - 1].suffix, key.suffix) > 0 {
            map.entries[j] = map.entries[j - 1];
            j -= 1;
        }
        map.entries[j] = key;
        i += 1;
    }
    return compiled_extension_map_from_slices(map.entries, map.env_rules, map.env_bytes);
}
