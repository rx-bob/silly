namespace silly;

import .mime_defaults;
import .mime_types;

fn mime_bytes_less(a: const u8[:], b: const u8[:]) -> bool {
    var min_len = a.len;
    if b.len < min_len {
        min_len = b.len;
    }
    for i in min_len {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    return a.len < b.len;
}

fn mime_bytes_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in a.len {
        if a[i] != b[i] {
            return false;
        }
    }
    return true;
}

fn mime_copy_ext(src: const u8[:], dst: u8[..64]&) {
    dst.clear();
    if src.len > 0 {
        dst.append(src);
    }
}

fn mime_copy_media_type(src: const u8[:], dst: u8[..256]&) {
    dst.clear();
    if src.len > 0 {
        dst.append(src);
    }
}

fn mime_map_empty(default_type: const u8[:] = DEFAULT_MIME_TYPE) -> MimeMap {
    var map = MimeMap {
        entries: [],
        default_type: [],
        default_attributes: MimeAttributes {
            is_compressible: false,
            priority: MimePriority.Normal
        },
        limits: MimeMapLimits {
        },
        sorted: true,
    };
    if mime_valid_media_type(default_type) {
        mime_copy_media_type(default_type, map.default_type);
        map.default_attributes = default_mime_attributes(default_type);
    } else {
        mime_copy_media_type(DEFAULT_MIME_TYPE, map.default_type);
    }
    return map;
}

fn mime_map_default() -> MimeMap {
    var map = mime_map_empty(DEFAULT_MIME_TYPE);
    for i in DEFAULT_MIME_COUNT {
        let def = default_mime_entry(i);
        var entry = MimeEntry {
            extension: [],
            media_type: [],
            attributes: def.attributes,
        };
        mime_copy_ext(def.extension, entry.extension);
        mime_copy_media_type(def.media_type, entry.media_type);
        map.entries.append([entry]);
    }
    map.sorted = true;
    return map;
}

fn mime_map_clone(parent: MimeMap&) -> MimeMap {
    var child = MimeMap {
        entries: [],
        default_type: [],
        default_attributes: parent.default_attributes,
        limits: parent.limits,
        sorted: parent.sorted,
    };
    mime_copy_media_type(parent.default_type[..], child.default_type);
    for src in parent.entries {
        var entry = MimeEntry {
            extension: [],
            media_type: [],
            attributes: src.attributes,
        };
        mime_copy_ext(src.extension[..], entry.extension);
        mime_copy_media_type(src.media_type[..], entry.media_type);
        child.entries.append([entry]);
    }
    return child;
}

fn mime_map_add_with_attributes(
    map: MimeMap&,
    ext: const u8[:],
    media_type: const u8[:],
    attributes: MimeAttributes,
) -> MimeError {
    var norm_ext: u8[..64] = [];
    if !mime_normalize_extension(ext, norm_ext) {
        return MimeError.InvalidExtension;
    }
    if !mime_valid_media_type(media_type) {
        return MimeError.InvalidMediaType;
    }
    for i in map.entries.len {
        if mime_bytes_eq(map.entries[i].extension[..], norm_ext[..]) {
            mime_copy_media_type(media_type, map.entries[i].media_type);
            map.entries[i].attributes = attributes;
            return MimeError.None;
        }
    }
    if map.entries.len >= map.limits.entries_max {
        return MimeError.EntryLimit;
    }
    var entry = MimeEntry {
        extension: [],
        media_type: [],
        attributes: attributes,
    };
    mime_copy_ext(norm_ext[..], entry.extension);
    mime_copy_media_type(media_type, entry.media_type);
    map.entries.append([entry]);
    map.sorted = false;
    return MimeError.None;
}

fn mime_map_add(map: MimeMap&, ext: const u8[:], media_type: const u8[:]) -> MimeError {
    return mime_map_add_with_attributes(map, ext, media_type, default_mime_attributes(media_type));
}

fn mime_map_remove(map: MimeMap&, ext: const u8[:]) -> MimeError {
    var norm_ext: u8[..64] = [];
    if !mime_normalize_extension(ext, norm_ext) {
        return MimeError.InvalidExtension;
    }
    for i in map.entries.len {
        if mime_bytes_eq(map.entries[i].extension[..], norm_ext[..]) {
            var j = i;
            while j + 1 < map.entries.len {
                map.entries[j] = map.entries[j + 1];
                j += 1;
            }
            map.entries.pop();
            return MimeError.None;
        }
    }
    return MimeError.None;
}

fn mime_map_clear(map: MimeMap&) {
    map.entries.clear();
    map.sorted = true;
}

fn mime_map_set_default_type_with_attributes(
    map: MimeMap&,
    media_type: const u8[:],
    attributes: MimeAttributes,
) -> MimeError {
    if !mime_valid_media_type(media_type) {
        return MimeError.InvalidMediaType;
    }
    mime_copy_media_type(media_type, map.default_type);
    map.default_attributes = attributes;
    return MimeError.None;
}

fn mime_map_set_default_type(map: MimeMap&, media_type: const u8[:]) -> MimeError {
    return mime_map_set_default_type_with_attributes(map, media_type, default_mime_attributes(media_type));
}

fn mime_map_sort(map: MimeMap&) {
    if map.sorted || map.entries.len <= 1 {
        map.sorted = true;
        return;
    }
    var i: i64 = 1;
    while i < map.entries.len {
        let key = map.entries[i];
        var j = i;
        while j > 0 && mime_bytes_less(key.extension[..], map.entries[j - 1].extension[..]) {
            map.entries[j] = map.entries[j - 1];
            j -= 1;
        }
        map.entries[j] = key;
        i += 1;
    }
    map.sorted = true;
}

fn mime_map_compile(map: MimeMap&) -> CompiledMimeMap {
    mime_map_sort(map);
    return CompiledMimeMap {
        entries: map.entries[..],
        default_type: map.default_type[..],
        default_attributes: map.default_attributes,
    };
}

fn mime_map_equal(a: CompiledMimeMap, b: CompiledMimeMap) -> bool {
    if a.entries.len != b.entries.len {
        return false;
    }
    if !mime_bytes_eq(a.default_type, b.default_type) {
        return false;
    }
    if a.default_attributes.is_compressible != b.default_attributes.is_compressible {
        return false;
    }
    if a.default_attributes.priority != b.default_attributes.priority {
        return false;
    }
    for i in a.entries.len {
        if !mime_bytes_eq(a.entries[i].extension[..], b.entries[i].extension[..]) {
            return false;
        }
        if !mime_bytes_eq(a.entries[i].media_type[..], b.entries[i].media_type[..]) {
            return false;
        }
        if a.entries[i].attributes.is_compressible != b.entries[i].attributes.is_compressible {
            return false;
        }
        if a.entries[i].attributes.priority != b.entries[i].attributes.priority {
            return false;
        }
    }
    return true;
}
