namespace silly;

import .mime_defaults;
import .mime_map;
import .mime_types;

fn mime_hex_nibble(byte: u8) -> i32 {
    if byte >= '0' && byte <= '9' {
        return byte - '0';
    }
    if byte >= 'a' && byte <= 'f' {
        return byte - 'a' + 10;
    }
    if byte >= 'A' && byte <= 'F' {
        return byte - 'A' + 10;
    }
    return -1;
}

fn mime_cmp_bytes(a: const u8[:], b: const u8[:]) -> i32 {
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

fn mime_extract_extension(path: const u8[:], out: u8[..64]&) -> bool {
    out.clear();
    var seen_dot = false;
    var overflow = false;
    var i: i64 = 0;
    while i < path.len {
        var ch = path[i];
        if ch == '?' {
            break;
        }
        if ch == '%' && i + 2 < path.len {
            let hi = mime_hex_nibble(path[i + 1]);
            let lo = mime_hex_nibble(path[i + 2]);
            if hi >= 0 && lo >= 0 {
                ch = ((hi << 4) | lo) as u8;
                i += 2;
            }
        }
        if ch == '/' {
            out.clear();
            seen_dot = false;
            overflow = false;
            i += 1;
            continue;
        }
        if ch == '.' {
            out.clear();
            seen_dot = true;
            overflow = false;
            i += 1;
            continue;
        }
        if seen_dot {
            if out.len >= 64 {
                overflow = true;
            } else {
                out.append([mime_ascii_lower(ch)]);
            }
        }
        i += 1;
    }
    if !seen_dot || overflow || out.len == 0 {
        out.clear();
        return false;
    }
    return true;
}

fn mime_bsearch_defaults(ext: const u8[:]) -> i64 {
    var lo: i64 = 0;
    var hi: i64 = DEFAULT_MIME_COUNT;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let cmp = mime_cmp_bytes(ext, default_mime_entry(mid).extension);
        if cmp == 0 {
            return mid;
        }
        if cmp < 0 {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    return -1;
}

fn mime_lookup_default_at(idx: i64) -> MimeLookupResult {
    if idx < DEFAULT_MIME_ENTRIES_HEAD.len {
        return MimeLookupResult {
            media_type: DEFAULT_MIME_ENTRIES_HEAD[idx].media_type,
            attributes: DEFAULT_MIME_ENTRIES_HEAD[idx].attributes,
            matched: true,
        };
    }
    let tail_idx = idx - DEFAULT_MIME_ENTRIES_HEAD.len;
    return MimeLookupResult {
        media_type: DEFAULT_MIME_ENTRIES_TAIL[tail_idx].media_type,
        attributes: DEFAULT_MIME_ENTRIES_TAIL[tail_idx].attributes,
        matched: true,
    };
}

fn mime_lookup_default_ext(ext: const u8[:]) -> MimeLookupResult {
    var norm: u8[..64] = [];
    if mime_normalize_extension(ext, norm) {
        let idx = mime_bsearch_defaults(norm[..]);
        if idx >= 0 {
            return mime_lookup_default_at(idx);
        }
    }
    return MimeLookupResult {
        media_type: DEFAULT_MIME_TYPE,
        attributes: MimeAttributes {
            is_compressible: false,
            priority: MimePriority.Normal
        },
        matched: false,
    };
}

fn mime_lookup_default_path(path: const u8[:]) -> MimeLookupResult {
    var ext: u8[..64] = [];
    if mime_extract_extension(path, ext) {
        let idx = mime_bsearch_defaults(ext[..]);
        if idx >= 0 {
            return mime_lookup_default_at(idx);
        }
    }
    return MimeLookupResult {
        media_type: DEFAULT_MIME_TYPE,
        attributes: MimeAttributes {
            is_compressible: false,
            priority: MimePriority.Normal
        },
        matched: false,
    };
}

fn mime_bsearch_compiled(compiled: CompiledMimeMap, ext: const u8[:]) -> i64 {
    var lo: i64 = 0;
    var hi: i64 = compiled.entries.len;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let cmp = mime_cmp_bytes(ext, compiled.entries[mid].extension[..]);
        if cmp == 0 {
            return mid;
        }
        if cmp < 0 {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    return -1;
}

fn mime_lookup_ext_index(compiled: CompiledMimeMap, ext: const u8[:]) -> i64 {
    var norm: u8[..64] = [];
    if !mime_normalize_extension(ext, norm) {
        return -1;
    }
    return mime_bsearch_compiled(compiled, norm[..]);
}

fn mime_lookup_ext(compiled: CompiledMimeMap, ext: const u8[:]) -> MimeLookupResult {
    let idx = mime_lookup_ext_index(compiled, ext);
    if idx >= 0 {
        return MimeLookupResult {
            media_type: compiled.entries[idx].media_type[..],
            attributes: compiled.entries[idx].attributes,
            matched: true,
        };
    }
    return MimeLookupResult {
        media_type: compiled.default_type,
        attributes: compiled.default_attributes,
        matched: false,
    };
}

fn mime_lookup_path_index(compiled: CompiledMimeMap, path: const u8[:]) -> i64 {
    var ext: u8[..64] = [];
    if !mime_extract_extension(path, ext) {
        return -1;
    }
    return mime_bsearch_compiled(compiled, ext[..]);
}

fn mime_lookup_path(compiled: CompiledMimeMap, path: const u8[:]) -> MimeLookupResult {
    let idx = mime_lookup_path_index(compiled, path);
    if idx >= 0 {
        return MimeLookupResult {
            media_type: compiled.entries[idx].media_type[..],
            attributes: compiled.entries[idx].attributes,
            matched: true,
        };
    }
    return MimeLookupResult {
        media_type: compiled.default_type,
        attributes: compiled.default_attributes,
        matched: false,
    };
}

fn mime_base_media_type(content_type: const u8[:]) -> const u8[:] {
    var end = content_type.len;
    for i in content_type.len {
        if content_type[i] == ';' {
            end = i;
            break;
        }
    }
    var start: i64 = 0;
    while start < end && (content_type[start] == ' ' || content_type[start] == '\t') {
        start += 1;
    }
    while end > start && (content_type[end - 1] == ' ' || content_type[end - 1] == '\t') {
        end -= 1;
    }
    return content_type[start..end];
}

fn mime_lookup_media_type(compiled: CompiledMimeMap, content_type: const u8[:]) -> MimeLookupResult {
    let base = mime_base_media_type(content_type);
    if base.len > 0 {
        for i in compiled.entries.len {
            let entry_base = mime_base_media_type(compiled.entries[i].media_type[..]);
            if mime_eq_ignore_case(entry_base, base) {
                return MimeLookupResult {
                    media_type: compiled.entries[i].media_type[..],
                    attributes: compiled.entries[i].attributes,
                    matched: true,
                };
            }
        }
        let default_base = mime_base_media_type(compiled.default_type);
        if mime_eq_ignore_case(default_base, base) {
            return MimeLookupResult {
                media_type: compiled.default_type,
                attributes: compiled.default_attributes,
                matched: true,
            };
        }
    }
    return MimeLookupResult {
        media_type: base,
        attributes: default_mime_attributes(content_type),
        matched: false,
    };
}

fn mime_format_content_type<Buffer>(
    output: Buffer&,
    media_type: const u8[:],
    charset: const u8[:] = "utf-8",
) -> bool {
    output.clear();
    output.append(media_type);
    if charset.len == 0 || !mime_starts_with_ignore_case(media_type, "text/") {
        return false;
    }
    for byte in media_type {
        if byte == ';' {
            return false;
        }
    }
    output.append("; charset=");
    output.append(charset);
    return true;
}
