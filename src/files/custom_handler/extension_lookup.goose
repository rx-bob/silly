namespace silly;

import .extension_map;
import .extension_types;

fn extension_hex_nibble(byte: u8) -> i32 {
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

fn extension_extract_suffix(path: const u8[:], out: u8[..256]&) -> bool {
    out.clear();
    var seen_dot = false;
    var seen_non_dot = false;
    var overflow = false;
    var i: i64 = 0;
    while i < path.len {
        var ch = path[i];
        if ch == '?' {
            break;
        }
        if ch == '%' && i + 2 < path.len {
            let hi = extension_hex_nibble(path[i + 1]);
            let lo = extension_hex_nibble(path[i + 2]);
            if hi >= 0 && lo >= 0 {
                ch = ((hi << 4) | lo) as u8;
                i += 2;
            }
        }
        if ch == '/' {
            out.clear();
            seen_dot = false;
            seen_non_dot = false;
            overflow = false;
            i += 1;
            continue;
        }
        if ch == '.' {
            if seen_non_dot {
                out.clear();
                out.append(['.']);
                seen_dot = true;
                overflow = false;
            }
            i += 1;
            continue;
        }
        seen_non_dot = true;
        if seen_dot {
            if out.len >= EXTENSION_SUFFIX_BYTES_MAX {
                overflow = true;
            } else {
                out.append([extension_ascii_lower(ch)]);
            }
        }
        i += 1;
    }
    if !seen_dot || overflow || out.len <= 1 {
        out.clear();
        return false;
    }
    return true;
}

fn extension_result_from_entry(
    compiled: const CompiledExtensionMap&,
    idx: i64,
    is_default: bool
) -> ExtensionLookupResult {
    let entry = compiled.entries[idx];
    return ExtensionLookupResult {
        found: true,
        is_default: is_default,
        entry_index: idx,
        kind: entry.kind,
        handler_id: entry.handler_id,
        env_start: entry.env_start,
        env_count: entry.env_count,
    };
}

fn extension_lookup_suffix(
    compiled: const CompiledExtensionMap&,
    suffix: const u8[:]
) -> ExtensionLookupResult {
    if suffix.len > 0 {
        var lo: i64 = 0;
        if compiled.default_index == 0 {
            lo = 1;
        }
        var hi: i64 = compiled.entries.len;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let cmp = extension_cmp_bytes(suffix, compiled.entries[mid].suffix);
            if cmp == 0 {
                return extension_result_from_entry(compiled, mid, false);
            }
            if cmp < 0 {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
    }
    if compiled.default_index >= 0 {
        return extension_result_from_entry(compiled, compiled.default_index, true);
    }
    return ExtensionLookupResult {
        found: false,
        is_default: false,
        entry_index: -1,
        kind: ExtensionHandlerKind.None,
        handler_id: -1,
        env_start: 0,
        env_count: 0,
    };
}

fn extension_lookup_path(
    compiled: const CompiledExtensionMap&,
    path: const u8[:]
) -> ExtensionLookupResult {
    var suffix: u8[..256] = [];
    if extension_extract_suffix(path, suffix) {
        return extension_lookup_suffix(compiled, suffix);
    }
    return extension_lookup_suffix(compiled, "");
}
