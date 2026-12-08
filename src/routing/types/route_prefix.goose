namespace silly;

import src.routing.types.route_types;

enum PrefixPathError {
    None,
    Invalid,
    Limit,
    Nul,
}

root struct PrefixPathScratch {
    joined: u8[>..] = [],
    decoded: u8[>..] = [],
    decoded_ends: i64[>..] = [],
    normalized: u8[>..] = [],
    source_ends: i64[>..] = [],
}

fn prefix_hex(byte: u8) -> i64 {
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

fn normalize_prefix_path(path: u8[:], cap: i64, strict_escapes: bool,
    scratch: PrefixPathScratch&) -> PrefixPathError {
    scratch.normalized.clear();
    scratch.source_ends.clear();
    scratch.decoded.clear();
    scratch.decoded_ends.clear();
    if cap < 1 || path.len > cap || path.len == 0 || path[0] != '/' {
        return if path.len > cap {
            PrefixPathError.Limit
        } else {
            PrefixPathError.Invalid
        };
    }
    let decode_error = decode_prefix_bytes(path, cap, strict_escapes, scratch);
    if decode_error != PrefixPathError.None {
        return decode_error;
    }
    return canonicalize_prefix_bytes(path.len, cap, scratch);
}

fn decode_prefix_bytes(path: u8[:], cap: i64, strict_escapes: bool,
    scratch: PrefixPathScratch&) -> PrefixPathError {
    var cursor: i64 = 0;
    while cursor < path.len {
        var byte = path[cursor];
        var end = cursor + 1;
        if byte == '%' {
            if path.len - cursor >= 3 && prefix_hex(path[cursor + 1]) >= 0
                && prefix_hex(path[cursor + 2]) >= 0 {
                byte = (prefix_hex(path[cursor + 1]) * 16 + prefix_hex(path[cursor + 2]))as u8;
                end = cursor + 3;
            } else if strict_escapes {
                return PrefixPathError.Invalid;
            }
        }
        if byte == 0 {
            return PrefixPathError.Nul;
        }
        if byte < 32 || byte == 127 {
            return PrefixPathError.Invalid;
        }
        scratch.decoded.push(byte);
        scratch.decoded_ends.push(end);
        cursor = end;
    }
    if scratch.decoded.len > cap {
        return PrefixPathError.Limit;
    }
    return PrefixPathError.None;
}

fn canonicalize_prefix_bytes(path_bytes: i64, cap: i64,
    scratch: PrefixPathScratch&) -> PrefixPathError {
    scratch.normalized.push('/');
    scratch.source_ends.push(if scratch.decoded.len > 0 {
            scratch.decoded_ends[0]
        } else {
            0
        });
    if scratch.decoded.len == 1 {
        return PrefixPathError.None;
    }
    var start: i64 = 1;
    var terminal_dot_segment = false;
    while start <= scratch.decoded.len {
        var end = start;
        while end < scratch.decoded.len && scratch.decoded[end] != '/' {
            end += 1;
        }
        let segment = scratch.decoded[start..end];
        let terminal = end == scratch.decoded.len;
        if terminal && (segment == "." || segment == "..") {
            terminal_dot_segment = true;
        }
        if segment == "." {
        } else if segment == ".." {
            if scratch.normalized.len > 1 {
                if scratch.normalized[scratch.normalized.len - 1] == '/' {
                    scratch.normalized.resize(scratch.normalized.len - 1);
                    scratch.source_ends.resize(scratch.source_ends.len - 1);
                }
                while scratch.normalized.len > 1 && scratch.normalized[scratch.normalized.len - 1] != '/' {
                    scratch.normalized.resize(scratch.normalized.len - 1);
                    scratch.source_ends.resize(scratch.source_ends.len - 1);
                }
            }
        } else {
            for index in start..end {
                scratch.normalized.push(scratch.decoded[index]);
                scratch.source_ends.push(scratch.decoded_ends[index]);
            }
        }
        if !terminal {
            if scratch.normalized[scratch.normalized.len - 1] != '/' {
                scratch.normalized.push('/');
                scratch.source_ends.push(scratch.decoded_ends[end]);
            } else if end == start {
                scratch.normalized.push('/');
                scratch.source_ends.push(scratch.decoded_ends[end]);
            }
            start = end + 1;
        } else {
            start = end + 1;
        }
    }
    if (path_bytes > 1 && (scratch.decoded[scratch.decoded.len - 1] == '/' || terminal_dot_segment))
        && scratch.normalized[scratch.normalized.len - 1] != '/' {
        scratch.normalized.push('/');
        scratch.source_ends.push(path_bytes);
    }
    if scratch.normalized.len > cap {
        return PrefixPathError.Limit;
    }
    return PrefixPathError.None;
}

fn prefix_path_requires_rewrite(path: u8[:]) -> bool {
    var segment_start: i64 = 1;
    var cursor: i64 = 1;
    while cursor < path.len {
        if path[cursor] == '%' && path.len - cursor >= 3
            && prefix_hex(path[cursor + 1]) >= 0 && prefix_hex(path[cursor + 2]) >= 0 {
            return true;
        }
        if path[cursor] == '/' {
            let segment = path[segment_start..cursor];
            if segment == "." || segment == ".." {
                return true;
            }
            segment_start = cursor + 1;
        }
        cursor += 1;
    }
    let tail = path[segment_start..path.len];
    return tail == "." || tail == "..";
}

fn build_prefix_index<R>(entries: RouteEntry<R>[:], index: i64[>..]&) {
    index.clear();
    for route_id in entries.len {
        if entries[route_id].is_prefix {
            index.push(route_id);
        }
    }
    for position in 1..index.len {
        let route_id = index[position];
        var destination = position;
        while destination > 0 && prefix_key_before_entries(entries, route_id, index[destination - 1]) {
            index[destination] = index[destination - 1];
            destination -= 1;
        }
        index[destination] = route_id;
    }
}

fn prefix_key_before_entries<R>(entries: RouteEntry<R>[:], left: i64, right: i64) -> bool {
    let a = entries[left];
    let b = entries[right];
    if a.scope != b.scope {
        return a.scope < b.scope;
    }
    if a.path_bytes != b.path_bytes {
        return a.path_bytes > b.path_bytes;
    }
    return left < right;
}

fn prefix_select<R>(plan: RoutePlan<R>, scope: i64, raw_path: u8[:]) -> RouteMatch {
    var result = RouteMatch {
        scope: scope,
    };
    if scope < 0 || scope >= plan.host_scopes.len {
        result.result = RouteMatchResult.InvalidPlan;
        return result;
    }
    let host = plan.host_scopes[scope];
    if host.prefix_count == 0 {
        return result;
    }
    if !prefix_path_requires_rewrite(raw_path) {
        return prefix_lookup(plan, scope, raw_path, EMPTY_PREFIX_SOURCE_ENDS);
    }
    var scratch = PrefixPathScratch {
    };
    let path_error = normalize_prefix_path(raw_path, plan.limits.path_bytes_max, false, scratch);
    if path_error != PrefixPathError.None {
        result.result = if path_error == PrefixPathError.Limit {
            RouteMatchResult.PathLimit
        } else {
            RouteMatchResult.InvalidPath
        };
        return result;
    }
    return prefix_lookup(plan, scope, scratch.normalized, scratch.source_ends);
}

const EMPTY_PREFIX_SOURCE_ENDS: i64[0] = [];

fn prefix_lookup<R>(plan: RoutePlan<R>, scope: i64, path: u8[:], source_ends: i64[:]) -> RouteMatch {
    var result = RouteMatch {
        scope: scope,
    };
    let host = plan.host_scopes[scope];
    if path.len > plan.limits.path_bytes_max {
        result.result = RouteMatchResult.PathLimit;
        return result;
    }
    var slash_count: i64 = 0;
    for byte in path {
        if byte == '/' {
            slash_count += 1;
        }
    }
    if path.len == 1 {
        slash_count = 0;
    }
    if slash_count > plan.limits.segments_max {
        result.result = RouteMatchResult.SegmentLimit;
        return result;
    }
    let end = host.prefix_start + host.prefix_count;
    for index in host.prefix_start..end {
        let route_id = plan.prefix_index[index];
        let entry = plan.entries[route_id];
        let key = plan.bytes[entry.path_start..entry.path_start + entry.path_bytes];
        if key.len > path.len {
            continue;
        }
        if path[..key.len] != key {
            continue;
        }
        if key.len != path.len && key[key.len - 1] != '/' && path[key.len] != '/' {
            continue;
        }
        result.result = RouteMatchResult.Matched;
        result.route_id = route_id;
        result.prefix_action_start = entry.prefix_action_start;
        result.prefix_action_count = entry.prefix_action_count;
        result.raw_suffix_start = if source_ends.len == 0 {
            key.len
        } else {
            source_ends[key.len - 1]
        };
        return result;
    }
    return result;
}
