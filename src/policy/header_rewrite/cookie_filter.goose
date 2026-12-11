namespace silly;

import .header_rewrite_fields;
import .header_rewrite_types;
import src.http.core.http_headers;
import src.request.headers.headers;
import src.response.response;

// Exact case-sensitive RFC 6265 cookie-name membership over a comma-separated list.
fn cookie_name_in_list(list: u8[:], wanted: u8[:]) -> bool {
    if list.len == 0 || wanted.len == 0 {
        return false;
    }
    var start: i64 = 0;
    for end in list.len + 1 {
        if end < list.len && list[end] != ',' {
            continue;
        }
        if list[start..end] == wanted {
            return true;
        }
        start = end + 1;
    }
    return false;
}

fn cookie_pair_equals_index(segment: u8[:]) -> i64 {
    for index in segment.len {
        if segment[index] == '=' {
            return index;
        }
    }
    return -1;
}

// Malformed segments (missing '=' or empty name before '=') never match a named
// cookie: CookieUnset leaves them untouched, while CookieUnsetUnless drops them.
fn cookie_filter_line(value: u8[:], names: u8[:], retain: bool, out: u8[>..]&) {
    var start: i64 = 0;
    for end in value.len + 1 {
        if end < value.len && value[end] != ';' {
            continue;
        }
        let segment = trim_http_space(value[start..end]);
        start = end + 1;
        if segment.len == 0 {
            continue;
        }
        let eq = cookie_pair_equals_index(segment);
        let keep = if eq <= 0 {
            !retain
        } else {
            let matched = cookie_name_in_list(names, segment[..eq]);
            if retain {
                matched
            } else {
                !matched
            }
        };
        if !keep {
            continue;
        }
        if out.len > 0 {
            out.append("; ");
        }
        out.append(segment);
    }
}

fn cookie_filter_work(work: HeaderRewriteWork&, sources: HeaderRewriteSources,
    names: u8[:], retain: bool) -> ResponseError {
        var next: i64 = 0;
        for index in work.live_count {
            var field = work.fields[index];
            let field_name = rewrite_operand_bytes(sources, work.scratch, field.name);
            if !header_name_equal(field_name, "Cookie") {
                work.fields[next] = field;
                next += 1;
                continue;
            }
            let value = rewrite_operand_bytes(sources, work.scratch, field.value);
            var filtered: u8[>..] = [];
            cookie_filter_line(value, names, retain, filtered);
            if filtered.len == 0 {
                continue;
            }
            if filtered != value {
                if filtered.len > work.limits.header_bytes_max
                    || work.scratch.len > 9223372036854775807 - filtered.len {
                        return ResponseError.HeaderBytesLimit;
                }
                let start = work.scratch.len;
                work.scratch.append(filtered);
                field.value = rewrite_operand(HeaderRewriteSource.Scratch, start, filtered.len);
            }
            work.fields[next] = field;
            next += 1;
        }
        work.live_count = next;
        return ResponseError.None;
    }
