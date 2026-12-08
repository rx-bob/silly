namespace silly;

import src.observability.status.options;
import src.request.query.query;

const STATUS_NAMES: (const u8[:])[6] = ["main", "requests", "events", "durations", "memory", "ssl"];

fn status_selected_modules(target: u8[:], allowed: i64) -> i64, i32 {
    let raw = raw_query(target);
    if !raw.present {
        return allowed, 0;
    }
    var scratch: u8[>..] = [];
    let query = parse_query_view(raw.value, scratch);
    if query.error != QueryError.None {
        return 0, query_error_status(query.error);
    }
    var values = query_values(query, "show");
    let filter = next_query_value(values);
    if !filter.present {
        return allowed, 0;
    }
    if next_query_value(values).present {
        return 0, 400;
    }
    var mask: i64 = 0;
    var start: i64 = 0;
    for end in filter.value.len + 1 {
        if end != filter.value.len && filter.value[end] != ',' {
            continue;
        }
        let name = trim_http_space(filter.value[start..end]);
        if name == "errors" {
            mask |= STATUS_EVENTS;
        }
        for index in STATUS_NAMES.len {
            if name == STATUS_NAMES[index] {
                mask |= 1 << index;
            }
        }
        start = end + 1;
    }
    return mask & allowed, 0;
}
