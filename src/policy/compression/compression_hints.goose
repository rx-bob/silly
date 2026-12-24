namespace silly;

import .compression_types;
import src.http.core.http_headers;
import src.response.response;

fn set_compression_hint(response: Response&, hint: CompressionHint) -> ResponseError {
    return add_header(response, "X-Compress-Hint", compression_hint_token(hint));
}

fn extract_compression_hint(response: Response&) -> CompressionHint, i64 {
    let head_count = response_head_count(response);
    var hint = CompressionHint.Auto;
    var count: i64 = 0;
    for i in head_count {
        let field = response.header_fields[i];
        let name = response.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if header_name_equal(name, "X-Compress-Hint") {
            let value = response.header_bytes[field.value_start..field.value_start + field.value_bytes];
            hint = parse_compression_hint(value);
            count += 1;
        }
    }
    return hint, count;
}

fn strip_compression_hints(response: Response&) {
    let head_count = response_head_count(response);
    var first_hit: i64 = -1;
    for i in head_count {
        let field = response.header_fields[i];
        let name = response.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if header_name_equal(name, "X-Compress-Hint") {
            first_hit = i;
            break;
        }
    }
    if first_hit < 0 {
        return;
    }

    var write_idx: i64 = first_hit;
    for i in first_hit..head_count {
        let field = response.header_fields[i];
        let name = response.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if header_name_equal(name, "X-Compress-Hint") {
            continue;
        }
        response.header_fields[write_idx] = field;
        write_idx += 1;
    }

    let removed = head_count - write_idx;
    if removed <= 0 {
        return;
    }

    let trailer_count = response.trailer_count;
    for t in trailer_count {
        response.header_fields[write_idx + t] = response.header_fields[head_count + t];
    }
    for _ in removed {
        response.header_fields.pop();
    }
}
