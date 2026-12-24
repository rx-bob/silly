namespace silly;

import src.http.core.http_headers;
import src.policy.header_rewrite.header_rewrite_types;
import src.response.response;

fn expiry_token_present(list: const u8[:], wanted: const u8[:]) -> bool {
    var start: i64 = 0;
    for end in list.len + 1 {
        if end < list.len && list[end] != ',' {
            continue;
        }
        if header_name_equal(trim_http_space(list[start..end]), wanted) {
            return true;
        }
        start = end + 1;
    }
    return false;
}

fn expiry_status_eligible(status: i32) -> bool {
    if status == 200 || status == 201 || status == 204 || status == 206 {
        return true;
    }
    if status == 301 || status == 302 || status == 303 || status == 304 || status == 307 {
        return true;
    }
    return false;
}

fn apply_expiry_value(response: Response&, value: const u8[:]) -> ResponseError {
    if value.len == 0 {
        return ResponseError.None;
    }
    if response.phase != ResponsePhase.Preparing && response.phase != ResponsePhase.Prepared {
        return ResponseError.InvalidState;
    }
    if !expiry_status_eligible(response.status) {
        return ResponseError.None;
    }
    let head_count = response_head_count(response);
    var last_cc: i64 = -1;
    for i in head_count {
        let field = response.header_fields[i];
        let name = response.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if header_name_equal(name, "Cache-Control") {
            let val = response.header_bytes[field.value_start..field.value_start + field.value_bytes];
            if expiry_token_present(val, value) {
                return ResponseError.None;
            }
            last_cc = i;
        }
    }
    if last_cc < 0 {
        return add_header(response, "Cache-Control", value);
    }
    let field = response.header_fields[last_cc];
    let old_val = response.header_bytes[field.value_start..field.value_start + field.value_bytes];
    let is_empty = trim_http_space(old_val).len == 0;
    let new_len = if is_empty {
        value.len
    } else {
        old_val.len + 2 + value.len
    };
    if field.name_bytes + 4 + new_len > response.limits.header_line_bytes_max {
        return ResponseError.HeaderBytesLimit;
    }
    if response.header_bytes.len + new_len > response.limits.header_bytes_max {
        return ResponseError.HeaderBytesLimit;
    }
    let new_start = response.header_bytes.len;
    if !is_empty {
        for k in field.value_bytes {
            response.header_bytes.push(response.header_bytes[field.value_start + k]);
        }
        response.header_bytes.push(',');
        response.header_bytes.push(' ');
    }
    for k in value.len {
        response.header_bytes.push(value[k]);
    }
    response.header_fields[last_cc].value_start = new_start;
    response.header_fields[last_cc].value_bytes = new_len;
    return ResponseError.None;
}

fn apply_expiry_command(
    response: Response&,
    plan_bytes: const u8[:],
    command: HeaderRewriteCommand,
) -> ResponseError {
    if command.name_start < 0 || command.name_bytes < 0 || command.value_start < 0 || command.value_bytes < 0 {
        return ResponseError.InvalidHeader;
    }
    if command.name_start > plan_bytes.len || command.name_bytes > plan_bytes.len - command.name_start {
        return ResponseError.InvalidHeader;
    }
    if command.value_start > plan_bytes.len || command.value_bytes > plan_bytes.len - command.value_start {
        return ResponseError.InvalidHeader;
    }
    return apply_expiry_value(response, plan_bytes[command.value_start..command.value_start + command.value_bytes]);
}
