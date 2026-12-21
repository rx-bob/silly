namespace silly;

import std;

import src.tunnel.tunnel_types;

enum ResponsePhase {
    Empty,
    Preparing,
    Prepared,
    Committed,
    Completed,
    Cancelled,
    Failed,
}

enum ResponseBodyMode {
    Buffered,
    Stream,
}

enum ResponseError {
    None,
    InvalidLimits,
    InvalidStatus,
    AlreadyStarted,
    InvalidState,
    OutputLimit,
    HeaderCountLimit,
    HeaderBytesLimit,
    InvalidHeader,
    MissingResponse,
    Transport,
    Application,
}

struct Response {
    limits: Limits,
    header_fields: HeaderField[>..]&,
    header_bytes: u8[>..]&,
    output: u8[>..]&,
    phase: ResponsePhase = ResponsePhase.Empty,
    status: i32 = 0,
    error: ResponseError = ResponseError.None,
    sent_bytes: i64 = 0,
    mode: ResponseBodyMode = ResponseBodyMode.Buffered,
    trailer_count: i64 = 0,
    tunnel_accept: TunnelAccept? = null,
    access_telemetry_mask: i64 = 0,
}

fn begin_response(response: Response&, status: i32) -> ResponseError {
    if response.phase != ResponsePhase.Empty {
        return ResponseError.AlreadyStarted;
    }
    if response.header_fields.len != 0 || response.header_bytes.len != 0
        || response.output.len != 0 || response.sent_bytes != 0 {
            return fail_response(response, ResponseError.InvalidState);
    }
    if !valid(response.limits) {
        return fail_response(response, ResponseError.InvalidLimits);
    }
    if status < 200 || status > 599 {
        return fail_response(response, ResponseError.InvalidStatus);
    }
    response.status = status;
    response.phase = ResponsePhase.Preparing;
    return ResponseError.None;
}

fn append_body(response: Response&, bytes: u8[:]) -> ResponseError {
    if response.phase != ResponsePhase.Preparing {
        return ResponseError.InvalidState;
    }
    if response.output.len > response.limits.output_bytes_max
        || bytes.len > response.limits.output_bytes_max - response.output.len {
            return fail_response(response, ResponseError.OutputLimit);
    }
    response.output.append(bytes);
    return ResponseError.None;
}

fn add_header(response: Response&, name: u8[:], value: u8[:]) -> ResponseError {
    if response.phase != ResponsePhase.Preparing && response.phase != ResponsePhase.Prepared {
        return ResponseError.InvalidState;
    }
    let result = append_header(response.header_fields, response.header_bytes, name, value, HeaderLimits {
        count_max: response.limits.header_count_max,
        bytes_max: response.limits.header_bytes_max,
    });
    match result {
        Ok => {
            if response.trailer_count > 0 {
                let end = response.header_fields.len - 1;
                let field = response.header_fields[end];
                for offset in response.trailer_count {
                    response.header_fields[end - offset] = response.header_fields[end - offset - 1];
                }
                response.header_fields[end - response.trailer_count] = field;
            }
            return ResponseError.None;
        },
        CountLimit => {
            return fail_response(response, ResponseError.HeaderCountLimit);
        },
        BytesLimit => {
            return fail_response(response, ResponseError.HeaderBytesLimit);
        },
        InvalidLimits => {
            return fail_response(response, ResponseError.InvalidLimits);
        },
        _ => {
            return fail_response(response, ResponseError.InvalidHeader);
        },
    }
}

fn set_status(response: Response&, status: i32) -> ResponseError {
    if response.phase != ResponsePhase.Preparing && response.phase != ResponsePhase.Prepared {
        return ResponseError.InvalidState;
    }
    if status < 200 || status > 599 {
        return fail_response(response, ResponseError.InvalidStatus);
    }
    response.status = status;
    return ResponseError.None;
}

fn prepare_response(response: Response&) -> ResponseError {
    if response.phase != ResponsePhase.Preparing {
        return ResponseError.InvalidState;
    }
    response.phase = ResponsePhase.Prepared;
    return ResponseError.None;
}

fn commit_response(response: Response&) -> ResponseError {
    if response.phase != ResponsePhase.Prepared {
        return ResponseError.InvalidState;
    }
    response.phase = ResponsePhase.Committed;
    return ResponseError.None;
}

fn complete_response(response: Response&) -> bool {
    if response.phase != ResponsePhase.Committed || response.sent_bytes != response.output.len {
        return false;
    }
    response.phase = ResponsePhase.Completed;
    return true;
}

fn cancel_response(response: Response&, error: ResponseError) -> bool {
    if response.phase == ResponsePhase.Completed || response.phase == ResponsePhase.Cancelled {
        return false;
    }
    response.error = error;
    response.phase = ResponsePhase.Cancelled;
    return true;
}

fn fail_response(response: Response&, error: ResponseError) -> ResponseError {
    if response.phase == ResponsePhase.Committed {
        cancel_response(response, error);
    } else if response.phase != ResponsePhase.Completed && response.phase != ResponsePhase.Cancelled {
        response.error = error;
        response.phase = ResponsePhase.Failed;
    }
    return error;
}

fn response_trailer_allowed(name: u8[:]) -> bool {
    if !valid_header_name(name) || (name.len >= 15 && header_name_equal(name[..15], "Access-Control-")) {
        return false;
    }
    for prohibited in["Content-Length", "Transfer-Encoding", "Trailer", "Host",
        "Connection", "TE", "Upgrade", "Keep-Alive", "Proxy-Connection", "Content-Type",
        "Content-Encoding", "Content-Range", "Location", "Cache-Control", "Set-Cookie",
        "Authorization", "WWW-Authenticate", "Proxy-Authorization", "Proxy-Authenticate",
        "Content-Disposition", "Vary", "Age", "Expires", "Retry-After", "Date",
        "Cookie", "Range", "Expect", "Max-Forwards", "If-Match", "If-None-Match",
        "If-Modified-Since", "If-Unmodified-Since", "If-Range", "Accept-Ranges", "Allow"] {
            if header_name_equal(name, prohibited) {
                return false;
            }
        }
    return true;
}

fn response_head_count(response: Response&) -> i64 {
    return response.header_fields.len - response.trailer_count;
}

fn response_trailer_name(storage: u8[:], field: HeaderField) -> const u8[:] {
    return storage[field.name_start..field.name_start + field.name_bytes];
}

fn response_trailer_index(fields: HeaderField[:], storage: u8[:], name: u8[:]) -> i64 {
    for index in fields.len {
        if header_name_equal(response_trailer_name(storage, fields[index]), name) {
            return index;
        }
    }
    return -1;
}

fn add_trailer(response: Response&, name: u8[:], value: u8[:]) -> ResponseError {
    return response_trailer(response, name, value, false);
}

fn declare_trailer(response: Response&, name: u8[:]) -> ResponseError {
    return response_trailer(response, name, "", true);
}

fn response_trailer(response: Response&, name: u8[:], value: u8[:], declared: bool) -> ResponseError {
    if response.phase != ResponsePhase.Preparing && response.phase != ResponsePhase.Prepared {
        return ResponseError.InvalidState;
    }
    if !response_trailer_allowed(name) || !valid_header_value(value) {
        return fail_response(response, ResponseError.InvalidHeader);
    }
    let start = response_head_count(response);
    let index = response_trailer_index(response.header_fields[start..], response.header_bytes, name);
    if declared && index >= 0 {
        return ResponseError.None;
    }
    if index >= 0 && response.header_fields[start + index].value_bytes == -1 {
        let available = response.limits.header_bytes_max - response.header_bytes.len;
        if value.len > available {
            return fail_response(response, ResponseError.HeaderBytesLimit);
        }
        var field = response.header_fields[start + index];
        field.value_start = response.header_bytes.len;
        field.value_bytes = value.len;
        response.header_bytes.append(value);
        for next in start + index + 1..response.header_fields.len {
            response.header_fields[next - 1] = response.header_fields[next];
        }
        response.header_fields[response.header_fields.len - 1] = field;
        return ResponseError.None;
    }
    let result = append_header(response.header_fields, response.header_bytes, name, value, HeaderLimits {
        count_max: response.limits.header_count_max,
        bytes_max: response.limits.header_bytes_max,
    });
    match result {
        Ok => {
            response.trailer_count += 1;
            if declared {
                response.header_fields[response.header_fields.len - 1].value_bytes = -1;
            }
            return ResponseError.None;
        },
        CountLimit => {
            return fail_response(response, ResponseError.HeaderCountLimit);
        },
        BytesLimit => {
            return fail_response(response, ResponseError.HeaderBytesLimit);
        },
        InvalidLimits => {
            return fail_response(response, ResponseError.InvalidLimits);
        },
        _ => {
            return fail_response(response, ResponseError.InvalidHeader);
        },
    }
}

fn next_response_trailer_name(fields: HeaderField[:], previous: i64) -> i64 {
    var next: i64 = -1;
    for index in fields.len {
        if fields[index].name_start > previous
            && (next < 0 || fields[index].name_start < fields[next].name_start) {
                next = index;
        }
    }
    return next;
}

fn response_trailer_names(fields: HeaderField[:], storage: u8[:]) -> u8[>..] {
    var names: u8[>..] = [];
    var previous: i64 = -1;
    // Names occupy the shared arena in first-seen order; a value filled on
    // a later turn may have moved its field descriptor to the end.
    for ignored in fields.len {
        let next = next_response_trailer_name(fields, previous);
        if next < 0 {
            break;
        }
        previous = fields[next].name_start;
        let name = response_trailer_name(storage, fields[next]);
        var seen = false;
        for index in fields.len {
            if fields[index].name_start < previous
                && header_name_equal(response_trailer_name(storage, fields[index]), name) {
                    seen = true;
                    break;
            }
        }
        if !seen {
            if names.len != 0 {
                names.append(", ");
            }
            names.append(name);
        }
    }
    return names;
}

// Reconstruct names first, then values in insertion order. This preserves
// announcement order across CORS and deferred-head representations.
fn copy_response_trailers(response: Response&, fields: HeaderField[:], storage: u8[:]) -> ResponseError {
    var previous: i64 = -1;
    for ignored in fields.len {
        let next = next_response_trailer_name(fields, previous);
        if next < 0 {
            break;
        }
        previous = fields[next].name_start;
        let error = declare_trailer(response, response_trailer_name(storage, fields[next]));
        if error != ResponseError.None {
            return error;
        }
    }
    for index in fields.len {
        if fields[index].value_bytes == -1 {
            continue;
        }
        if !valid_response_offsets(fields[index], storage.len) {
            return fail_response(response, ResponseError.InvalidHeader);
        }
        let field = header_view(fields, storage, index);
        let error = add_trailer(response, field.name, field.value);
        if error != ResponseError.None {
            return error;
        }
    }
    return ResponseError.None;
}

fn response_trailer_eligible(status: i32, method: u8[:]) -> bool {
    return status >= 200 && status != 204 && status != 205 && status != 304
        && method != "HEAD" && !(method == "CONNECT" && status < 300);
}
