namespace silly;

import std;

fn write_chunk_prefix(out: u8[>..]&, length: i64, cap: i64) -> ResponseError {
    if cap < 0 {
        return ResponseError.InvalidLimits;
    }
    if out.len != 0 || length <= 0 {
        return ResponseError.InvalidState;
    }
    var bytes: u8[18] = [0; 18];
    bytes[16] = '\r';
    bytes[17] = '\n';
    var start: i64 = 16;
    var remaining = length;
    let digits = "0123456789abcdef";
    while remaining > 0 {
        start -= 1;
        bytes[start] = digits[remaining % 16];
        remaining /= 16;
    }
    if bytes.len - start > cap {
        return ResponseError.HeaderBytesLimit;
    }
    out.append(bytes[start..]);
    return ResponseError.None;
}

fn write_chunk_end(out: u8[>..]&, cap: i64) -> ResponseError {
    if cap < 0 {
        return ResponseError.InvalidLimits;
    }
    if out.len != 0 {
        return ResponseError.InvalidState;
    }
    if cap < 5 {
        return ResponseError.HeaderBytesLimit;
    }
    out.append("0\r\n\r\n");
    return ResponseError.None;
}

fn write_response_trailer_end(out: u8[>..]&, fields: HeaderField[:], storage: u8[:], cap: i64) -> ResponseError {
    if cap < 5 || out.len != 0 {
        return ResponseError.HeaderBytesLimit;
    }
    var remaining = cap - 5;
    for index in fields.len {
        if fields[index].value_bytes == -1 {
            continue;
        }
        if !valid_response_offsets(fields[index], storage.len) {
            return ResponseError.InvalidHeader;
        }
        let view = header_view(fields, storage, index);
        if !response_trailer_allowed(view.name) {
            return ResponseError.InvalidHeader;
        }
        let error = wire_field_size(view, remaining);
        if error != ResponseError.None {
            return error;
        }
        remaining -= view.name.len + view.value.len + 4;
    }
    out.append("0\r\n");
    for index in fields.len {
        if fields[index].value_bytes >= 0 {
            append_wire_field(out, header_view(fields, storage, index));
        }
    }
    out.append("\r\n");
    return ResponseError.None;
}
