namespace silly;

import os;

import src.handlers.state;
import src.http.core.http_date;
import src.http.response.http_writer;
import src.http.response.response_identity_options;
import src.request.headers.headers;
import src.response.response;

struct ResponseDateCache {
    valid: bool = false,
    second: i64 = 0,
    value: u8[..29] = [],
}

let EMPTY_RESPONSE_DATE_CACHE: ResponseDateCache[0] = [];

fn response_date_clock(source: NoState&) -> i64 {
    let ns = time_ns();
    return if ns < 0 {
        -1
    } else {
        ns / 1000000000
    };
}

fn response_date_format(source: NoState&, second: i64) -> u8[..29] {
    return format_http_date(second);
}

fn response_date_with<Clock, Format, S>(cache: ResponseDateCache&, source: S&) -> u8[:] {
    let second = Clock(source);
    if second < 0 || second > 253402300799 {
        cache.valid = false;
        return cache.value[..0];
    }
    if !cache.valid || cache.second != second {
        cache.value = Format(source, second);
        cache.valid = cache.value.len == 29;
        cache.second = second;
    }
    return cache.value;
}

fn select_response_identity(response: Response&, identity: ResponseIdentityOptions,
    cache: ResponseDateCache[:], upstream: bool = false) -> ResponseError {
    var source = NoState {
    };
    return select_response_identity_with(response, identity, cache, upstream, source,
        response_date_clock, response_date_format);
}

fn identity_keep(name: u8[:], mode: ServerNameMode, upstream: bool,
    server_seen: bool&, date_seen: bool&) -> bool {
    if header_name_equal(name, "Server") {
        let keep = mode == ServerNameMode.Preserve && upstream && !server_seen;
        server_seen = true;
        return keep;
    }
    if header_name_equal(name, "Date") {
        let keep = !date_seen;
        date_seen = true;
        return keep;
    }
    return true;
}

fn select_response_identity_with<Clock, Format, S>(response: Response&, identity: ResponseIdentityOptions,
    cache: ResponseDateCache[:], upstream: bool, source: S&) -> ResponseError {
    if cache.len == 0 || response.status < 200 || response.status > 599 {
        return ResponseError.None;
    }
    if response.trailer_count < 0 || response.trailer_count > response.header_fields.len {
        return ResponseError.InvalidHeader;
    }
    for index in response_head_count(response)..response.header_fields.len {
        var field = response.header_fields[index];
        if field.value_bytes == -1 {
            field.value_bytes = 0;
        }
        if !valid_response_offsets(field, response.header_bytes.len) {
            return ResponseError.InvalidHeader;
        }
    }
    var date_seen = false;
    var server_seen = false;
    var remove = false;
    for index in response_head_count(response) {
        if !valid_response_offsets(response.header_fields[index], response.header_bytes.len) {
            return ResponseError.InvalidHeader;
        }
        let field = header_view(response.header_fields, response.header_bytes, index);
        if !valid_header_name(field.name) || !valid_header_value(field.value) {
            return ResponseError.InvalidHeader;
        }
        if !identity_keep(field.name, identity.mode, upstream, server_seen, date_seen) {
            remove = true;
        } else if field.name.len + field.value.len + 4 > response.limits.header_line_bytes_max {
            return ResponseError.HeaderBytesLimit;
        }
    }
    if remove {
        compact_identity_fields(response, identity.mode, upstream);
    }
    if identity.mode == ServerNameMode.On && identity.name.len > 0 {
        let error = add_identity_field(response, "Server", identity.name);
        if error != ResponseError.None {
            return error;
        }
    }
    if !date_seen && (!upstream || identity.emit_missing_proxy_date) {
        let value = response_date_with(cache[0], source, Clock, Format);
        if value.len > 0 {
            return add_identity_field(response, "Date", value);
        }
    }
    return ResponseError.None;
}

fn add_identity_field(response: Response&, name: u8[:], value: u8[:]) -> ResponseError {
    if name.len + value.len + 4 > response.limits.header_line_bytes_max {
        return ResponseError.HeaderBytesLimit;
    }
    return add_header(response, name, value);
}

fn compact_identity_fields(response: Response&, mode: ServerNameMode, upstream: bool) {
    var fields: HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var server_seen = false;
    var date_seen = false;
    let head_count = response_head_count(response);
    for index in response.header_fields.len {
        var field = response.header_fields[index];
        let name = response.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if index < head_count && !identity_keep(name, mode, upstream, server_seen, date_seen) {
            continue;
        }
        let name_start = bytes.len;
        bytes.append(name);
        let value_start = bytes.len;
        if field.value_bytes >= 0 {
            bytes.append(response.header_bytes[field.value_start..field.value_start + field.value_bytes]);
        }
        field.name_start = name_start;
        field.value_start = value_start;
        fields.push(field);
    }
    response.header_fields.clear();
    response.header_fields.append(fields);
    response.header_bytes.clear();
    response.header_bytes.append(bytes);
}
