namespace silly;

import std;

import src.http2.hpack.hpack;

fn h2_add_response_field(fields: hpack::HpackFields&, name: u8[:], value: u8[:]) -> bool {
    if fields.fields.len >= fields.fields.cap || name.len + value.len > fields.bytes.cap - fields.bytes.len {
        return false;
    }
    fields.fields.push(hpack::HpackField {
            name_offset: fields.bytes.len,
            name_length: name.len,
            value_offset: fields.bytes.len + name.len,
            value_length: value.len,
        });
    for byte in name {
        fields.bytes.push(header_lower(byte));
    }
    fields.bytes.append(value);
    return true;
}

struct H2ResponsePlan {
    error: ResponseError = ResponseError.None,
    body_bytes: i64 = 0,
    header_list_bytes: i64 = 0,
    terminal_bytes: i64 = 0,
    terminal_header_list: i64 = 0,
    trailers_eligible: bool = false,
}

fn h2_encode_response(response: Response&, wire_options: ResponseWireOptions, peer_header_limit: i64,
    output: u8[..H2_HEADER_BLOCK_MAX]&) -> H2ResponsePlan {
    let wire = plan_response_wire(response, wire_options);
    var plan = H2ResponsePlan {
        error: wire.error,
        body_bytes: wire.body_bytes,
        trailers_eligible: response_trailer_eligible(response.status, wire_options.request_method),
        ..
    };
    if plan.error != ResponseError.None {
        return plan;
    }
    var fields = hpack::HpackFields {
    };
    if !h2_add_response_field(fields, ":status", str(response.status)) {
        plan.error = ResponseError.HeaderBytesLimit;
        return plan;
    }
    let content_length = if wire.trailers {
        wire.body_bytes
    } else {
        wire.content_length
    };
    if content_length >= 0 && !h2_add_response_field(fields, "content-length", str(content_length)) {
        plan.error = ResponseError.HeaderBytesLimit;
        return plan;
    }
    if !h2_encode_response_fields(response, fields, plan) {
        return plan;
    }
    let eligible = response.trailer_count > 0 && plan.trailers_eligible;
    if response.trailer_count > 0 && !plan.trailers_eligible
        && response_trailer_eligible(response.status, wire_options.request_method) {
        plan.error = ResponseError.InvalidHeader;
        return plan;
    }
    if eligible {
        let names = response_trailer_names(response.header_fields[response_head_count(response)..],
            response.header_bytes);
        if !h2_add_response_field(fields, "trailer", names) {
            plan.error = ResponseError.HeaderBytesLimit;
            return plan;
        }
    }
    plan.header_list_bytes = fields.bytes.len + fields.fields.len * 32;
    if hpack::encode(fields, output, peer_header_limit) != hpack::HpackResult.Ok {
        plan.error = ResponseError.HeaderBytesLimit;
    }
    if plan.error == ResponseError.None && eligible {
        let before = output.len;
        let size = h2_append_trailer_block(output,
            response.header_fields[response_head_count(response)..], response.header_bytes, peer_header_limit);
        if size < 0 {
            plan.error = ResponseError.HeaderBytesLimit;
        } else {
            plan.terminal_header_list = size;
            plan.terminal_bytes = output.len - before;
            if response.mode == ResponseBodyMode.Stream {
                output.resize(before, 0);
                plan.terminal_bytes = 0;
            }
        }
    }
    return plan;
}

fn h2_append_trailer_block(output: u8[..H2_HEADER_BLOCK_MAX]&, fields: HeaderField[:],
    bytes: u8[:], peer_limit: i64) -> i64 {
    var headers = hpack::HpackFields {
    };
    for index in fields.len {
        if fields[index].value_bytes == -1 {
            continue;
        }
        if !valid_response_offsets(fields[index], bytes.len) {
            return -1;
        }
        let view = header_view(fields, bytes, index);
        if !response_trailer_allowed(view.name) || !valid_header_value(view.value)
            || !h2_add_response_field(headers, view.name, trim_http_space(view.value)) {
            return -1;
        }
    }
    if headers.fields.len == 0 {
        return 0;
    }
    var encoded: u8[..H2_HEADER_BLOCK_MAX] = [];
    if hpack::encode(headers, encoded, peer_limit) != hpack::HpackResult.Ok
        || encoded.len > output.cap - output.len {
        return -1;
    }
    output.append(encoded);
    return headers.bytes.len + headers.fields.len * 32;
}

fn h2_connection_named_field(response: Response&, name: u8[:]) -> bool {
    for index in response_head_count(response) {
        let field = header_view(response.header_fields, response.header_bytes, index);
        if !header_name_equal(field.name, "Connection") {
            continue;
        }
        var start = 0;
        for end in field.value.len + 1 {
            if end < field.value.len && field.value[end] != ',' {
                continue;
            }
            if header_name_equal(name, trim_http_space(field.value[start..end])) {
                return true;
            }
            start = end + 1;
        }
    }
    return false;
}

fn h2_encode_response_fields(response: Response&, fields: hpack::HpackFields&, plan: H2ResponsePlan&) -> bool {
    for field in response.header_fields[..response_head_count(response)] {
        if !valid_response_offsets(field, response.header_bytes.len) {
            plan.error = ResponseError.InvalidHeader;
            return false;
        }
    }
    for index in response_head_count(response) {
        let view = header_view(response.header_fields, response.header_bytes, index);
        var lowered: u8[..16384] = [];
        if view.name.len > lowered.cap {
            plan.error = ResponseError.HeaderBytesLimit;
            return false;
        }
        for byte in view.name {
            lowered.push(header_lower(byte));
        }
        if !valid_header_name(view.name) || !valid_header_value(view.value) {
            plan.error = ResponseError.InvalidHeader;
            return false;
        }
        if lowered == "connection" {
            plan.trailers_eligible = false;
        }
        if lowered == "trailer" {
            plan.error = ResponseError.InvalidHeader;
            return false;
        }
        if h2_forbidden_field(lowered) || lowered == "content-length" || lowered == "te"
            || h2_connection_named_field(response, lowered) {
            continue;
        }
        if !h2_add_response_field(fields, lowered, trim_http_space(view.value)) {
            plan.error = ResponseError.HeaderBytesLimit;
            return false;
        }
    }
    return true;
}
