namespace silly;

import std;

import src.http2.hpack.hpack;
import src.http3.session.options;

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
    timing_pending: bool = false,
    timing_head_bytes: i64 = 0,
}

fn h2_append_alt_svc_field(fields: hpack::HpackFields&, cfg: http3::Http3ListenerConfig, is_tls: bool) -> bool {
    if !is_tls || !http3::http3_alt_svc_enabled(cfg) {
        return false;
    }
    var val: u8[>..] = [];
    if !http3::http3_alt_svc_header_value(cfg, val) {
        return false;
    }
    return h2_add_response_field(fields, "alt-svc", val);
}

fn h2_encode_response(response: Response&, wire_options: ResponseWireOptions, peer_header_limit: i64,
    output: u8[..H2_HEADER_BLOCK_MAX]&, timing_value: u8[:] = "",
    head_cap: i64 = H2_HEADER_BLOCK_MAX) -> H2ResponsePlan {
        var staged: u8[..H2_HEADER_BLOCK_MAX] = [];
        var plan = h2_stage_encoded_response(response, wire_options, peer_header_limit, staged, timing_value);
        if plan.error == ResponseError.None && staged.len > head_cap {
            plan.error = ResponseError.HeaderBytesLimit;
        }
        if plan.error == ResponseError.None {
            output.clear();
            output.append(staged);
        }
        return plan;
    }

fn h2_stage_encoded_response(response: Response&, wire_options: ResponseWireOptions, peer_header_limit: i64,
    output: u8[..H2_HEADER_BLOCK_MAX]&, timing_value: u8[:]) -> H2ResponsePlan {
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
        if timing_value.len > 0 && response.header_fields.len < response.limits.header_count_max
            && timing_value.len + 13 <= response.limits.header_bytes_max - response.header_bytes.len
            && timing_value.len + 15 <= response.limits.header_line_bytes_max {
                let extra = timing_value.len + 45;
                let current = fields.bytes.len + fields.fields.len * 32;
                if peer_header_limit < 0 || extra <= peer_header_limit - current {
                    if h2_add_response_field(fields, "server-timing", timing_value) {
                        plan.timing_head_bytes = 13 + timing_value.len;
                    }
                }
        }
        plan.header_list_bytes = fields.bytes.len + fields.fields.len * 32;
        if hpack::encode(fields, output, peer_header_limit) != hpack::HpackResult.Ok {
            plan.error = ResponseError.HeaderBytesLimit;
        }
        if eligible {
            h2_encode_response_terminal(response, output, peer_header_limit, plan);
        }
        return plan;
    }

fn h2_encode_response_terminal(response: Response&, output: u8[..H2_HEADER_BLOCK_MAX]&,
    peer_header_limit: i64, plan: H2ResponsePlan&) {
        if plan.error == ResponseError.None {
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
        if response.header_fields[index].name_bytes == 0 {
            continue;
        }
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

fn h2_encode_response_fields(response: Response&, fields: hpack::HpackFields&, plan: H2ResponsePlan&,
    http3_config: i64 = 0, is_tls: bool = false) -> bool {
        for field in response.header_fields[..response_head_count(response)] {
            if !valid_response_offsets(field, response.header_bytes.len) {
                plan.error = ResponseError.InvalidHeader;
                return false;
            }
        }
        for index in response_head_count(response) {
            if response.header_fields[index].name_bytes == 0 {
                continue;
            }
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
        if http3_config != 0 && is_tls {
            let _ = h2_append_alt_svc_field(fields, http3::http3_config_from_handle(http3_config), is_tls);
        }
        return true;
    }

struct H2TimingOptions {
    peer_limit: i64,
    mode: ServerTiming,
    cap: i64,
    stamp: i64 = -1,
}

fn h2_encode_timed_response(response: Response&, options: ResponseWireOptions,
    output: u8[..H2_HEADER_BLOCK_MAX]&, storage: TimingFacts[:], timing: H2TimingOptions) -> H2ResponsePlan {
        if storage.len == 0 {
            return h2_encode_response(response, options, timing.peer_limit, output, "", timing.cap);
        }
        return h2_encode_timed_response_with(response, options, output, storage[0], timing, timing_clock, timing_early);
    }

fn h2_encode_timed_response_with<Clock, Render>(response: Response&, options: ResponseWireOptions,
    output: u8[..H2_HEADER_BLOCK_MAX]&, facts: TimingFacts&, timing: H2TimingOptions) -> H2ResponsePlan {
        let mode = timing.mode;
        let peer_limit = timing.peer_limit;
        let cap = timing.cap;
        let stamp = timing.stamp;
        if mode == ServerTiming.Off {
            return h2_encode_response(response, options, peer_limit, output, "", cap);
        }
        facts.final_ms = if stamp >= 0 {
            stamp
        } else {
            Clock()
        };
        let early = Render(facts);
        var result = h2_encode_response(response, options, peer_limit, output, early, cap);
        if result.error != ResponseError.None {
            result = h2_encode_response(response, options, peer_limit, output, "", cap);
        }
        result.timing_pending = result.error == ResponseError.None && result.trailers_eligible
            && output.len + TIMING_TRAILER_RESERVE <= min(cap, output.cap)
            && (peer_limit < 0 || result.terminal_header_list + TIMING_TRAILER_RESERVE + 32 <= peer_limit)
            && response.header_fields.len + (if result.timing_head_bytes > 0 {
                1
            } else {
                0
            }) < response.limits.header_count_max
            && TIMING_TRAILER_RESERVE <= response.limits.header_bytes_max
            - response.header_bytes.len - result.timing_head_bytes
            && TIMING_TRAILER_RESERVE <= response.limits.header_line_bytes_max;
        return result;
    }

fn h2_freeze_timing(request: H2RequestSlot&, peer_limit: i64, stamp: i64 = -1) {
    if !request.timing_pending || request.timing.len == 0 || request.cancelled || !request.output_finished
        || request.response_sent != request.response_count || !request.header_started
        || request.header_sent < request.header_block.len - request.terminal_bytes {
            return;
    }
    request.timing_pending = false;
    if request.timing_suppressed {
        return;
    }
    if request.timing[0].terminal_ms < 0 {
        request.timing[0].terminal_ms = if stamp >= 0 {
            stamp
        } else {
            timing_clock()
        };
    }
    let late = timing_late(request.timing[0]);
    if late.len == 0 || (peer_limit >= 0 && late.len + 45 > peer_limit - request.terminal_header_list) {
        return;
    }
    var fields = hpack::HpackFields {
    };
    if !h2_add_response_field(fields, "server-timing", late) {
        return;
    }
    var encoded: u8[..H2_HEADER_BLOCK_MAX] = [];
    if hpack::encode(fields, encoded, peer_limit) != hpack::HpackResult.Ok
        || encoded.len > min(request.timing_cap, request.header_block.cap) - request.header_block.len {
            return;
    }
    let skip_table_update = if request.terminal_bytes > 0 {
        1
    } else {
        0
    };
    request.header_block.append(encoded[skip_table_update..]);
    request.terminal_bytes += encoded.len - skip_table_update;
    request.terminal_header_list += late.len + 45;
}
