namespace silly;

import std;

import src.http.response.response_identity;
import src.policy.header_rewrite.header_rewrite;
import src.policy.response_policy_headers;
import src.policy.throttle_response.throttle_h1;
import src.routing.error_doc.error_doc_stream;
import src.routing.reproxy.reproxy_stream;
import src.streaming.core.stream_driver;

fn retain_stream_head<S>(slot: StreamSlot<S>&, response: Response&,
    options: ResponseWireOptions, cap: i64) -> ResponseError {
        if response.phase != ResponsePhase.Prepared || response.output.len != 0
            || options.request_method.len > slot.request_method.cap {
                return ResponseError.InvalidState;
        }
        if response.header_fields.len > slot.retained_fields.cap {
            return ResponseError.HeaderCountLimit;
        }
        if response.header_bytes.len > slot.retained_headers.cap {
            return ResponseError.HeaderBytesLimit;
        }
        slot.retained_fields.clear();
        slot.retained_headers.clear();
        slot.request_method.clear();
        slot.retained_fields.append(response.header_fields);
        slot.retained_headers.append(response.header_bytes);
        slot.request_method.append(options.request_method);
        slot.retained_trailer_count = response.trailer_count;
        slot.retained_limits = response.limits;
        slot.retained_cap = cap;
        return ResponseError.None;
    }

fn finalize_stream_head<R, A, S>(driver: StreamDriver<R, A, S> & , slot: StreamSlot<S>&,
    connection: Connection&, buffers: ConnectionBuffers) -> ResponseError {
        let metadata = slot.producer.continuation.metadata;
        var fields: HeaderField[>..] = [];
        var bytes: u8[>..] = [];
        var output: u8[>..] = [];
        var response = Response {
            limits: slot.retained_limits,
            header_fields: fields,
            header_bytes: bytes,
            output: output,
            phase: ResponsePhase.Prepared,
            mode: ResponseBodyMode.Stream,
            status: metadata.status,
            ..
        };
        let error = restore_stream_headers(slot, response);
        if error != ResponseError.None {
            return error;
        }
        let ed_error = maybe_merge_error_doc_stream_head(driver, driver.current, -1, response);
        if ed_error != ResponseError.None {
            return ed_error;
        }
        maybe_merge_reproxy_stream_head(driver, driver.current, -1, response);
        var options = ResponseWireOptions {
            http_minor: connection.http_minor,
            request_method: slot.request_method,
            close: connection.close_after_reply || metadata.close,
            stream_length: metadata.representation_length,
            ..
        };
        let policy_error = apply_response_policy(response, connection.response_policy);
        if policy_error != ResponseError.None {
            return policy_error;
        }
        apply_stream_head_options(slot, connection, options);
        let rewrite_error = apply_header_rewrite(response, header_rewrite_program(buffers.rewrite_plan,
            connection.rewrite_leaf, HeaderRewritePhase.Final));
        if rewrite_error != ResponseError.None {
            connection.rewrite_failed = true;
            return rewrite_error;
        }
        let identity_error = select_response_identity(
            response, buffers.identity, buffers.date_cache, metadata.upstream);
        if identity_error != ResponseError.None {
            return identity_error;
        }
        let comp_error = activate_stream_compressor_with(
            slot.compressor,
            response,
            options.request_method,
            options.stream_length,
            metadata.mime_compressible_known,
            metadata.mime_compressible,
        );
        if comp_error != ResponseError.None {
            return comp_error;
        }
        if slot.compressor.active {
            options.stream_length = -1;
        }
        h1_apply_response_throttle(connection, buffers, response, options.request_method, connection.turn_ms);
        return commit_stream_head(slot, connection, buffers, response, options);
    }

fn commit_stream_head<S>(slot: StreamSlot<S>&, connection: Connection&, buffers: ConnectionBuffers,
    response: Response&, options: ResponseWireOptions) -> ResponseError {
        let metadata = slot.producer.continuation.metadata;
        var wire: u8[>..] = [];
        let plan = prepare_timed_h1_head(wire, response, options, slot.retained_cap, connection);
        if plan.error != ResponseError.None {
            return plan.error;
        }
        if !retain_completion_metadata(slot, response) {
            return ResponseError.HeaderBytesLimit;
        }
        copy_server_bytes(buffers.head, wire);
        connection.head_bytes = wire.len;
        connection.completion.status = metadata.status;
        connection.close_after_reply = plan.close;
        slot.framing = plan.framing;
        slot.fixed_remaining = plan.body_bytes;
        slot.deferred = false;
        return ResponseError.None;
    }

fn apply_stream_head_options<S>(slot: StreamSlot<S>&, connection: Connection&,
    options: ResponseWireOptions&) {
        let metadata = slot.producer.continuation.metadata;
        if connection.streamed_input && connection.reader.status != BodyStatus.Complete
            && (metadata.status == 204 || metadata.status == 205 || metadata.status == 304) {
                options.close = true;
        }
        if slot.request_method == "HEAD" || metadata.status == 304 {
            options.representation_length = metadata.representation_length;
        }
        if connection.timing.len > 0 && connection.response_policy.server_timing != ServerTiming.Off {
            connection.timing[0].proxy = metadata.proxy_timing_early;
        }
    }

fn restore_stream_headers<S>(slot: StreamSlot<S>&, response: Response&) -> ResponseError {
    let error = restore_stream_head_fields(slot, response);
    if error != ResponseError.None {
        return error;
    }
    let metadata = slot.producer.continuation.metadata;
    let retained = copy_response_trailers(response,
        slot.retained_fields[slot.retained_fields.len - slot.retained_trailer_count..], slot.retained_headers);
    if retained != ResponseError.None {
        return retained;
    }
    return copy_response_trailers(response,
        metadata.header_fields[metadata.header_fields.len - metadata.trailer_count..], metadata.header_bytes);
}

fn restore_stream_head_fields<S>(slot: StreamSlot<S>&, response: Response&) -> ResponseError {
    let metadata = slot.producer.continuation.metadata;
    for index in if metadata.replace_headers {
        0
    } else {
        slot.retained_fields.len - slot.retained_trailer_count
    }
    {
        if !valid_response_offsets(slot.retained_fields[index], slot.retained_headers.len) {
            return ResponseError.InvalidHeader;
        }
        let field = header_view(slot.retained_fields, slot.retained_headers, index);
        if (metadata.content_type.len > 0 && header_name_equal(field.name, "Content-Type"))
            || ((metadata.content_range.len > 0 || metadata.suppress_content_range)
            && header_name_equal(field.name, "Content-Range"))
            || ((metadata.content_encoding.len > 0 || metadata.suppress_content_encoding)
            && header_name_equal(field.name, "Content-Encoding"))
            || (metadata.location.len > 0 && header_name_equal(field.name, "Location"))
            || (metadata.accept_ranges && header_name_equal(field.name, "Accept-Ranges")) {
                continue;
        }
        if add_header(response, field.name, field.value) != ResponseError.None {
            return response.error;
        }
    }
    for index in metadata.header_fields.len - metadata.trailer_count {
        if !valid_response_offsets(metadata.header_fields[index], metadata.header_bytes.len) {
            return ResponseError.InvalidHeader;
        }
        let field = header_view(metadata.header_fields, metadata.header_bytes, index);
        if add_header(response, field.name, field.value) != ResponseError.None {
            return response.error;
        }
    }
    if metadata.etag.len > 0 && add_header(response, "ETag", metadata.etag) != ResponseError.None {
        return response.error;
    }
    if metadata.last_modified.len > 0
        && add_header(response, "Last-Modified", metadata.last_modified) != ResponseError.None {
            return response.error;
    }
    if metadata.content_type.len > 0
        && add_header(response, "Content-Type", metadata.content_type) != ResponseError.None {
            return response.error;
    }
    if metadata.content_range.len > 0
        && add_header(response, "Content-Range", metadata.content_range) != ResponseError.None {
            return response.error;
    }
    if metadata.accept_ranges && add_header(response, "Accept-Ranges", "bytes") != ResponseError.None {
        return response.error;
    }
    if metadata.content_encoding.len > 0
        && add_header(response, "Content-Encoding", metadata.content_encoding) != ResponseError.None {
            return response.error;
    }
    if metadata.location.len > 0 && add_header(response, "Location", metadata.location) != ResponseError.None {
        return response.error;
    }
    if metadata.vary_accept_encoding && add_header(response, "Vary", "Accept-Encoding") != ResponseError.None {
        return response.error;
    }

    return ResponseError.None;
}

fn completion_metadata_fits(response: Response&) -> bool {
    if response.trailer_count == 0 {
        return true;
    }
    if response.trailer_count > 128 {
        return false;
    }
    var bytes: i64 = 0;
    for index in response_head_count(response)..response.header_fields.len {
        let field = response.header_fields[index];
        bytes += field.name_bytes + max(0, field.value_bytes);
    }
    return bytes <= 16384;
}

fn retain_completion_metadata<S>(slot: StreamSlot<S>&, response: Response&) -> bool {
    let metadata .= slot.producer.continuation.metadata;
    metadata.header_fields.clear();
    metadata.header_bytes.clear();
    metadata.trailer_count = 0;
    let head_count = response_head_count(response);
    var head_bytes: i64 = 0;
    if response.trailer_count != 0 {
        for index in head_count {
            let field = response.header_fields[index];
            head_bytes += field.name_bytes + field.value_bytes;
        }
    } else {
        head_bytes = response.header_bytes.len;
    }
    metadata.trailer_limit_count = response.limits.header_count_max - head_count;
    metadata.trailer_limit_bytes = response.limits.header_bytes_max - head_bytes;
    for index in head_count..response.header_fields.len {
        let field = response.header_fields[index];
        let name = response_trailer_name(response.header_bytes, field);
        let value = if field.value_bytes == -1 {
            ""
        } else {
            response.header_bytes[field.value_start..field.value_start + field.value_bytes]
        };
        if !store_stream_trailer(metadata, name, value, field.value_bytes == -1) {
            return false;
        }
    }
    return true;
}
