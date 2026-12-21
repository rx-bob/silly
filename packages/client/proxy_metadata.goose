namespace silly_client;

import silly from "../..";

import std;

import .errors;
import .forward_tokens;
import .header_forwarding;
import .location_rewrite;
import .native;
import .proxy_step;
import .proxy_types;
import .request;
import .response;
import .transport;
import .types;
import silly;

fn proxy_prepare<F, I>(state: ProxyTransfer&, out: silly::ChunkWriter&) -> silly::StreamStep {
    if !state.head.bodyless && state.body.len < max(state.inspection_bytes_max, 4096) {
        var bytes: u8[4096] = [0; 4096];
        let cap = if state.inspection_bytes_max > 0 {
            state.inspection_bytes_max
        } else {
            4096
        };
        let copied = read(state.upstream, bytes[..min(bytes.len, cap - state.body.len)]);
        if !copied.ok {
            state.failure.error = copied.error;
            return proxy_failure(state, out, F);
        }
        state.body.append(bytes[..copied.count]);
    }
    let latest = snapshot(state.upstream, state.capture_timing);
    proxy_update_timing(state, latest);
    if !latest.ok || latest.status == ClientStatus.Failed {
        state.failure.error = latest.error;
        state.failure.phase = latest.phase;
        return proxy_failure(state, out, F);
    }
    if state.inspection_bytes_max > 0 && !state.head.bodyless {
        if latest.pending_bytes > state.inspection_bytes_max - state.body.len {
            state.failure.error = ClientError.Limit;
            return proxy_failure(state, out, F);
        }
        if latest.status != ClientStatus.Complete || latest.pending_bytes != 0 {
            return proxy_wait(state);
        }
    } else if state.body.len == 0 && !state.head.bodyless && latest.status != ClientStatus.Complete {
        return proxy_wait(state);
    }
    if state.forward_close_connection {
        let original = forward_response_headers(state.head);
        if original.error != ClientError.None {
            state.failure.error = original.error;
            return proxy_failure(state, out, F);
        }
        state.upstream_close = original.connection_close;
    }
    let inspected = I(ProxyInspection {
        status_code: state.head.status_code,
        tag: state.tag,
        decoded: state.head.decoded,
        buffered: state.inspection_bytes_max > 0,
    }, state.head, if state.inspection_bytes_max > 0 {
        state.body
    } else {
        ""
    });
    state.inspected = true;
    if inspected != 0 {
        state.head.status_code = inspected;
    }
    if state.head.status_code < 200 || state.head.status_code > 599 {
        state.failure.error = ClientError.Invalid;
        return proxy_failure(state, out, F);
    }
    let published = proxy_publish(state, out);
    if published != ClientError.None {
        state.failure.error = published;
        return proxy_failure(state, out, F);
    }
    state.published = true;
    return silly::StreamStep.Wait {
        wake: silly::Wake.Ready,
    };
}

fn apply_proxy_location_rewrite(state: ProxyTransfer&, forwarded: ForwardHeaders&) -> ClientError {
    var pool_base: u8[4096] = [0; 4096];
    var base_len: i64 = 0;
    if state.location_has_pool {
        base_len = silly_client_upstream_base(state.upstream.epoch, state.upstream.token, pool_base);
        if base_len < 0 {
            return client_error(-base_len);
        }
    }
    return rewrite_response_locations(forwarded, LocationRewriteTarget {
        public_scheme: state.location_bytes[..state.location_public_scheme_end],
        public_authority: state.location_bytes[state.location_public_scheme_end..state.location_public_auth_end],
        mount_prefix: state.location_bytes[state.location_public_auth_end..state.location_mount_end],
        upstream_url: if state.location_has_pool {
            pool_base[..base_len]
        } else {
            state.location_bytes[state.location_incoming_end..state.location_upstream_end]
        },
        host_mode: state.location_host_mode,
        incoming_authority: state.location_bytes[state.location_mount_end..state.location_incoming_end],
    });
}

fn proxy_publish(state: ProxyTransfer&, out: silly::ChunkWriter&) -> ClientError {
    let metadata = out.metadata;
    guard metadata else {
        return ClientError.Invalid;
    }
    metadata.upstream = false;
    var forwarded = forward_response_headers(state.head);
    if forwarded.error != ClientError.None {
        return forwarded.error;
    }
    if state.location_mode != LocationRewriteMode.Disabled
        && state.location_public_auth_end > state.location_public_scheme_end
        && has_location_header(forwarded.fields, forwarded.bytes) {
            let lr_err = apply_proxy_location_rewrite(state, forwarded);
            if lr_err != ClientError.None {
                return lr_err;
            }
    }
    var announced = ForwardHeaders {
    };
    if state.head.trailer_announced {
        announced = forward_response_trailer_names(state.upstream, state.head);
    }
    if announced.error != ClientError.None {
        return announced.error;
    }
    if state.inspection_bytes_max > 0 {
        let tail = trailers(state.upstream);
        if !tail.ok {
            return tail.error;
        }
        if !tail.ready {
            return ClientError.Protocol;
        }
        let added = append_available_trailer_names(announced, tail, state.head);
        if added != ClientError.None {
            return added;
        }
    }
    metadata.status = state.head.status_code;
    metadata.header_fields = forwarded.fields;
    metadata.header_bytes = forwarded.bytes;
    metadata.replace_headers = true;
    metadata.close = (state.input_enabled && !state.input_ended) || state.upstream_close;
    metadata.representation_length = -1;
    metadata.proxy_timing_early = if state.capture_timing {
        state.proxy_timing
    } else {
        silly::ProxyTimingFacts {
        }
    };
    if state.method == "HEAD" || state.head.status_code == 304 {
        metadata.representation_length = proxy_representation_length(state.head);
    } else if state.inspection_bytes_max > 0 && state.head.status_code != 204 && state.head.status_code != 205 {
        metadata.representation_length = state.body.len;
    }
    for index in announced.fields.len {
        let name = forward_header(announced, index).name;
        if !silly::declare_trailer(out, name) {
            return ClientError.Limit;
        }
    }
    metadata.upstream = true;
    metadata.ready = true;
    return ClientError.None;
}

fn decoded_trailer_allowed(name: u8[:]) -> bool {
    return request_name_equal(name, "Server-Timing");
}

fn forward_contains_name(headers: ForwardHeaders&, name: u8[:]) -> bool {
    for index in headers.fields.len {
        if request_name_equal(forward_header(headers, index).name, name) {
            return true;
        }
    }
    return false;
}

fn proxy_trailer_allowed(head: ClientResponse&, connections: ConnectionTokens, name: u8[:]) -> bool {
    return silly::response_trailer_allowed(name) && !hop_header(name)
        && !connection_token(connections, name)
        && (!head.decoded || decoded_trailer_allowed(name));
}

fn append_available_trailer_names(names: ForwardHeaders&, tail: ClientTrailers,
    head: ClientResponse&) -> ClientError {
        if tail.fields.len == 0 {
            return ClientError.None;
        }
        var incoming: RequestHeader[..128] = [];
        for index in head.fields.len {
            let field = response_header(head, index);
            incoming.push(RequestHeader {
                name: field.name,
                value: field.value,
            });
        }
        let connections = connection_tokens(incoming);
        if connections.error != ClientError.None {
            return connections.error;
        }
        for index in tail.fields.len {
            let field = trailer_header(tail, index);
            if proxy_trailer_allowed(head, connections, field.name)
                && !forward_contains_name(names, field.name)
                && !append_forward_header(names, field.name, "") {
                    return names.error;
            }
        }
        return ClientError.None;
    }

fn forward_response_trailer_names(request: ClientRequest, head: ClientResponse&) -> ForwardHeaders {
    var out = ForwardHeaders {
    };
    var incoming: RequestHeader[..128] = [];
    for index in head.fields.len {
        let field = response_header(head, index);
        incoming.push(RequestHeader {
            name: field.name,
            value: field.value,
        });
    }
    let connections = connection_tokens(incoming);
    if connections.error != ClientError.None {
        out.error = connections.error;
        return out;
    }
    var raw: u8[16384] = [0; 16384];
    let copied = headers(request, raw);
    if !copied.ok {
        out.error = copied.error;
        return out;
    }
    let bytes = raw[..copied.count];
    let first = find(bytes, "\r\n");
    if first < 0 {
        out.error = ClientError.Protocol;
        return out;
    }
    var at = first + 2;
    while at < bytes.len {
        let relative = find(bytes[at..], "\r\n");
        if relative < 0 {
            out.error = ClientError.Protocol;
            return out;
        }
        if relative == 0 {
            return out;
        }
        let line = bytes[at..at + relative];
        let colon = find(line, ":");
        if colon > 0 && response_name_equal(line[..colon], "Trailer") {
            append_announced_trailer_names(out, line[colon + 1..], head, connections);
            if out.error != ClientError.None {
                return out;
            }
        }
        at += relative + 2;
    }
    return out;
}

fn append_announced_trailer_names(out: ForwardHeaders&, value: u8[:], head: ClientResponse&,
    connections: ConnectionTokens) {
        var item: i64 = 0;
        while item < value.len {
            var separator = item;
            while separator < value.len && value[separator] != ',' {
                separator += 1;
            }
            var start = item;
            var end = separator;
            while start < end && (value[start] == ' ' || value[start] == '\t') {
                start += 1;
            }
            while end > start && (value[end - 1] == ' ' || value[end - 1] == '\t') {
                end -= 1;
            }
            let name = value[start..end];
            if request_token(name) && proxy_trailer_allowed(head, connections, name)
                && !forward_contains_name(out, name) && !append_forward_header(out, name, "") {
                    return;
            }
            item = separator;
            if separator < value.len {
                item += 1;
            }
        }
    }

fn proxy_capture_telemetry(state: ProxyTransfer&, metadata: silly::StreamMetadata&) {
    if (!state.capture_proxy_bytes && !state.capture_proxy_tls) || state.upstream.token == 0 {
        return;
    }
    var text_buf: u8[256] = [0; 256];
    let tel = proxy_telemetry(state.upstream, text_buf);
    if !tel.ok {
        return;
    }
    var out = silly::AccessProxyTelemetry {
        active: true,
        ..
    };
    if state.capture_proxy_bytes && tel.capture_bytes {
        out.req_header_bytes = tel.req_header_bytes;
        out.req_body_bytes = tel.req_body_bytes;
        out.resp_header_bytes = tel.resp_header_bytes;
        out.resp_body_bytes = tel.resp_body_bytes;
    }
    if state.capture_proxy_tls && tel.capture_tls {
        out.tls.active = true;
        out.tls.cipher_bits = tel.tls_cipher_bits;
        out.tls.session_reused = if tel.tls_session_reused { 1 } else { 0 };
        let proto_len = if tel.tls_protocol.len <= out.tls.protocol_version.len {
            tel.tls_protocol.len
        } else {
            out.tls.protocol_version.len
        };
        out.tls.protocol_version_bytes = proto_len;
        for i in proto_len {
            out.tls.protocol_version[i] = tel.tls_protocol[i];
        }
        let cipher_len = if tel.tls_cipher.len <= out.tls.cipher.len {
            tel.tls_cipher.len
        } else {
            out.tls.cipher.len
        };
        out.tls.cipher_bytes = cipher_len;
        for i in cipher_len {
            out.tls.cipher[i] = tel.tls_cipher[i];
        }
    }
    metadata.proxy_telemetry = out;
}

fn proxy_finish_trailers(state: ProxyTransfer&, out: silly::ChunkWriter&) -> ClientError {
    let metadata = out.metadata;
    guard metadata else {
        return ClientError.Invalid;
    }
    if state.capture_timing {
        metadata.proxy_timing_completed = state.proxy_timing;
    }
    proxy_capture_telemetry(state, metadata);
    let tail = trailers(state.upstream);
    if !tail.ok {
        return tail.error;
    }
    if !tail.ready {
        return ClientError.Protocol;
    }
    if tail.fields.len == 0 {
        state.trailers_done = true;
        return ClientError.None;
    }
    var incoming: RequestHeader[..128] = [];
    for index in state.head.fields.len {
        let field = response_header(state.head, index);
        incoming.push(RequestHeader {
            name: field.name,
            value: field.value,
        });
    }
    let connections = connection_tokens(incoming);
    if connections.error != ClientError.None {
        return connections.error;
    }
    for index in tail.fields.len {
        let field = trailer_header(tail, index);
        if !proxy_trailer_allowed(state.head, connections, field.name) {
            continue;
        }
        if !silly::add_trailer(out, field.name, field.value) {
            return ClientError.Limit;
        }
    }
    state.trailers_done = true;
    return ClientError.None;
}

fn proxy_representation_length(head: ClientResponse&) -> i64 {
    var headers: RequestHeader[..128] = [];
    var lengths: i64 = 0;
    for index in head.fields.len {
        let field = response_header(head, index);
        headers.push(RequestHeader {
            name: field.name,
            value: field.value,
        });
        if request_name_equal(field.name, "Content-Length") {
            lengths += 1;
        }
    }
    let tokens = connection_tokens(headers);
    if lengths != 1 || tokens.error != ClientError.None || connection_token(tokens, "Content-Length") {
        return -1;
    }
    let value = get_header(head, "Content-Length");
    if !value.present || value.value.len == 0 {
        return -1;
    }
    var length: i64 = 0;
    for byte in value.value {
        if byte < '0' || byte > '9' {
            return -1;
        }
        let digit = (byte - '0') as i64;
        if length > (9223372036854775807 - digit) / 10 {
            return -1;
        }
        length = length * 10 + digit;
    }
    return length;
}

fn proxy_failure<F>(state: ProxyTransfer&, out: silly::ChunkWriter&) -> silly::StreamStep {
    abandon(state.upstream);
    if state.published {
        let fallback = out.failure;
        if fallback {
            state.failure.tag = state.tag;
            let mapped = F(state.failure);
            fallback.selected = true;
            fallback.status = if mapped.status >= 200 && mapped.status <= 599 {
                mapped.status
            } else {
                500
            };
            fallback.body = mapped.body;
            fallback.content_type = mapped.content_type;
        }
        return silly::StreamStep.Failed {
            reason: silly::StreamError.Transport,
        };
    }
    state.failure.tag = state.tag;
    state.error_response = F(state.failure);
    if state.error_response.status < 200 || state.error_response.status > 599 {
        state.error_response = ProxyErrorResponse {
            status: 500,
            ..
        };
    }
    state.failed = true;
    state.input.clear();
    state.input_enabled = false;
    return proxy_error_step(state, out);
}

fn proxy_error_step(state: ProxyTransfer&, out: silly::ChunkWriter&) -> silly::StreamStep {
    if !state.published {
        let metadata = out.metadata;
        guard metadata else {
            return silly::StreamStep.Failed {
                reason: silly::StreamError.InvalidStep,
            };
        }
        metadata.status = state.error_response.status;
        metadata.upstream = false;
        metadata.header_fields.clear();
        metadata.header_bytes.clear();
        metadata.trailer_count = 0;
        if state.capture_timing && state.upstream.token != 0 {
            let latest = snapshot(state.upstream, state.capture_timing);
            proxy_update_timing(state, latest);
            metadata.proxy_timing_early = state.proxy_timing;
            metadata.proxy_timing_completed = state.proxy_timing;
        }
        proxy_capture_telemetry(state, metadata);
        metadata.content_type = state.error_response.content_type;
        metadata.replace_headers = true;
        metadata.close = !state.input_ended;
        metadata.representation_length = if state.error_response.status == 204 || state.error_response.status == 205 {
            -1
        } else {
            state.error_response.body.len
        };
        metadata.ready = true;
        state.published = true;
        state.body.clear();
        state.body.append(state.error_response.body);
        state.body_sent = 0;
        return silly::StreamStep.Wait {
            wake: silly::Wake.Ready,
        };
    }
    if state.body_sent < state.body.len {
        return proxy_emit_owned(state, out);
    }
    return if out.bytes.len == 0 {
        proxy_wait(state)
    } else {
        silly::StreamStep.Done
    };
}
