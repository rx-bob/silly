namespace silly;

import std;

import src.http.parser.http_head_types;
import src.http2.session.connection;
import src.http2.session.frame.priority;
import src.http2.wire.frames;
import src.observability.access_log.telemetry;
import src.observability.access_log.types;
import src.runtime.lifecycle.lifecycle_types;
import src.server.access_log.capture;
import src.server.connection.connection;
import src.transport.transport;

fn h2_copy_bounded(dst: u8[:], len_out: i64&, src: const u8[:]) {
    let n = min(dst.len, src.len);
    for i in n {
        dst[i] = src[i];
    }
    len_out = n;
}

fn h2_reset_access_telemetry(hooks: HookState&, slot: i64) {
    if slot < 0 || slot >= hooks.h2_access_telemetry.len {
        return;
    }
    reset_access_telemetry(hooks.h2_access_telemetry[slot]);
}

fn h2_capture_should_skip(hooks: HookState&, slot: i64, fields_mask: i64) -> bool {
    if slot < 0 || slot >= hooks.h2_access_telemetry.len {
        return true;
    }
    if (fields_mask & ACCESS_CAP_ANY_TELEMETRY) == 0 {
        if (fields_mask & ACCESS_FIELD_U) != 0 {
            reset_access_telemetry(hooks.h2_access_telemetry[slot]);
        }
        return true;
    }
    return false;
}

fn h2_capture_request_start(hooks: HookState&, key: H2StreamKey, request: const H2RequestSlot&,
    connection: const Connection&, fields_mask: i64) {
        let slot = key.slot;
        let connection_slot = key.connection_slot;
        let stream_id = key.stream_id;
        if h2_capture_should_skip(hooks, slot, fields_mask) {
            return;
        }
        let t .= hooks.h2_access_telemetry[slot];
        reset_access_telemetry(t);
        t.capture_mask = fields_mask;
        t.h2.active = true;
        let proto = "HTTP/2.0";
        for i in proto.len {
            t.protocol[i] = proto[i];
        }
        t.protocol_bytes = proto.len;
        t.h2.stream_id = stream_id;
        t.request_id = slot;
        if connection_slot >= 0 && connection_slot < hooks.access_telemetry.len {
            t.connection_id = hooks.access_telemetry[connection_slot].connection_id;
            if (fields_mask & ACCESS_CAP_TLS) != 0 {
                t.tls = hooks.access_telemetry[connection_slot].tls;
            }
        }
        let parsed = h2_request_head(request.headers).parsed;
        var cookie: u8[>..] = [];
        var fields: HeaderView[>..] = [];
        h2_request_views(request.headers, parsed, cookie, fields);
        t.request_header_bytes = request.headers.bytes.len;
        var count: i64 = 0;
        var text_bytes: i64 = 0;
        for field in fields {
            let name = field.name;
            let value = field.value;
            if name.len > 0 && name[0] != ':' {
                count += 1;
                text_bytes += name.len + value.len;
                if (fields_mask & ACCESS_CAP_EXT_PRIORITY) != 0 && ascii_eq_ci(name, "priority") {
                    h2_capture_extensible_priority(t.h2, value);
                }
            }
        }
        t.request_header_count = count;
        t.request_header_text_bytes = text_bytes;
        if (fields_mask & ACCESS_CAP_TIMING) != 0 {
            t.timing.request_us = silly_transport::silly_native_access_clock();
        }
        if (fields_mask & ACCESS_CAP_URI_PARTS) != 0 {
            var q: i64 = -1;
            for i in parsed.target.len {
                if parsed.target[i] == '?' {
                    q = i;
                    break;
                }
            }
            if q >= 0 {
                h2_copy_bounded(t.url_path, t.url_path_bytes, parsed.target[..q]);
                h2_copy_bounded(t.query, t.query_bytes, parsed.target[q..]);
            } else {
                h2_copy_bounded(t.url_path, t.url_path_bytes, parsed.target);
            }
        }
        if (fields_mask & ACCESS_CAP_HOST_NAME) != 0 && parsed.host.len > 0 {
            h2_copy_bounded(t.host_name, t.host_name_bytes, parsed.host);
        }
    }

fn h2_capture_priority_frame(hooks: HookState&, owner: const H2OwnerStorage&, session: const H2ConnectionState&,
    header: http2_wire::FrameHeader, payload: const u8[:]) {
        if hooks.h2_access_telemetry.len == 0 || header.kind != 2 || payload.len < 5 {
            return;
        }
        let key = h2_stream_find(owner.streams, session.streams.slot, session.generation, header.stream_id);
        if key.slot < 0 || key.slot >= hooks.h2_access_telemetry.len {
            return;
        }
        h2_apply_priority_fields(hooks.h2_access_telemetry[key.slot].h2, h2_decode_priority_fields(payload));
    }

fn h2_capture_emit_telemetry(hooks: HookState&, slot: i64, connection_slot: i64, request: const H2RequestSlot&,
    fields_mask: i64) {
        if slot < 0 || slot >= hooks.h2_access_telemetry.len || (fields_mask & ACCESS_CAP_ANY_TELEMETRY) == 0 {
            return;
        }
        let t .= hooks.h2_access_telemetry[slot];
        t.request_body_bytes = request.request_received;
        t.response_header_bytes = request.header_block.len;
        t.response_header_count = request.response_count;
        t.response_header_text_bytes = request.response_header_list;
        if (fields_mask & ACCESS_CAP_ORIG_RESP) != 0 && t.orig_status <= 0 && request.response_started {
            t.orig_status = request.completion.status;
        }
        if (fields_mask & ACCESS_CAP_TLS) != 0 && connection_slot >= 0 && connection_slot < hooks.access_telemetry.len {
            t.tls = hooks.access_telemetry[connection_slot].tls;
        }
        if (fields_mask & ACCESS_CAP_TIMING) != 0 {
            t.timing.terminal_us = silly_transport::silly_native_access_clock();
        }
    }
