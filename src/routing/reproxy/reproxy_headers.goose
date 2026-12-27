namespace silly;

import quill from "../../../vendors/quill";

import src.http.core.http_headers;
import src.response.response;
import src.routing.reproxy.reproxy_types;
import src.server.core.server_diagnostics;
import src.server.core.server_options;
import src.streaming.metadata.stream_metadata_types;

fn peek_reproxy_url(response: const Response&, out_buf: u8[:], out_len: i64&) -> bool {
    out_len = 0;
    let header_count = response.header_fields.len - response.trailer_count;
    for index in header_count {
        let field = response.header_fields[index];
        let name = response.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if header_name_equal(name, "X-Reproxy-URL") {
            let value = response.header_bytes[field.value_start..field.value_start + field.value_bytes];
            if value.len <= out_buf.len {
                for pos in value.len {
                    out_buf[pos] = value[pos];
                }
                out_len = value.len;
            } else {
                out_len = -1;
            }
            return true;
        }
    }
    return false;
}

fn append_reproxy_response(dst: Response&, src: const Response&) {
    dst.trailer_count = src.trailer_count;
    dst.status = src.status;
    dst.phase = src.phase;
    dst.mode = src.mode;
    dst.error = src.error;
    for field in src.header_fields {
        dst.header_fields.push(field);
    }
    dst.header_bytes.append(src.header_bytes);
    dst.output.append(src.output);
}

fn copy_reproxy_response(dst: Response&, src: const Response&) {
    dst.header_fields.clear();
    dst.header_bytes.clear();
    dst.output.clear();
    dst.trailer_count = src.trailer_count;
    dst.status = src.status;
    dst.phase = src.phase;
    dst.mode = src.mode;
    dst.error = src.error;
    for field in src.header_fields {
        dst.header_fields.push(field);
    }
    dst.header_bytes.append(src.header_bytes);
    dst.output.append(src.output);
}

fn find_and_strip_reproxy_url(response: Response&, out_buf: u8[:], out_len: i64&) -> bool {
    out_len = 0;
    var found = false;
    var write_idx: i64 = 0;
    let header_count = response.header_fields.len - response.trailer_count;
    for index in header_count {
        let field = response.header_fields[index];
        let name = response.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if header_name_equal(name, "X-Reproxy-URL") {
            if !found {
                found = true;
                let value = response.header_bytes[field.value_start..field.value_start + field.value_bytes];
                if value.len <= out_buf.len {
                    for pos in value.len {
                        out_buf[pos] = value[pos];
                    }
                    out_len = value.len;
                } else {
                    out_len = -1;
                }
            }
            continue;
        }
        if write_idx != index {
            response.header_fields[write_idx] = field;
        }
        write_idx += 1;
    }
    if found {
        for index in header_count..response.header_fields.len {
            response.header_fields[write_idx] = response.header_fields[index];
            write_idx += 1;
        }
        while response.header_fields.len > write_idx {
            response.header_fields.pop();
        }
    }
    return found;
}

fn find_and_strip_reproxy_url(metadata: StreamMetadata&, out_buf: u8[:], out_len: i64&) -> bool {
    out_len = 0;
    var found = false;
    var write_idx: i64 = 0;
    let header_count = metadata.header_fields.len - metadata.trailer_count;
    for index in header_count {
        let field = metadata.header_fields[index];
        let name = metadata.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if header_name_equal(name, "X-Reproxy-URL") {
            if !found {
                found = true;
                let value = metadata.header_bytes[field.value_start..field.value_start + field.value_bytes];
                if value.len <= out_buf.len {
                    for pos in value.len {
                        out_buf[pos] = value[pos];
                    }
                    out_len = value.len;
                } else {
                    out_len = -1;
                }
            }
            continue;
        }
        if write_idx != index {
            metadata.header_fields[write_idx] = field;
        }
        write_idx += 1;
    }
    if found {
        for index in header_count..metadata.header_fields.len {
            metadata.header_fields[write_idx] = metadata.header_fields[index];
            write_idx += 1;
        }
        while metadata.header_fields.len > write_idx {
            metadata.header_fields.pop();
        }
    }
    return found;
}

fn reproxy_append_cookie(slot: ReproxySlot&, value: const u8[:]) -> bool {
    let name: const u8[:] = "Set-Cookie";
    if slot.cookie_count >= REPROXY_COOKIES_MAX
        || name.len + value.len > REPROXY_COOKIE_BYTES_MAX - slot.cookie_bytes_len {
            return false;
    }
    let name_start = slot.cookie_bytes_len;
    for index in name.len {
        slot.cookie_bytes[name_start + index] = name[index];
    }
    let value_start = name_start + name.len;
    for index in value.len {
        slot.cookie_bytes[value_start + index] = value[index];
    }
    slot.cookie_fields[slot.cookie_count] = HeaderField {
        name_start: name_start,
        name_bytes: name.len,
        value_start: value_start,
        value_bytes: value.len,
    };
    slot.cookie_count += 1;
    slot.cookie_bytes_len = value_start + value.len;
    return true;
}

fn snapshot_reproxy_set_cookies(slot: ReproxySlot&, response: Response&) {
    let header_count = response.header_fields.len - response.trailer_count;
    for index in header_count {
        let field = response.header_fields[index];
        let name = response.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if header_name_equal(name, "Set-Cookie") {
            let value = response.header_bytes[field.value_start..field.value_start + field.value_bytes];
            if !reproxy_append_cookie(slot, value) {
                break;
            }
        }
    }
}

fn snapshot_reproxy_set_cookies(slot: ReproxySlot&, metadata: StreamMetadata&) {
    let header_count = metadata.header_fields.len - metadata.trailer_count;
    for index in header_count {
        let field = metadata.header_fields[index];
        let name = metadata.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if header_name_equal(name, "Set-Cookie") {
            let value = metadata.header_bytes[field.value_start..field.value_start + field.value_bytes];
            if !reproxy_append_cookie(slot, value) {
                break;
            }
        }
    }
}

fn merge_reproxy_set_cookies(slot: ReproxySlot&, response: Response&) {
    for index in slot.cookie_count {
        let field = slot.cookie_fields[index];
        let name = slot.cookie_bytes[field.name_start..field.name_start + field.name_bytes];
        let value = slot.cookie_bytes[field.value_start..field.value_start + field.value_bytes];
        if response.header_fields.len >= response.limits.header_count_max
            || name.len + value.len > response.limits.header_bytes_max - response.header_bytes.len {
                break;
        }
        let name_start = response.header_bytes.len;
        response.header_bytes.append(name);
        let value_start = response.header_bytes.len;
        response.header_bytes.append(value);
        response.header_fields.push(HeaderField {
            name_start: name_start,
            name_bytes: name.len,
            value_start: value_start,
            value_bytes: value.len,
        });
    }
}

fn merge_reproxy_set_cookies(slot: ReproxySlot&, metadata: StreamMetadata&) {
    for index in slot.cookie_count {
        let field = slot.cookie_fields[index];
        let name = slot.cookie_bytes[field.name_start..field.name_start + field.name_bytes];
        let value = slot.cookie_bytes[field.value_start..field.value_start + field.value_bytes];
        if metadata.header_fields.len >= 128
            || name.len + value.len > 16384 - metadata.header_bytes.len {
                break;
        }
        let name_start = metadata.header_bytes.len;
        metadata.header_bytes.append(name);
        let value_start = metadata.header_bytes.len;
        metadata.header_bytes.append(value);
        metadata.header_fields.push(HeaderField {
            name_start: name_start,
            name_bytes: name.len,
            value_start: value_start,
            value_bytes: value.len,
        });
    }
}

fn reproxy_reset_response(response: Response&) {
    response.header_fields.clear();
    response.header_bytes.clear();
    response.output.clear();
    response.trailer_count = 0;
    response.status = 200;
    response.phase = ResponsePhase.Empty;
    response.mode = ResponseBodyMode.Buffered;
    response.error = ResponseError.None;
}

fn build_reproxy_502_response(response: Response&) {
    response.header_fields.clear();
    response.header_bytes.clear();
    response.output.clear();
    response.trailer_count = 0;
    response.status = 502;
    response.phase = ResponsePhase.Prepared;
    response.mode = ResponseBodyMode.Buffered;
    response.error = ResponseError.None;
    response.output.append("Bad Gateway");
}

fn emit_reproxy_diagnostic(destination: DiagnosticDestination, reason: const u8[:],
    delegations: i64) {
        let logger = destination.logger;
        if !quill::enabled(logger, quill::ERROR) {
            return;
        }
        var event = quill::Ev {
            fmt: logger.cfg.format,
            color: logger.use_color,
            body: [],
        };
        event.text("phase", "reproxy");
        event.text("reason", reason);
        event.int("delegations", delegations);
        deliver_server_diagnostic(destination, quill::ERROR, "reproxy failed", event.body);
    }
