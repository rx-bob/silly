namespace silly;

import std;

import src.http.response.http_writer;
import src.http.response.response_identity;
import src.observability.access_log.telemetry;
import src.observability.access_log.types;
import src.runtime.lifecycle.lifecycle_types;
import src.server.connection.connection;
import src.transport.transport;

fn snapshot_response_headers(response: const Response&, out: AccessRespHeaders&) {
    out.count = 0;
    out.used_bytes = 0;
    let count = response_head_count(response);
    for index in count {
        if out.count >= ACCESS_RESP_HDR_CAP {
            break;
        }
        let field = header_view(response.header_fields, response.header_bytes, index);
        if out.used_bytes + field.name.len + field.value.len > ACCESS_RESP_HDR_STORAGE_CAP {
            break;
        }
        let name_start = out.used_bytes;
        for i in field.name.len {
            out.storage[out.used_bytes] = field.name[i];
            out.used_bytes += 1;
        }
        let val_start = out.used_bytes;
        for i in field.value.len {
            out.storage[out.used_bytes] = field.value[i];
            out.used_bytes += 1;
        }
        out.entries[out.count] = AccessRespHeaderEntry {
            name_start: name_start,
            name_bytes: field.name.len,
            val_start: val_start,
            val_bytes: field.value.len,
        };
        out.count += 1;
    }
}

fn capture_http1_orig_response(hooks: HookState&, connection: Connection&,
    response: const Response&) {
        if connection.slot < 0 || connection.slot >= hooks.access_telemetry.len {
            return;
        }
        let t .= hooks.access_telemetry[connection.slot];
        if (t.capture_mask & ACCESS_CAP_ORIG_RESP) == 0 || t.orig_frozen {
            return;
        }
        t.orig_status = response.status;
        snapshot_response_headers(response, t.orig_resp_headers);
        t.orig_frozen = true;
    }

fn capture_http1_response_head_telemetry(hooks: HookState&, connection: Connection&,
    response: const Response&, head_bytes: i64) {
        if connection.slot < 0 || connection.slot >= hooks.access_telemetry.len {
            return;
        }
        let t .= hooks.access_telemetry[connection.slot];
        if (t.capture_mask & ACCESS_CAP_HDR_BYTES) != 0 {
            let count = response_head_count(response);
            var text_bytes: i64 = 0;
            for index in count {
                let field = header_view(response.header_fields, response.header_bytes, index);
                text_bytes += field.name.len + field.value.len;
            }
            t.response_header_bytes = head_bytes;
            t.response_header_count = count;
            t.response_header_text_bytes = text_bytes;
        }
        if (t.capture_mask & ACCESS_CAP_RESP_HEADERS) != 0 {
            snapshot_response_headers(response, t.final_resp_headers);
        }
        if (t.capture_mask & ACCESS_CAP_TIMING) != 0 {
            let now_us = silly_transport::silly_native_access_clock();
            if t.timing.body_us < 0 {
                t.timing.body_us = t.timing.head_us;
            }
            t.timing.final_us = if now_us >= t.timing.body_us {
                now_us
            } else {
                t.timing.body_us
            };
        }
    }
