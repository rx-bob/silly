namespace silly;

import std;

import src.http.response.http_writer;
import src.http.response.response_identity;
import src.observability.access_log.telemetry;
import src.observability.access_log.types;
import src.runtime.lifecycle.lifecycle_types;
import src.server.connection.connection;

fn capture_http1_response_head_telemetry(hooks: HookState&, connection: Connection&,
    response: const Response&, head_bytes: i64) {
    if connection.slot < 0 || connection.slot >= hooks.access_telemetry.len {
        return;
    }
    let t .= hooks.access_telemetry[connection.slot];
    if (t.capture_mask & ACCESS_CAP_HDR_BYTES) == 0 {
        return;
    }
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
