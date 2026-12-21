namespace standalone;

import silly from "../../..";

import access_log.h3_access_telemetry;
import silly.src.http3.qpack.decoder;
import silly.src.http3.wire.priority;
import silly.src.observability.access_log.protocol_fields;
import silly.src.observability.access_log.render;
import silly.src.observability.access_log.telemetry;
import silly.src.observability.access_log.types;
import silly.src.routing.types.access_log_plan;

struct H3AccessState {
    enabled: bool = false,
    registry: i64 = 0,
    sink_ids: i64[256] = [0; 256],
    plan: silly::AccessLogPlan = silly::AccessLogPlan {
    },
    provider_handle: i64 = 0,
    slots: H3AccessStreamMeta[>..] = [],
}

struct H3RespHeadTelemetry {
    status: i64 = 0,
    header_bytes: i64 = 0,
    header_count: i64 = 0,
    header_text_bytes: i64 = 0,
    body_len: i64 = 0,
    now_us: i64 = 0,
}

struct H3AccessEmitConn {
    conn_i64: const i64[:] = [],
    conn_text: const u8[:] = "",
    peer20: const u8[:] = "",
    local20: const u8[:] = "",
}

struct H3AccessEmitStream {
    slot_idx: i64 = 0,
    stream_id: i64 = 0,
    req_path: const u8[:] = "",
    status: i64 = 0,
    err: const u8[:] = "",
}

fn h3_access_init(
    state: H3AccessState&,
    registry: i64,
    sink_ids: i64[256],
    plan_handle: i64,
    provider_handle: i64,
) {
    state.registry = registry;
    state.sink_ids = sink_ids;
    state.provider_handle = provider_handle;
    state.enabled = registry != 0 && plan_handle != 0 && state.plan.declarations.len > 0;
}

fn h3_access_init_plan(
    state: H3AccessState&,
    registry: i64,
    sink_ids: i64[256],
    plan: silly::AccessLogPlan,
    provider_handle: i64,
) {
    state.registry = registry;
    state.sink_ids = sink_ids;
    state.plan = plan;
    state.provider_handle = provider_handle;
    state.enabled = registry != 0 && plan.declarations.len > 0;
}

fn h3_access_ensure_slot(state: H3AccessState&, slot_idx: i64) {
    if !state.enabled || slot_idx < 0 {
        return;
    }
    while state.slots.len <= slot_idx {
        state.slots.push(H3AccessStreamMeta {
        });
    }
}

fn h3_access_reset_slot(state: H3AccessState&, slot_idx: i64, now_us: i64) {
    if !state.enabled || slot_idx < 0 {
        return;
    }
    h3_access_ensure_slot(state, slot_idx);
    state.slots[slot_idx] = H3AccessStreamMeta {
        active: true,
        accepted_us: now_us,
        request_us: now_us,
    };
}

fn h3_access_clear_slot(state: H3AccessState&, slot_idx: i64) {
    if !state.enabled || slot_idx < 0 || slot_idx >= state.slots.len {
        return;
    }
    state.slots[slot_idx].active = false;
}

fn h3_access_mark_qpack_blocked(state: H3AccessState&, slot_idx: i64) {
    if !state.enabled || slot_idx < 0 {
        return;
    }
    h3_access_ensure_slot(state, slot_idx);
    state.slots[slot_idx].ever_qpack_blocked = true;
}

fn h3_access_add_req_stream_bytes(state: H3AccessState&, slot_idx: i64, n: i64) {
    if !state.enabled || slot_idx < 0 || n <= 0 {
        return;
    }
    h3_access_ensure_slot(state, slot_idx);
    state.slots[slot_idx].req_stream_bytes += n;
}

fn h3_access_add_resp_stream_bytes(state: H3AccessState&, slot_idx: i64, n: i64) {
    if !state.enabled || slot_idx < 0 || n <= 0 {
        return;
    }
    h3_access_ensure_slot(state, slot_idx);
    state.slots[slot_idx].resp_stream_bytes += n;
}

fn h3_access_record_req_headers(
    state: H3AccessState&,
    slot_idx: i64,
    header_bytes: i64,
    header_count: i64,
    header_text_bytes: i64,
) {
    if !state.enabled || slot_idx < 0 {
        return;
    }
    h3_access_ensure_slot(state, slot_idx);
    state.slots[slot_idx].req_header_bytes = header_bytes;
    state.slots[slot_idx].req_header_count = header_count;
    state.slots[slot_idx].req_header_text_bytes = header_text_bytes;
}

fn h3_access_record_resp_head(
    state: H3AccessState&,
    slot_idx: i64,
    head: H3RespHeadTelemetry,
) {
    if !state.enabled || slot_idx < 0 {
        return;
    }
    h3_access_ensure_slot(state, slot_idx);
    state.slots[slot_idx].status = head.status;
    state.slots[slot_idx].resp_header_bytes = head.header_bytes;
    state.slots[slot_idx].resp_header_count = head.header_count;
    state.slots[slot_idx].resp_header_text_bytes = head.header_text_bytes;
    state.slots[slot_idx].resp_body_len = head.body_len;
    state.slots[slot_idx].head_us = head.now_us;
}

fn h3_access_on_req_headers(
    state: H3AccessState&,
    slot_idx: i64,
    header_bytes: i64,
    qpack_out: const http3_qpack::QpackFieldSection&,
    prio: http3_wire::H3Priority,
    now_us: i64,
) {
    if !state.enabled || slot_idx < 0 {
        return;
    }
    h3_access_ensure_slot(state, slot_idx);
    state.slots[slot_idx].req_header_bytes = header_bytes;
    state.slots[slot_idx].req_header_count = qpack_out.fields.len;
    var text_bytes: i64 = 0;
    for i in 0..qpack_out.fields.len {
        let f = qpack_out.fields[i];
        let name = qpack_out.buf[f.name_off..f.name_off + f.name_len];
        let val = qpack_out.buf[f.value_off..f.value_off + f.value_len];
        text_bytes += f.name_len + f.value_len;
        if name == ":authority" {
            state.slots[slot_idx].authority.clear();
            let n = if val.len < 256 {
                val.len
            } else {
                256
            };
            for j in 0..n {
                state.slots[slot_idx].authority.push(val[j]);
            }
        } else if name == ":method" {
            state.slots[slot_idx].method_len = h3_access_copy_slice(state.slots[slot_idx].method, val);
        } else if name == ":path" {
            var q_idx: i64 = -1;
            for j in 0..val.len {
                if val[j] == '?' {
                    q_idx = j;
                    break;
                }
            }
            let p_len = if q_idx >= 0 {
                q_idx
            } else {
                val.len
            };
            let pn = if p_len < 256 {
                p_len
            } else {
                256
            };
            state.slots[slot_idx].path.clear();
            for j in 0..pn {
                state.slots[slot_idx].path.push(val[j]);
            }
            state.slots[slot_idx].query.clear();
            if q_idx >= 0 && q_idx + 1 < val.len {
                let qn = if val.len - (q_idx + 1) < 256 {
                    val.len - (q_idx + 1)
                } else {
                    256
                };
                for j in 0..qn {
                    state.slots[slot_idx].query.push(val[q_idx + 1 + j]);
                }
            }
        }
    }
    state.slots[slot_idx].req_header_text_bytes = text_bytes;
    state.slots[slot_idx].extensible_priorities_bytes = h3_access_format_priority(
        prio, state.slots[slot_idx].extensible_priorities);
    if state.slots[slot_idx].request_us == 0 {
        state.slots[slot_idx].request_us = now_us;
    }
}

fn h3_access_record_body_done(state: H3AccessState&, slot_idx: i64, now_us: i64) {
    if !state.enabled || slot_idx < 0 || slot_idx >= state.slots.len {
        return;
    }
    state.slots[slot_idx].body_us = now_us;
}

fn h3_access_record_terminal(state: H3AccessState&, slot_idx: i64, now_us: i64) {
    if !state.enabled || slot_idx < 0 || slot_idx >= state.slots.len {
        return;
    }
    state.slots[slot_idx].final_us = now_us;
    state.slots[slot_idx].terminal_us = now_us;
}

fn h3_access_emit_stream(
    state: H3AccessState&,
    conn: H3AccessEmitConn,
    stream: H3AccessEmitStream,
) {
    if !state.enabled || state.registry == 0 || state.plan.declarations.len == 0 {
        return;
    }
    if stream.slot_idx < 0 || stream.slot_idx >= state.slots.len {
        return;
    }
    let selection = silly::effective_access_logs(state.plan, silly::HostSelection {
    }, stream.req_path);
    if selection.ids.len == 0 {
        return;
    }
    var telemetry = silly::AccessTelemetry {
    };
    let meta = state.slots[stream.slot_idx];
    h3_access_populate_telemetry(telemetry, stream.stream_id, meta, conn.conn_i64, conn.conn_text);
    telemetry.timing.accepted_us = meta.accepted_us;
    telemetry.timing.request_us = meta.request_us;
    telemetry.timing.head_us = meta.head_us;
    telemetry.timing.body_us = meta.body_us;
    telemetry.timing.final_us = meta.final_us;
    telemetry.timing.terminal_us = meta.terminal_us;
    var peer_ip: u8[64] = [0; 64];
    var peer_port: i64 = 0;
    let peer_ip_len = h3_access_decode_addr20(conn.peer20, peer_ip[..], peer_port);
    var local_ip: u8[64] = [0; 64];
    var local_port: i64 = 0;
    let local_ip_len = h3_access_decode_addr20(conn.local20, local_ip[..], local_port);
    telemetry.protocol_bytes = h3_access_copy_slice(telemetry.protocol, "HTTP/3.0");
    telemetry.local_addr_bytes = h3_access_copy_slice(telemetry.local_addr, local_ip[..local_ip_len]);
    telemetry.local_port = local_port;
    telemetry.remote_port = peer_port;
    telemetry.url_path_bytes = h3_access_copy_slice(telemetry.url_path, meta.path[..]);
    telemetry.query_bytes = h3_access_copy_slice(telemetry.query, meta.query[..]);
    telemetry.host_name_bytes = h3_access_copy_slice(telemetry.host_name, meta.authority[..]);
    let data = silly::AccessLogData {
        peer: peer_ip[..peer_ip_len],
        authority: meta.authority[..],
        method: meta.method[..meta.method_len],
        request_line: stream.req_path,
        status: stream.status,
        payload_bytes: meta.resp_body_len,
        duration_us: if meta.terminal_us > meta.request_us {
            meta.terminal_us - meta.request_us
        } else {
            0
        },
        error: stream.err,
        telemetry: telemetry,
    };
    var lengths: i64[256] = [-2; 256];
    var scratch: u8[8192] = [0; 8192];
    for id in selection.ids {
        let format_id = state.plan.declarations[id].format_id;
        if lengths[format_id] == -2 {
            lengths[format_id] = silly::render_access_log_into(
                scratch[..],
                silly::access_log_format_text(state.plan, id),
                state.plan.formats[format_id],
                data,
            );
        }
        if lengths[format_id] >= 0 {
            let _ = silly_transport::access_log_sink_enqueue(
                state.registry, state.sink_ids[id], scratch[..lengths[format_id]]);
        } else {
            let _ = silly_transport::access_log_sink_enqueue(state.registry, state.sink_ids[id], "");
        }
    }
}
