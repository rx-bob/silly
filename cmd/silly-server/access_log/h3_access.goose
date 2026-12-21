namespace standalone;

import silly from "../../..";

import silly.src.http3.qpack.decoder;
import silly.src.http3.wire.priority;
import silly.src.observability.access_log.protocol_fields;
import silly.src.observability.access_log.telemetry;
import silly.src.observability.access_log.render;
import silly.src.observability.access_log.types;
import silly.src.routing.types.access_log_plan;

/// Demand-gated per-stream HTTP/3 access-log telemetry sidecar (indexed by stream slot).
struct H3AccessStreamMeta {
    active: bool = false,
    ever_qpack_blocked: bool = false,
    req_stream_bytes: i64 = 0,
    resp_stream_bytes: i64 = 0,
    req_header_bytes: i64 = 0,
    req_header_count: i64 = 0,
    req_header_text_bytes: i64 = 0,
    resp_header_bytes: i64 = 0,
    resp_header_count: i64 = 0,
    resp_header_text_bytes: i64 = 0,
    status: i64 = 0,
    resp_body_len: i64 = 0,
    accepted_us: i64 = 0,
    request_us: i64 = 0,
    head_us: i64 = 0,
    body_us: i64 = 0,
    final_us: i64 = 0,
    terminal_us: i64 = 0,
    authority: u8[..256] = [],
    method: u8[16] = [0; 16],
    method_len: i64 = 0,
    path: u8[..256] = [],
    query: u8[..256] = [],
    req_headers: silly::AccessRespHeaders = silly::AccessRespHeaders {
    },
    extensible_priorities: u8[64] = [0; 64],
    extensible_priorities_bytes: i64 = 0,
}

struct H3AccessState {
    enabled: bool = false,
    registry: i64 = 0,
    sink_ids: i64[256] = [0; 256],
    plan: silly::AccessLogPlan = silly::AccessLogPlan {},
    provider_handle: i64 = 0,
    slots: H3AccessStreamMeta[>..] = [],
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
    status: i64,
    resp_header_bytes: i64,
    resp_header_count: i64,
    resp_header_text_bytes: i64,
    resp_body_len: i64,
    now_us: i64,
) {
    if !state.enabled || slot_idx < 0 {
        return;
    }
    h3_access_ensure_slot(state, slot_idx);
    state.slots[slot_idx].status = status;
    state.slots[slot_idx].resp_header_bytes = resp_header_bytes;
    state.slots[slot_idx].resp_header_count = resp_header_count;
    state.slots[slot_idx].resp_header_text_bytes = resp_header_text_bytes;
    state.slots[slot_idx].resp_body_len = resp_body_len;
    state.slots[slot_idx].head_us = now_us;
}

fn h3_access_append_u8_dec(v: i64, out: u8[:], pos: i64) -> i64 {
    if pos >= out.len {
        return pos;
    }
    var n = v;
    if n >= 100 {
        if pos + 2 >= out.len {
            return pos;
        }
        out[pos] = ('0' as i64 + (n / 100)) as u8;
        out[pos + 1] = ('0' as i64 + ((n / 10) % 10)) as u8;
        out[pos + 2] = ('0' as i64 + (n % 10)) as u8;
        return pos + 3;
    }
    if n >= 10 {
        if pos + 1 >= out.len {
            return pos;
        }
        out[pos] = ('0' as i64 + (n / 10)) as u8;
        out[pos + 1] = ('0' as i64 + (n % 10)) as u8;
        return pos + 2;
    }
    out[pos] = ('0' as i64 + n) as u8;
    return pos + 1;
}

fn h3_access_append_hex_byte(b: u8, out: u8[:], pos: i64) -> i64 {
    if pos + 1 >= out.len {
        return pos;
    }
    let hi = (b >> 4) & 0x0f;
    let lo = b & 0x0f;
    out[pos] = if hi < 10 { ('0' as u8) + hi } else { ('a' as u8) + (hi - 10) };
    out[pos + 1] = if lo < 10 { ('0' as u8) + lo } else { ('a' as u8) + (lo - 10) };
    return pos + 2;
}

/// Pure Goose decode of H3ConnSlot.peer[20] / local[20] into IP string and port.
fn h3_access_decode_addr20(addr20: u8[:], ip_out: u8[:], port_out: i64&) -> i64 {
    if addr20.len < 20 {
        port_out = 0;
        return 0;
    }
    let family = addr20[0];
    port_out = ((addr20[1] as i64) << 8) | (addr20[2] as i64);
    if family == 4 {
        var pos: i64 = 0;
        for i in 0..4 {
            if i > 0 {
                if pos >= ip_out.len {
                    return pos;
                }
                ip_out[pos] = '.';
                pos += 1;
            }
            pos = h3_access_append_u8_dec(addr20[4 + i] as i64, ip_out, pos);
        }
        return pos;
    }
    if family == 6 {
        var pos: i64 = 0;
        for i in 0..8 {
            if i > 0 {
                if pos >= ip_out.len {
                    return pos;
                }
                ip_out[pos] = ':';
                pos += 1;
            }
            let b0 = addr20[4 + i * 2];
            let b1 = addr20[4 + i * 2 + 1];
            pos = h3_access_append_hex_byte(b0, ip_out, pos);
            pos = h3_access_append_hex_byte(b1, ip_out, pos);
        }
        return pos;
    }
    port_out = 0;
    return 0;
}

fn h3_access_format_priority(prio: http3_wire::H3Priority, out: u8[:]) -> i64 {
    if out.len < 4 {
        return 0;
    }
    out[0] = 'u';
    out[1] = '=';
    var pos = h3_access_append_u8_dec(prio.urgency as i64, out, 2);
    if prio.incremental && pos + 3 <= out.len {
        out[pos] = ',';
        out[pos + 1] = ' ';
        out[pos + 2] = 'i';
        pos += 3;
    }
    return pos;
}

fn h3_access_compute_delivery_rate(cwnd: i64, smoothed_rtt_us: i64) -> i64 {
    if cwnd <= 0 || smoothed_rtt_us <= 0 {
        return -1;
    }
    return (cwnd * 1000000) / smoothed_rtt_us;
}

fn h3_access_copy_slice(dst: u8[:], src: const u8[:]) -> i64 {
    let n = if src.len < dst.len { src.len } else { dst.len };
    for i in 0..n {
        dst[i] = src[i];
    }
    return n;
}

fn h3_access_next_nul_field(buf: const u8[:], pos: i64&) -> i64 {
    let start = pos;
    while pos < buf.len && buf[pos] != 0 {
        pos += 1;
    }
    let end = pos;
    if pos < buf.len && buf[pos] == 0 {
        pos += 1;
    }
    return end - start;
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
            let n = if val.len < 256 { val.len } else { 256 };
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
            let p_len = if q_idx >= 0 { q_idx } else { val.len };
            let pn = if p_len < 256 { p_len } else { 256 };
            state.slots[slot_idx].path.clear();
            for j in 0..pn {
                state.slots[slot_idx].path.push(val[j]);
            }
            state.slots[slot_idx].query.clear();
            if q_idx >= 0 && q_idx + 1 < val.len {
                let qn = if val.len - (q_idx + 1) < 256 { val.len - (q_idx + 1) } else { 256 };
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

fn h3_access_populate_telemetry(
    t: silly::AccessTelemetry&,
    stream_id: i64,
    meta: const H3AccessStreamMeta&,
    conn_i64: i64[:],
    conn_text: const u8[:],
) {
    t.h3.active = true;
    t.h3.stream_id = stream_id;
    t.h3.qpack_blocked = if meta.ever_qpack_blocked { 1 } else { 0 };
    t.h3.request_stream_bytes = meta.req_stream_bytes;
    t.h3.response_stream_bytes = meta.resp_stream_bytes;
    if meta.extensible_priorities_bytes > 0 {
        t.h2.extensible_priorities_bytes = h3_access_copy_slice(
            t.h2.extensible_priorities,
            meta.extensible_priorities[..meta.extensible_priorities_bytes],
        );
    }
    if conn_i64.len >= 16 {
        t.h3.quic_version = conn_i64[0];
        t.h3.pkt_recv = conn_i64[1];
        t.h3.pkt_sent = conn_i64[2];
        t.h3.pkt_lost = conn_i64[3];
        t.h3.bytes_recv = conn_i64[4];
        t.h3.bytes_sent = conn_i64[5];
        t.h3.min_rtt_us = conn_i64[6];
        t.h3.smoothed_rtt_us = conn_i64[7];
        t.h3.rttvar_us = conn_i64[8];
        t.h3.latest_rtt_us = conn_i64[9];
        t.h3.cwnd = conn_i64[10];
        t.h3.bytes_in_flight = conn_i64[11];
        t.h3.key_updates = conn_i64[12];
        t.delivery_rate = h3_access_compute_delivery_rate(conn_i64[10], conn_i64[7]);
        t.tls.active = true;
        t.tls.cipher_bits = conn_i64[14];
        t.tls.session_reused = conn_i64[15];
    }
    if conn_text.len > 0 {
        var pos: i64 = 0;
        let cc_start = pos;
        let cc_len = h3_access_next_nul_field(conn_text, pos);
        t.cc_name_bytes = h3_access_copy_slice(t.cc_name, conn_text[cc_start..cc_start + cc_len]);

        let ver_start = pos;
        let ver_len = h3_access_next_nul_field(conn_text, pos);
        t.tls.protocol_version_bytes = h3_access_copy_slice(
            t.tls.protocol_version, conn_text[ver_start..ver_start + ver_len]);

        let cip_start = pos;
        let cip_len = h3_access_next_nul_field(conn_text, pos);
        t.tls.cipher_bytes = h3_access_copy_slice(t.tls.cipher, conn_text[cip_start..cip_start + cip_len]);

        let sni_start = pos;
        let sni_len = h3_access_next_nul_field(conn_text, pos);
        t.tls.server_name_bytes = h3_access_copy_slice(
            t.tls.server_name, conn_text[sni_start..sni_start + sni_len]);

        let alpn_start = pos;
        let alpn_len = h3_access_next_nul_field(conn_text, pos);
        t.tls.negotiated_protocol_bytes = h3_access_copy_slice(
            t.tls.negotiated_protocol, conn_text[alpn_start..alpn_start + alpn_len]);

        let sid_start = pos;
        let sid_len = h3_access_next_nul_field(conn_text, pos);
        t.tls.session_id_bytes = h3_access_copy_slice(
            t.tls.session_id, conn_text[sid_start..sid_start + sid_len]);
    }
}

fn h3_access_format_quic_stats(
    h3: const silly::AccessH3Telemetry&,
    out: u8[:],
) -> i64 {
    return silly::access_format_quic_stats(h3, out);
}

fn h3_access_emit_stream(
    state: H3AccessState&,
    conn_i64: i64[:],
    conn_text: const u8[:],
    peer20: u8[:],
    local20: u8[:],
    slot_idx: i64,
    stream_id: i64,
    req_path: const u8[:],
    status: i64,
    err: const u8[:],
) {
    if !state.enabled || state.registry == 0 || state.plan.declarations.len == 0 {
        return;
    }
    if slot_idx < 0 || slot_idx >= state.slots.len {
        return;
    }
    let selection = silly::effective_access_logs(state.plan, silly::HostSelection {}, req_path);
    if selection.ids.len == 0 {
        return;
    }
    var telemetry = silly::AccessTelemetry {};
    let meta = state.slots[slot_idx];
    h3_access_populate_telemetry(telemetry, stream_id, meta, conn_i64, conn_text);
    telemetry.timing.accepted_us = meta.accepted_us;
    telemetry.timing.request_us = meta.request_us;
    telemetry.timing.head_us = meta.head_us;
    telemetry.timing.body_us = meta.body_us;
    telemetry.timing.final_us = meta.final_us;
    telemetry.timing.terminal_us = meta.terminal_us;
    var peer_ip: u8[64] = [0; 64];
    var peer_port: i64 = 0;
    let peer_ip_len = h3_access_decode_addr20(peer20, peer_ip[..], peer_port);
    var local_ip: u8[64] = [0; 64];
    var local_port: i64 = 0;
    let local_ip_len = h3_access_decode_addr20(local20, local_ip[..], local_port);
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
        request_line: req_path,
        status: status,
        payload_bytes: meta.resp_body_len,
        duration_us: if meta.terminal_us > meta.request_us { meta.terminal_us - meta.request_us } else { 0 },
        error: err,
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
