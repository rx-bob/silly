namespace standalone;

import silly from "../../..";

import silly.src.http3.wire.priority;
import silly.src.observability.access_log.telemetry;
import silly.src.observability.access_log.types;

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

fn h3_access_append_u8_dec(v: i64, out: u8[:], pos: i64) -> i64 {
    if pos >= out.len {
        return pos;
    }
    var n = v;
    if n >= 100 {
        if pos + 2 >= out.len {
            return pos;
        }
        out[pos] = ('0' + (n / 100)) as u8;
        out[pos + 1] = ('0' + ((n / 10) % 10)) as u8;
        out[pos + 2] = ('0' + (n % 10)) as u8;
        return pos + 3;
    }
    if n >= 10 {
        if pos + 1 >= out.len {
            return pos;
        }
        out[pos] = ('0' + (n / 10)) as u8;
        out[pos + 1] = ('0' + (n % 10)) as u8;
        return pos + 2;
    }
    out[pos] = ('0' + n) as u8;
    return pos + 1;
}

fn h3_access_append_hex_byte(b: u8, out: u8[:], pos: i64) -> i64 {
    if pos + 1 >= out.len {
        return pos;
    }
    let hi = (b >> 4) & 0x0f;
    let lo = b & 0x0f;
    out[pos] = if hi < 10 {
        '0' + hi
    } else {
        'a' + (hi - 10)
    };
    out[pos + 1] = if lo < 10 {
        '0' + lo
    } else {
        'a' + (lo - 10)
    };
    return pos + 2;
}

/// Pure Goose decode of H3ConnSlot.peer[20] / local[20] into IP string and port.
fn h3_access_decode_addr20(addr20: u8[:], ip_out: u8[:], port_out: i64&) -> i64 {
    if addr20.len < 20 {
        port_out = 0;
        return 0;
    }
    let family = addr20[0];
    port_out = ((addr20[1] as i64) << 8) | addr20[2];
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
            pos = h3_access_append_u8_dec(addr20[4 + i], ip_out, pos);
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
    var pos = h3_access_append_u8_dec(prio.urgency, out, 2);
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
    let n = if src.len < dst.len {
        src.len
    } else {
        dst.len
    };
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

fn h3_access_populate_telemetry(
    t: silly::AccessTelemetry&,
    stream_id: i64,
    meta: const H3AccessStreamMeta&,
    conn_i64: i64[:],
    conn_text: const u8[:],
) {
    t.h3.active = true;
    t.h3.stream_id = stream_id;
    t.h3.qpack_blocked = if meta.ever_qpack_blocked {
        1
    } else {
        0
    };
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
