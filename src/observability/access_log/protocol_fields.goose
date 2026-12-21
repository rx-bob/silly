namespace silly;

import src.observability.access_log.telemetry;
import src.observability.access_log.time_format;
import src.observability.access_log.types;

fn access_timing_diff_us(start_us: i64, end_us: i64) -> i64 {
    if start_us < 0 || end_us < 0 || end_us < start_us {
        return -1;
    }
    return end_us - start_us;
}

fn access_format_i64_into(value: i64, output: u8[:]) -> i64 {
    if value < 0 {
        return -1;
    }
    return format_u64_into(value as u64, output);
}

fn access_is_http1_proto(t: const AccessTelemetry&) -> bool {
    if t.protocol_bytes <= 0 {
        return false;
    }
    let proto = t.protocol[..t.protocol_bytes];
    return bytes_eq(proto, "HTTP/1.1") || bytes_eq(proto, "HTTP/1.0");
}

fn access_format_h2_priority(exclusive: bool, has_exclusive: bool, parent: i64, weight: i64, output: u8[:]) -> i64 {
    var pos: i64 = 0;
    if has_exclusive {
        if pos + 2 > output.len {
            return -1;
        }
        output[pos] = if exclusive { '1' } else { '0' };
        output[pos + 1] = ':';
        pos += 2;
    }
    let p_len = access_format_i64_into(parent, output[pos..]);
    if p_len < 0 {
        return -1;
    }
    pos += p_len;
    if pos + 1 > output.len {
        return -1;
    }
    output[pos] = ':';
    pos += 1;
    let w_len = access_format_i64_into(weight, output[pos..]);
    if w_len < 0 {
        return -1;
    }
    return pos + w_len;
}

fn access_format_quic_stats(h3: const AccessH3Telemetry&, output: u8[:]) -> i64 {
    var pos: i64 = 0;
    let fields: i64[12] = [
        h3.pkt_recv, h3.pkt_sent, h3.pkt_lost,
        h3.bytes_recv, h3.bytes_sent,
        h3.min_rtt_us, h3.smoothed_rtt_us, h3.rttvar_us, h3.latest_rtt_us,
        h3.cwnd, h3.bytes_in_flight, h3.key_updates
    ];
    for idx in 12 {
        if idx > 0 {
            if pos + 1 > output.len {
                return -1;
            }
            output[pos] = ',';
            pos += 1;
        }
        let n_len = access_format_i64_into(fields[idx], output[pos..]);
        if n_len < 0 {
            return -1;
        }
        pos += n_len;
    }
    return pos;
}

fn access_protocol_field_value(field: AccessLogField, t: const AccessTelemetry&, buf: u8[:]) -> FieldValue {
    match field {
        Http1RequestIndex => {
            if !access_is_http1_proto(t) || t.http1_request_index < 0 {
                return FieldValue {};
            }
            let n = access_format_i64_into(t.http1_request_index, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        RequestHeaderBytes => {
            let n = access_format_i64_into(t.request_header_bytes, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        RequestHeaderCount => {
            let n = access_format_i64_into(t.request_header_count, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        RequestHeaderTextBytes => {
            let n = access_format_i64_into(t.request_header_text_bytes, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        RequestBodyBytes => {
            let n = access_format_i64_into(t.request_body_bytes, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ResponseHeaderBytes => {
            let n = access_format_i64_into(t.response_header_bytes, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ResponseHeaderCount => {
            let n = access_format_i64_into(t.response_header_count, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ResponseHeaderTextBytes => {
            let n = access_format_i64_into(t.response_header_text_bytes, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ConnectTime => {
            let d = access_timing_diff_us(t.timing.accepted_us, t.timing.request_us);
            let n = format_duration_us_into(d, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        RequestHeaderTime => {
            let d = access_timing_diff_us(t.timing.request_us, t.timing.head_us);
            let n = format_duration_us_into(d, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        RequestBodyTime => {
            let d = access_timing_diff_us(t.timing.head_us, t.timing.body_us);
            let n = format_duration_us_into(d, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        RequestTotalTime => {
            let d = access_timing_diff_us(t.timing.request_us, t.timing.body_us);
            let n = format_duration_us_into(d, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ProcessTime => {
            let d = access_timing_diff_us(t.timing.body_us, t.timing.final_us);
            let n = format_duration_us_into(d, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ResponseTime => {
            let d = access_timing_diff_us(t.timing.final_us, t.timing.terminal_us);
            let n = format_duration_us_into(d, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        TotalTime => {
            let d = access_timing_diff_us(t.timing.request_us, t.timing.terminal_us);
            let n = format_duration_us_into(d, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        CcName => {
            return if t.cc_name_bytes > 0 {
                FieldValue { present: true, value: t.cc_name[..t.cc_name_bytes] }
            } else {
                FieldValue {}
            };
        },
        DeliveryRate => {
            let n = access_format_i64_into(t.delivery_rate, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        SslBackend => {
            return if t.tls.active && t.tls.backend_bytes > 0 {
                FieldValue { present: true, value: t.tls.backend[..t.tls.backend_bytes] }
            } else { FieldValue {} };
        },
        SslProtocolVersion => {
            return if t.tls.active && t.tls.protocol_version_bytes > 0 {
                FieldValue { present: true, value: t.tls.protocol_version[..t.tls.protocol_version_bytes] }
            } else { FieldValue {} };
        },
        SslCipher => {
            return if t.tls.active && t.tls.cipher_bytes > 0 {
                FieldValue { present: true, value: t.tls.cipher[..t.tls.cipher_bytes] }
            } else { FieldValue {} };
        },
        SslCipherBits => {
            if !t.tls.active { return FieldValue {}; }
            let n = access_format_i64_into(t.tls.cipher_bits, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        SslSessionReused => {
            if !t.tls.active { return FieldValue {}; }
            let n = access_format_i64_into(t.tls.session_reused, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        SslSessionId => {
            return if t.tls.active && t.tls.session_id_bytes > 0 {
                FieldValue { present: true, value: t.tls.session_id[..t.tls.session_id_bytes] }
            } else { FieldValue {} };
        },
        SslServerName => {
            return if t.tls.active && t.tls.server_name_bytes > 0 {
                FieldValue { present: true, value: t.tls.server_name[..t.tls.server_name_bytes] }
            } else { FieldValue {} };
        },
        SslNegotiatedProtocol => {
            return if t.tls.active && t.tls.negotiated_protocol_bytes > 0 {
                FieldValue { present: true, value: t.tls.negotiated_protocol[..t.tls.negotiated_protocol_bytes] }
            } else { FieldValue {} };
        },
        SslEchConfigId => {
            if !t.tls.active { return FieldValue {}; }
            let n = access_format_i64_into(t.tls.ech_config_id, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        SslEchKem => {
            return if t.tls.active && t.tls.ech_kem_bytes > 0 {
                FieldValue { present: true, value: t.tls.ech_kem[..t.tls.ech_kem_bytes] }
            } else { FieldValue {} };
        },
        SslEchCipher => {
            return if t.tls.active && t.tls.ech_cipher_bytes > 0 {
                FieldValue { present: true, value: t.tls.ech_cipher[..t.tls.ech_cipher_bytes] }
            } else { FieldValue {} };
        },
        SslEchCipherBits => {
            if !t.tls.active { return FieldValue {}; }
            let n = access_format_i64_into(t.tls.ech_cipher_bits, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        Http2StreamId => {
            if !t.h2.active { return FieldValue {}; }
            let n = access_format_i64_into(t.h2.stream_id, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        Http2PriorityReceived => {
            if !t.h2.active || !t.h2.priority_received_set { return FieldValue {}; }
            let n = access_format_h2_priority(t.h2.priority_received_exclusive, true,
                t.h2.priority_received_parent, t.h2.priority_received_weight, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        Http2PriorityReceivedExclusive => {
            if !t.h2.active || !t.h2.priority_received_set { return FieldValue {}; }
            buf[0] = if t.h2.priority_received_exclusive { '1' } else { '0' };
            return FieldValue { present: true, value: buf[..1] };
        },
        Http2PriorityReceivedParent => {
            if !t.h2.active || !t.h2.priority_received_set { return FieldValue {}; }
            let n = access_format_i64_into(t.h2.priority_received_parent, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        Http2PriorityReceivedWeight => {
            if !t.h2.active || !t.h2.priority_received_set { return FieldValue {}; }
            let n = access_format_i64_into(t.h2.priority_received_weight, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        Http2PriorityActual => {
            if !t.h2.active { return FieldValue {}; }
            let n = access_format_h2_priority(false, false,
                t.h2.priority_actual_parent, t.h2.priority_actual_weight, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        Http2PriorityActualParent => {
            if !t.h2.active { return FieldValue {}; }
            let n = access_format_i64_into(t.h2.priority_actual_parent, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        Http2PriorityActualWeight => {
            if !t.h2.active { return FieldValue {}; }
            let n = access_format_i64_into(t.h2.priority_actual_weight, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ExtensiblePriorities => {
            return if t.h2.extensible_priorities_bytes > 0 {
                FieldValue { present: true, value: t.h2.extensible_priorities[..t.h2.extensible_priorities_bytes] }
            } else { FieldValue {} };
        },
        Http3StreamId => {
            if !t.h3.active { return FieldValue {}; }
            let n = access_format_i64_into(t.h3.stream_id, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        Http3QpackBlocked => {
            if !t.h3.active { return FieldValue {}; }
            let n = access_format_i64_into(t.h3.qpack_blocked, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        Http3QuicVersion => {
            if !t.h3.active { return FieldValue {}; }
            let n = access_format_i64_into(t.h3.quic_version, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        Http3QuicStats => {
            if !t.h3.active { return FieldValue {}; }
            let n = access_format_quic_stats(t.h3, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        Http3RequestStreamBytes => {
            if !t.h3.active { return FieldValue {}; }
            let n = access_format_i64_into(t.h3.request_stream_bytes, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        Http3ResponseStreamBytes => {
            if !t.h3.active { return FieldValue {}; }
            let n = access_format_i64_into(t.h3.response_stream_bytes, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        _ => {
            return FieldValue {};
        },
    }
}
