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

fn access_proto_i64_field(v: i64, buf: u8[:]) -> FieldValue {
    let n = access_format_i64_into(v, buf);
    return if n >= 0 {
        FieldValue {
            present: true,
            value: buf[..n],
        }
    } else {
        FieldValue {
        }
    };
}

fn access_proto_duration_field(start_us: i64, end_us: i64, buf: u8[:]) -> FieldValue {
    let n = format_duration_us_into(access_timing_diff_us(start_us, end_us), buf);
    return if n >= 0 {
        FieldValue {
            present: true,
            value: buf[..n],
        }
    } else {
        FieldValue {
        }
    };
}

fn access_proto_slice_field(present: bool, val: const u8[:]) -> FieldValue {
    return if present && val.len > 0 {
        FieldValue {
            present: true,
            value: val,
        }
    } else {
        FieldValue {
        }
    };
}

fn access_format_h2_priority(exclusive: bool, has_exclusive: bool, parent: i64, weight: i64, output: u8[:]) -> i64 {
    var pos: i64 = 0;
    if has_exclusive {
        if pos + 2 > output.len {
            return -1;
        }
        output[pos] = if exclusive {
            '1'
        } else {
            '0'
        };
        output[pos + 1] = ':';
        pos += 2;
    }
    let p_len = access_format_i64_into(parent, output[pos..]);
    if p_len < 0 || pos + p_len + 1 > output.len {
        return -1;
    }
    pos += p_len;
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

fn access_tls_field_value(field: AccessLogField, t: const AccessTelemetry&, buf: u8[:]) -> FieldValue {
    if !t.tls.active {
        return FieldValue {
        };
    }
    return match field {
        SslBackend => access_proto_slice_field(true, t.tls.backend[..t.tls.backend_bytes]),
        SslProtocolVersion => access_proto_slice_field(
            true, t.tls.protocol_version[..t.tls.protocol_version_bytes]),
        SslCipher => access_proto_slice_field(true, t.tls.cipher[..t.tls.cipher_bytes]),
        SslCipherBits => access_proto_i64_field(t.tls.cipher_bits, buf),
        SslSessionReused => access_proto_i64_field(t.tls.session_reused, buf),
        SslSessionId => access_proto_slice_field(true, t.tls.session_id[..t.tls.session_id_bytes]),
        SslServerName => access_proto_slice_field(true, t.tls.server_name[..t.tls.server_name_bytes]),
        SslNegotiatedProtocol => access_proto_slice_field(
            true, t.tls.negotiated_protocol[..t.tls.negotiated_protocol_bytes]),
        SslEchConfigId => access_proto_i64_field(t.tls.ech_config_id, buf),
        SslEchKem => access_proto_slice_field(true, t.tls.ech_kem[..t.tls.ech_kem_bytes]),
        SslEchCipher => access_proto_slice_field(true, t.tls.ech_cipher[..t.tls.ech_cipher_bytes]),
        SslEchCipherBits => access_proto_i64_field(t.tls.ech_cipher_bits, buf),
        _ => FieldValue {
        },
    };
}

fn access_h2_field_value(field: AccessLogField, t: const AccessTelemetry&, buf: u8[:]) -> FieldValue {
    if field == AccessLogField.ExtensiblePriorities {
        return access_proto_slice_field(true, t.h2.extensible_priorities[..t.h2.extensible_priorities_bytes]);
    }
    if !t.h2.active {
        return FieldValue {
        };
    }
    return match field {
        Http2StreamId => access_proto_i64_field(t.h2.stream_id, buf),
        Http2PriorityReceived => {
            if !t.h2.priority_received_set {
                return FieldValue {
                };
            }
            let n = access_format_h2_priority(t.h2.priority_received_exclusive, true,
                t.h2.priority_received_parent, t.h2.priority_received_weight, buf);
            return access_proto_slice_field(n >= 0, if n >= 0 {
                buf[..n]
            } else {
                ""
            });
        },
        Http2PriorityReceivedExclusive => {
            if !t.h2.priority_received_set {
                return FieldValue {
                };
            }
            buf[0] = if t.h2.priority_received_exclusive {
                '1'
            } else {
                '0'
            };
            return FieldValue {
                present: true,
                value: buf[..1],
            };
        },
        Http2PriorityReceivedParent => if t.h2.priority_received_set {
            access_proto_i64_field(t.h2.priority_received_parent, buf)
        } else {
            FieldValue {
            }
        },
        Http2PriorityReceivedWeight => if t.h2.priority_received_set {
            access_proto_i64_field(t.h2.priority_received_weight, buf)
        } else {
            FieldValue {
            }
        },
        Http2PriorityActual => {
            let n = access_format_h2_priority(false, false,
                t.h2.priority_actual_parent, t.h2.priority_actual_weight, buf);
            return access_proto_slice_field(n >= 0, if n >= 0 {
                buf[..n]
            } else {
                ""
            });
        },
        Http2PriorityActualParent => access_proto_i64_field(t.h2.priority_actual_parent, buf),
        Http2PriorityActualWeight => access_proto_i64_field(t.h2.priority_actual_weight, buf),
        _ => FieldValue {
        },
    };
}

fn access_h3_field_value(field: AccessLogField, t: const AccessTelemetry&, buf: u8[:]) -> FieldValue {
    if !t.h3.active {
        return FieldValue {
        };
    }
    return match field {
        Http3StreamId => access_proto_i64_field(t.h3.stream_id, buf),
        Http3QpackBlocked => access_proto_i64_field(t.h3.qpack_blocked, buf),
        Http3QuicVersion => access_proto_i64_field(t.h3.quic_version, buf),
        Http3QuicStats => {
            let n = access_format_quic_stats(t.h3, buf);
            return access_proto_slice_field(n >= 0, if n >= 0 {
                buf[..n]
            } else {
                ""
            });
        },
        Http3RequestStreamBytes => access_proto_i64_field(t.h3.request_stream_bytes, buf),
        Http3ResponseStreamBytes => access_proto_i64_field(t.h3.response_stream_bytes, buf),
        _ => FieldValue {
        },
    };
}

fn access_protocol_field_value(field: AccessLogField, t: const AccessTelemetry&, buf: u8[:]) -> FieldValue {
    return match field {
        Http1RequestIndex => if access_is_http1_proto(t) {
            access_proto_i64_field(t.http1_request_index, buf)
        } else {
            FieldValue {
            }
        },
        RequestHeaderBytes => access_proto_i64_field(t.request_header_bytes, buf),
        RequestHeaderCount => access_proto_i64_field(t.request_header_count, buf),
        RequestHeaderTextBytes => access_proto_i64_field(t.request_header_text_bytes, buf),
        RequestBodyBytes => access_proto_i64_field(t.request_body_bytes, buf),
        ResponseHeaderBytes => access_proto_i64_field(t.response_header_bytes, buf),
        ResponseHeaderCount => access_proto_i64_field(t.response_header_count, buf),
        ResponseHeaderTextBytes => access_proto_i64_field(t.response_header_text_bytes, buf),
        ConnectTime => access_proto_duration_field(t.timing.accepted_us, t.timing.request_us, buf),
        RequestHeaderTime => access_proto_duration_field(t.timing.request_us, t.timing.head_us, buf),
        RequestBodyTime => access_proto_duration_field(t.timing.head_us, t.timing.body_us, buf),
        RequestTotalTime => access_proto_duration_field(t.timing.request_us, t.timing.body_us, buf),
        ProcessTime => access_proto_duration_field(t.timing.body_us, t.timing.final_us, buf),
        ResponseTime => access_proto_duration_field(t.timing.final_us, t.timing.terminal_us, buf),
        TotalTime => access_proto_duration_field(t.timing.request_us, t.timing.terminal_us, buf),
        CcName => access_proto_slice_field(true, t.cc_name[..t.cc_name_bytes]),
        DeliveryRate => access_proto_i64_field(t.delivery_rate, buf),
        _ => {
            let tls_val = access_tls_field_value(field, t, buf);
            if tls_val.present {
                return tls_val;
            }
            let h2_val = access_h2_field_value(field, t, buf);
            if h2_val.present {
                return h2_val;
            }
            return access_h3_field_value(field, t, buf);
        },
    };
}
