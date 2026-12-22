namespace silly;

import src.observability.access_log.protocol_fields;
import src.observability.access_log.telemetry;
import src.observability.access_log.time_format;
import src.observability.access_log.types;

fn access_proxy_sum_bytes(a: i64, b: i64) -> i64 {
    if a < 0 || b < 0 {
        return -1;
    }
    return a + b;
}

fn proxy_duration_field(us: i64, buf: u8[:]) -> FieldValue {
    let n = format_duration_us_into(us, buf);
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

fn proxy_i64_field(v: i64, buf: u8[:]) -> FieldValue {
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

fn proxy_slice_field(present: bool, val: const u8[:]) -> FieldValue {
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

fn access_proxy_tls_field_value(field: AccessLogField, t: const AccessTelemetry&, buf: u8[:]) -> FieldValue {
    if !t.proxy.tls.active {
        return FieldValue {
        };
    }
    return match field {
        ProxySslBackend => proxy_slice_field(true, t.proxy.tls.backend[..t.proxy.tls.backend_bytes]),
        ProxySslProtocolVersion => proxy_slice_field(
            true, t.proxy.tls.protocol_version[..t.proxy.tls.protocol_version_bytes]),
        ProxySslCipher => proxy_slice_field(true, t.proxy.tls.cipher[..t.proxy.tls.cipher_bytes]),
        ProxySslCipherBits => proxy_i64_field(t.proxy.tls.cipher_bits, buf),
        ProxySslSessionReused => proxy_i64_field(t.proxy.tls.session_reused, buf),
        ProxySslSessionId => proxy_slice_field(true, t.proxy.tls.session_id[..t.proxy.tls.session_id_bytes]),
        _ => FieldValue {
        },
    };
}

fn access_proxy_field_value(field: AccessLogField, t: const AccessTelemetry&, buf: u8[:]) -> FieldValue {
    if !t.proxy.active {
        return FieldValue {
        };
    }
    return match field {
        ProxyIdleTime => proxy_duration_field(t.proxy.idle_time_us, buf),
        ProxyConnectTime => proxy_duration_field(t.proxy.connect_time_us, buf),
        ProxyRequestTime => proxy_duration_field(t.proxy.request_time_us, buf),
        ProxyProcessTime => proxy_duration_field(t.proxy.process_time_us, buf),
        ProxyResponseTime => proxy_duration_field(t.proxy.response_time_us, buf),
        ProxyTotalTime => proxy_duration_field(t.proxy.total_time_us, buf),
        ProxyRequestBytes => proxy_i64_field(
            access_proxy_sum_bytes(t.proxy.req_header_bytes, t.proxy.req_body_bytes), buf),
        ProxyRequestBytesHeader => proxy_i64_field(t.proxy.req_header_bytes, buf),
        ProxyRequestBytesBody => proxy_i64_field(t.proxy.req_body_bytes, buf),
        ProxyResponseBytes => proxy_i64_field(
            access_proxy_sum_bytes(t.proxy.resp_header_bytes, t.proxy.resp_body_bytes), buf),
        ProxyResponseBytesHeader => proxy_i64_field(t.proxy.resp_header_bytes, buf),
        ProxyResponseBytesBody => proxy_i64_field(t.proxy.resp_body_bytes, buf),
        ProxyProtocol => proxy_slice_field(true, t.proxy.upstream_protocol[..t.proxy.upstream_protocol_bytes]),
        _ => access_proxy_tls_field_value(field, t, buf),
    };
}
