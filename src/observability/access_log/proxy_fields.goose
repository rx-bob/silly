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

fn access_proxy_field_value(field: AccessLogField, t: const AccessTelemetry&, buf: u8[:]) -> FieldValue {
    if !t.proxy.active {
        return FieldValue {};
    }
    match field {
        ProxyIdleTime => {
            let n = format_duration_us_into(t.proxy.idle_time_us, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ProxyConnectTime => {
            let n = format_duration_us_into(t.proxy.connect_time_us, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ProxyRequestTime => {
            let n = format_duration_us_into(t.proxy.request_time_us, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ProxyProcessTime => {
            let n = format_duration_us_into(t.proxy.process_time_us, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ProxyResponseTime => {
            let n = format_duration_us_into(t.proxy.response_time_us, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ProxyTotalTime => {
            let n = format_duration_us_into(t.proxy.total_time_us, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ProxyRequestBytes => {
            let n = access_format_i64_into(access_proxy_sum_bytes(t.proxy.req_header_bytes, t.proxy.req_body_bytes), buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ProxyRequestBytesHeader => {
            let n = access_format_i64_into(t.proxy.req_header_bytes, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ProxyRequestBytesBody => {
            let n = access_format_i64_into(t.proxy.req_body_bytes, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ProxyResponseBytes => {
            let n = access_format_i64_into(access_proxy_sum_bytes(t.proxy.resp_header_bytes, t.proxy.resp_body_bytes), buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ProxyResponseBytesHeader => {
            let n = access_format_i64_into(t.proxy.resp_header_bytes, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ProxyResponseBytesBody => {
            let n = access_format_i64_into(t.proxy.resp_body_bytes, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ProxySslBackend => {
            return if t.proxy.tls.active && t.proxy.tls.backend_bytes > 0 {
                FieldValue { present: true, value: t.proxy.tls.backend[..t.proxy.tls.backend_bytes] }
            } else { FieldValue {} };
        },
        ProxySslProtocolVersion => {
            return if t.proxy.tls.active && t.proxy.tls.protocol_version_bytes > 0 {
                FieldValue { present: true, value: t.proxy.tls.protocol_version[..t.proxy.tls.protocol_version_bytes] }
            } else { FieldValue {} };
        },
        ProxySslCipher => {
            return if t.proxy.tls.active && t.proxy.tls.cipher_bytes > 0 {
                FieldValue { present: true, value: t.proxy.tls.cipher[..t.proxy.tls.cipher_bytes] }
            } else { FieldValue {} };
        },
        ProxySslCipherBits => {
            if !t.proxy.tls.active { return FieldValue {}; }
            let n = access_format_i64_into(t.proxy.tls.cipher_bits, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ProxySslSessionReused => {
            if !t.proxy.tls.active { return FieldValue {}; }
            let n = access_format_i64_into(t.proxy.tls.session_reused, buf);
            return if n >= 0 { FieldValue { present: true, value: buf[..n] } } else { FieldValue {} };
        },
        ProxySslSessionId => {
            return if t.proxy.tls.active && t.proxy.tls.session_id_bytes > 0 {
                FieldValue { present: true, value: t.proxy.tls.session_id[..t.proxy.tls.session_id_bytes] }
            } else { FieldValue {} };
        },
        _ => {
            return FieldValue {};
        },
    }
}
