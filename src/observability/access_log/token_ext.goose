namespace silly;

import src.observability.access_log.types;

struct AccessToken {
    valid: bool = false,
    operation: AccessLogOperation = AccessLogOperation {
    },
    required: i64 = 0,
    end: i64 = 0,
}

fn access_log_header_bit(name: const u8[:]) -> i64 {
    if header_name_equal(name, "Referer") {
        return ACCESS_FIELD_REFERER;
    }
    if header_name_equal(name, "User-agent") {
        return ACCESS_FIELD_AGENT;
    }
    return ACCESS_FIELD_HEADERS;
}

fn access_log_proto_field_bit(field: AccessLogField) -> i64 {
    return match field {
        SslBackend => ACCESS_CAP_TLS,
        SslProtocolVersion => ACCESS_CAP_TLS,
        SslCipher => ACCESS_CAP_TLS,
        SslCipherBits => ACCESS_CAP_TLS,
        SslSessionReused => ACCESS_CAP_TLS,
        SslSessionId => ACCESS_CAP_TLS,
        SslServerName => ACCESS_CAP_TLS,
        SslNegotiatedProtocol => ACCESS_CAP_TLS,
        SslEchConfigId => ACCESS_CAP_TLS_ECH,
        SslEchKem => ACCESS_CAP_TLS_ECH,
        SslEchCipher => ACCESS_CAP_TLS_ECH,
        SslEchCipherBits => ACCESS_CAP_TLS_ECH,
        Http2StreamId => ACCESS_CAP_PROTOCOL,
        Http2PriorityReceived => ACCESS_CAP_H2_PRIORITY,
        Http2PriorityReceivedExclusive => ACCESS_CAP_H2_PRIORITY,
        Http2PriorityReceivedParent => ACCESS_CAP_H2_PRIORITY,
        Http2PriorityReceivedWeight => ACCESS_CAP_H2_PRIORITY,
        Http2PriorityActual => ACCESS_CAP_H2_PRIORITY,
        Http2PriorityActualParent => ACCESS_CAP_H2_PRIORITY,
        Http2PriorityActualWeight => ACCESS_CAP_H2_PRIORITY,
        ExtensiblePriorities => ACCESS_CAP_EXT_PRIORITY,
        Http3StreamId => ACCESS_CAP_PROTOCOL,
        Http3QpackBlocked => ACCESS_CAP_QUIC,
        Http3QuicVersion => ACCESS_CAP_QUIC,
        Http3QuicStats => ACCESS_CAP_QUIC,
        Http3RequestStreamBytes => ACCESS_CAP_QUIC,
        Http3ResponseStreamBytes => ACCESS_CAP_QUIC,
        _ => access_log_proxy_field_bit(field),
    };
}

fn access_log_proxy_field_bit(field: AccessLogField) -> i64 {
    return match field {
        ProxyIdleTime => ACCESS_CAP_PROXY_TIMING,
        ProxyConnectTime => ACCESS_CAP_PROXY_TIMING,
        ProxyRequestTime => ACCESS_CAP_PROXY_TIMING,
        ProxyProcessTime => ACCESS_CAP_PROXY_TIMING,
        ProxyResponseTime => ACCESS_CAP_PROXY_TIMING,
        ProxyTotalTime => ACCESS_CAP_PROXY_TIMING,
        ProxyRequestBytes => ACCESS_CAP_PROXY_BYTES,
        ProxyRequestBytesHeader => ACCESS_CAP_PROXY_BYTES,
        ProxyRequestBytesBody => ACCESS_CAP_PROXY_BYTES,
        ProxyResponseBytes => ACCESS_CAP_PROXY_BYTES,
        ProxyResponseBytesHeader => ACCESS_CAP_PROXY_BYTES,
        ProxyResponseBytesBody => ACCESS_CAP_PROXY_BYTES,
        ProxySslBackend => ACCESS_CAP_PROXY_TLS,
        ProxySslProtocolVersion => ACCESS_CAP_PROXY_TLS,
        ProxySslCipher => ACCESS_CAP_PROXY_TLS,
        ProxySslCipherBits => ACCESS_CAP_PROXY_TLS,
        ProxySslSessionReused => ACCESS_CAP_PROXY_TLS,
        ProxySslSessionId => ACCESS_CAP_PROXY_TLS,
        ProxyProtocol => ACCESS_CAP_PROXY_PROTOCOL,
        _ => 0,
    };
}

fn access_log_field_bit(field: AccessLogField) -> i64 {
    return match field {
        H => ACCESS_FIELD_H,
        L => ACCESS_FIELD_L,
        U => ACCESS_FIELD_U,
        T => ACCESS_FIELD_T,
        R => ACCESS_FIELD_R,
        S => ACCESS_FIELD_S,
        B => ACCESS_FIELD_B,
        M => ACCESS_FIELD_M,
        V => ACCESS_FIELD_V,
        Duration => ACCESS_FIELD_DURATION,
        Error => ACCESS_FIELD_ERROR,
        LocalAddr => ACCESS_CAP_LOCAL_ADDR,
        Protocol => ACCESS_CAP_PROTOCOL,
        UrlPath => ACCESS_CAP_URI_PARTS,
        ServerName => ACCESS_CAP_HOST_NAME,
        Port => ACCESS_CAP_PORTS,
        LocalPort => ACCESS_CAP_PORTS,
        RemotePort => ACCESS_CAP_PORTS,
        Query => ACCESS_CAP_URI_PARTS,
        OrigStatus => ACCESS_CAP_ORIG_RESP,
        ConnectionId => ACCESS_CAP_REQ_IDS,
        RequestId => ACCESS_CAP_REQ_IDS,
        Http1RequestIndex => ACCESS_CAP_REQ_IDS,
        RequestHeaderBytes => ACCESS_CAP_HDR_BYTES,
        RequestHeaderCount => ACCESS_CAP_HDR_BYTES,
        RequestHeaderTextBytes => ACCESS_CAP_HDR_BYTES,
        RequestBodyBytes => ACCESS_CAP_HDR_BYTES,
        ResponseHeaderBytes => ACCESS_CAP_HDR_BYTES,
        ResponseHeaderCount => ACCESS_CAP_HDR_BYTES,
        ResponseHeaderTextBytes => ACCESS_CAP_HDR_BYTES,
        ConnectTime => ACCESS_CAP_TIMING,
        RequestHeaderTime => ACCESS_CAP_TIMING,
        RequestBodyTime => ACCESS_CAP_TIMING,
        RequestTotalTime => ACCESS_CAP_TIMING,
        ProcessTime => ACCESS_CAP_TIMING,
        ResponseTime => ACCESS_CAP_TIMING,
        TotalTime => ACCESS_CAP_TIMING,
        CcName => ACCESS_CAP_TCP_INFO,
        DeliveryRate => ACCESS_CAP_TCP_INFO,
        _ => access_log_proto_field_bit(field),
    };
}

fn access_field_token(field: AccessLogField, end: i64) -> AccessToken {
    return AccessToken {
        valid: true,
        operation: AccessLogOperation {
            kind: AccessLogOpKind.Field,
            field: field,
            ..
        },
        required: access_log_field_bit(field),
        end: end,
    };
}

fn access_ext_http_token(name: const u8[:], end: i64) -> AccessToken {
    if name == "duration" {
        return access_field_token(AccessLogField.Duration, end);
    }
    if name == "error" {
        return access_field_token(AccessLogField.Error, end);
    }
    if name == "connection-id" {
        return access_field_token(AccessLogField.ConnectionId, end);
    }
    if name == "request-id" {
        return access_field_token(AccessLogField.RequestId, end);
    }
    if name == "http1.request-index" {
        return access_field_token(AccessLogField.Http1RequestIndex, end);
    }
    if name == "request-header-bytes" {
        return access_field_token(AccessLogField.RequestHeaderBytes, end);
    }
    if name == "request-header-count" {
        return access_field_token(AccessLogField.RequestHeaderCount, end);
    }
    if name == "request-header-text-bytes" {
        return access_field_token(AccessLogField.RequestHeaderTextBytes, end);
    }
    if name == "request-body-bytes" {
        return access_field_token(AccessLogField.RequestBodyBytes, end);
    }
    if name == "response-header-bytes" {
        return access_field_token(AccessLogField.ResponseHeaderBytes, end);
    }
    if name == "response-header-count" {
        return access_field_token(AccessLogField.ResponseHeaderCount, end);
    }
    if name == "response-header-text-bytes" {
        return access_field_token(AccessLogField.ResponseHeaderTextBytes, end);
    }
    if name == "connect-time" {
        return access_field_token(AccessLogField.ConnectTime, end);
    }
    if name == "request-header-time" {
        return access_field_token(AccessLogField.RequestHeaderTime, end);
    }
    if name == "request-body-time" {
        return access_field_token(AccessLogField.RequestBodyTime, end);
    }
    if name == "request-total-time" {
        return access_field_token(AccessLogField.RequestTotalTime, end);
    }
    if name == "process-time" {
        return access_field_token(AccessLogField.ProcessTime, end);
    }
    if name == "response-time" {
        return access_field_token(AccessLogField.ResponseTime, end);
    }
    if name == "total-time" {
        return access_field_token(AccessLogField.TotalTime, end);
    }
    if name == "cc-name" {
        return access_field_token(AccessLogField.CcName, end);
    }
    if name == "delivery-rate" {
        return access_field_token(AccessLogField.DeliveryRate, end);
    }
    return AccessToken {
        end: end,
        ..
    };
}

fn access_ext_tls_token(name: const u8[:], end: i64) -> AccessToken {
    if name == "ssl.backend" {
        return access_field_token(AccessLogField.SslBackend, end);
    }
    if name == "ssl.protocol-version" {
        return access_field_token(AccessLogField.SslProtocolVersion, end);
    }
    if name == "ssl.cipher" {
        return access_field_token(AccessLogField.SslCipher, end);
    }
    if name == "ssl.cipher-bits" {
        return access_field_token(AccessLogField.SslCipherBits, end);
    }
    if name == "ssl.session-reused" {
        return access_field_token(AccessLogField.SslSessionReused, end);
    }
    if name == "ssl.session-id" {
        return access_field_token(AccessLogField.SslSessionId, end);
    }
    if name == "ssl.server-name" {
        return access_field_token(AccessLogField.SslServerName, end);
    }
    if name == "ssl.negotiated-protocol" {
        return access_field_token(AccessLogField.SslNegotiatedProtocol, end);
    }
    if name == "ssl.ech.config-id" {
        return access_field_token(AccessLogField.SslEchConfigId, end);
    }
    if name == "ssl.ech.kem" {
        return access_field_token(AccessLogField.SslEchKem, end);
    }
    if name == "ssl.ech.cipher" {
        return access_field_token(AccessLogField.SslEchCipher, end);
    }
    if name == "ssl.ech.cipher-bits" {
        return access_field_token(AccessLogField.SslEchCipherBits, end);
    }
    return AccessToken {
        end: end,
        ..
    };
}

fn access_ext_h2_h3_token(name: const u8[:], end: i64) -> AccessToken {
    if name == "http2.stream-id" {
        return access_field_token(AccessLogField.Http2StreamId, end);
    }
    if name == "http2.priority.received" {
        return access_field_token(AccessLogField.Http2PriorityReceived, end);
    }
    if name == "http2.priority.received.exclusive" {
        return access_field_token(AccessLogField.Http2PriorityReceivedExclusive, end);
    }
    if name == "http2.priority.received.parent" {
        return access_field_token(AccessLogField.Http2PriorityReceivedParent, end);
    }
    if name == "http2.priority.received.weight" {
        return access_field_token(AccessLogField.Http2PriorityReceivedWeight, end);
    }
    if name == "http2.priority.actual" {
        return access_field_token(AccessLogField.Http2PriorityActual, end);
    }
    if name == "http2.priority.actual.parent" {
        return access_field_token(AccessLogField.Http2PriorityActualParent, end);
    }
    if name == "http2.priority.actual.weight" {
        return access_field_token(AccessLogField.Http2PriorityActualWeight, end);
    }
    if name == "extensible-priorities" {
        return access_field_token(AccessLogField.ExtensiblePriorities, end);
    }
    if name == "http3.stream-id" {
        return access_field_token(AccessLogField.Http3StreamId, end);
    }
    if name == "http3.qpack-blocked" {
        return access_field_token(AccessLogField.Http3QpackBlocked, end);
    }
    if name == "http3.quic-version" {
        return access_field_token(AccessLogField.Http3QuicVersion, end);
    }
    if name == "http3.quic-stats" {
        return access_field_token(AccessLogField.Http3QuicStats, end);
    }
    if name == "http3.request-stream-bytes" {
        return access_field_token(AccessLogField.Http3RequestStreamBytes, end);
    }
    if name == "http3.response-stream-bytes" {
        return access_field_token(AccessLogField.Http3ResponseStreamBytes, end);
    }
    return AccessToken {
        end: end,
        ..
    };
}

fn access_ext_proxy_token(name: const u8[:], end: i64) -> AccessToken {
    if name == "proxy.idle-time" {
        return access_field_token(AccessLogField.ProxyIdleTime, end);
    }
    if name == "proxy.connect-time" {
        return access_field_token(AccessLogField.ProxyConnectTime, end);
    }
    if name == "proxy.request-time" {
        return access_field_token(AccessLogField.ProxyRequestTime, end);
    }
    if name == "proxy.process-time" {
        return access_field_token(AccessLogField.ProxyProcessTime, end);
    }
    if name == "proxy.response-time" {
        return access_field_token(AccessLogField.ProxyResponseTime, end);
    }
    if name == "proxy.total-time" {
        return access_field_token(AccessLogField.ProxyTotalTime, end);
    }
    if name == "proxy.request-bytes" {
        return access_field_token(AccessLogField.ProxyRequestBytes, end);
    }
    if name == "proxy.request-bytes-header" {
        return access_field_token(AccessLogField.ProxyRequestBytesHeader, end);
    }
    if name == "proxy.request-bytes-body" {
        return access_field_token(AccessLogField.ProxyRequestBytesBody, end);
    }
    if name == "proxy.response-bytes" {
        return access_field_token(AccessLogField.ProxyResponseBytes, end);
    }
    if name == "proxy.response-bytes-header" {
        return access_field_token(AccessLogField.ProxyResponseBytesHeader, end);
    }
    if name == "proxy.response-bytes-body" {
        return access_field_token(AccessLogField.ProxyResponseBytesBody, end);
    }
    if name == "proxy.ssl.backend" {
        return access_field_token(AccessLogField.ProxySslBackend, end);
    }
    if name == "proxy.ssl.protocol-version" {
        return access_field_token(AccessLogField.ProxySslProtocolVersion, end);
    }
    if name == "proxy.ssl.cipher" {
        return access_field_token(AccessLogField.ProxySslCipher, end);
    }
    if name == "proxy.ssl.cipher-bits" {
        return access_field_token(AccessLogField.ProxySslCipherBits, end);
    }
    if name == "proxy.ssl.session-reused" {
        return access_field_token(AccessLogField.ProxySslSessionReused, end);
    }
    if name == "proxy.ssl.session-id" {
        return access_field_token(AccessLogField.ProxySslSessionId, end);
    }
    if name == "proxy.protocol" {
        return access_field_token(AccessLogField.ProxyProtocol, end);
    }
    return AccessToken {
        end: end,
        ..
    };
}

fn access_ext_token(name: const u8[:], end: i64) -> AccessToken {
    let http_tok = access_ext_http_token(name, end);
    if http_tok.valid {
        return http_tok;
    }
    let tls_tok = access_ext_tls_token(name, end);
    if tls_tok.valid {
        return tls_tok;
    }
    let h2_h3_tok = access_ext_h2_h3_token(name, end);
    if h2_h3_tok.valid {
        return h2_h3_tok;
    }
    return access_ext_proxy_token(name, end);
}
