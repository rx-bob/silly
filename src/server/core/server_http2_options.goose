namespace silly;

import src.http2.session.streams;
import src.http2.session.windows;
import src.observability.status.options;
import src.server.core.server_options;
import src.streaming.core.continuation;

fn h2_listener(protocols: ListenerProtocols) -> bool {
    return match protocols {
        Http1 => false,
        Http1AndHttp2 => true,
    };
}

fn protocol_http2_limits(protocols: ListenerProtocols) -> Http2Limits {
    return match protocols {
        Http1 => Http2Limits {
        },
        Http1AndHttp2 selected => selected.limits,
    };
}

fn protocol_allow_h2c_upgrade(protocols: ListenerProtocols) -> bool {
    return match protocols {
        Http1 => false,
        Http1AndHttp2 selected => selected.allow_h2c_upgrade,
    };
}

fn valid_http2_limits(limits: Http2Limits) -> bool {
    return limits.max_streams > 0 && limits.max_streams <= H2_MAX_STREAMS
        && limits.max_running_requests >= 1 && limits.max_running_requests <= 256
        && limits.max_streaming_requests >= 1 && limits.max_streaming_requests <= 256
        && limits.input_window_bytes >= 1 && limits.input_window_bytes <= H2_MAX_CREDIT
        && limits.idle_timeout_ms > 0 && limits.graceful_shutdown_timeout_ms >= 0
        && limits.dos_delay_ms >= 0;
}

fn server_http2_stream_capacity(options: ServerOptions) -> i64 {
    var capacity: i64 = if h2_listener(options.protocols) {
        protocol_http2_limits(options.protocols).max_streams
    } else {
        0
    };
    for protocols in options.listener_protocols {
        if h2_listener(protocols) {
            capacity = max(capacity, protocol_http2_limits(protocols).max_streams);
        }
    }
    return capacity;
}

fn server_http2_input_window_capacity(options: ServerOptions) -> i64 {
    var capacity: i64 = if h2_listener(options.protocols) {
        protocol_http2_limits(options.protocols).input_window_bytes
    } else {
        H2_INITIAL_CREDIT
    };
    for protocols in options.listener_protocols {
        if h2_listener(protocols) {
            capacity = max(capacity, protocol_http2_limits(protocols).input_window_bytes);
        }
    }
    return max(capacity, H2_INITIAL_CREDIT);
}

fn server_http2_request_bytes(options: ServerOptions) -> i64 {
    return max(options.limits.body_bytes_max, server_http2_input_window_capacity(options));
}

fn checked_buffer_add(left: i64, right: i64) -> BufferSizeResult {
    if left < 0 || right < 0 || left > 0x7fffffffffffffff - right {
        return BufferSizeResult {
            ok: false,
        };
    }
    return BufferSizeResult {
        ok: true,
        bytes: left + right,
    };
}

fn checked_buffer_mul(left: i64, right: i64) -> BufferSizeResult {
    if left < 0 || right < 0 || (left > 0 && right > 0x7fffffffffffffff / left) {
        return BufferSizeResult {
            ok: false,
        };
    }
    return BufferSizeResult {
        ok: true,
        bytes: left * right,
    };
}

// Packed Goose-generated layout delta: one request/connection (16),
// and one possible stream slot (41), plus alignment headroom.
const RESPONSE_TRAILER_OWNER_BYTES = 64;
const INFORMATIONAL_OWNER_DESCRIPTOR_BYTES = 320;
const TIMING_OWNER_DESCRIPTOR_BYTES = 160;
const TIMING_SIDECAR_BYTES = 96;

fn timing_owner_bytes(options: ServerOptions) -> i64 {
    return TIMING_OWNER_DESCRIPTOR_BYTES + (if options.server_timing_enabled {
            TIMING_SIDECAR_BYTES
        } else {
            0
        });
}

fn server_h1_informational_capacity(options: ServerOptions) -> i64 {
    return if options.send_informational == SendInformational.All {
        min(options.response_head_bytes_max, INFORMATIONAL_BYTES_MAX)
    } else {
        0
    };
}

fn server_h2_informational_capacity(options: ServerOptions) -> i64 {
    return if options.send_informational != SendInformational.None {
        min(options.response_head_bytes_max, INFORMATIONAL_BYTES_MAX)
    } else {
        0
    };
}

fn checked_h2_buffer_bytes(options: ServerOptions) -> BufferSizeResult {
    if !server_http2_enabled(options) {
        return BufferSizeResult {
            ok: true,
            ..
        };
    }
    let per_connection = 131200 + H2_MAX_STREAMS * 128 + 16;
    let stream_base = checked_buffer_add(262144 + RESPONSE_TRAILER_OWNER_BYTES
        + server_h2_informational_capacity(options)
        + INFORMATIONAL_OWNER_DESCRIPTOR_BYTES + timing_owner_bytes(options), server_http2_request_bytes(options));
    if !stream_base.ok {
        return BufferSizeResult {
            ok: false,
        };
    }
    let full_stream = checked_buffer_add(stream_base.bytes,
        max(options.limits.output_bytes_max, CONTINUATION_CHUNK_BYTES));
    if !full_stream.ok {
        return BufferSizeResult {
            ok: false,
        };
    }
    let connection_bytes = checked_buffer_mul(options.connections_max, per_connection);
    let stream_bytes = checked_buffer_mul(server_http2_stream_capacity(options), full_stream.bytes);
    if !connection_bytes.ok || !stream_bytes.ok {
        return BufferSizeResult {
            ok: false,
        };
    }
    return checked_buffer_add(connection_bytes.bytes, stream_bytes.bytes);
}

fn server_required_buffer_bytes(options: ServerOptions) -> BufferSizeResult {
    var per_connection = checked_buffer_add(options.limits.head_bytes_max, options.response_head_bytes_max);
    if !per_connection.ok {
        return per_connection;
    }
    per_connection = checked_buffer_add(per_connection.bytes, options.limits.output_bytes_max);
    if !per_connection.ok {
        return per_connection;
    }
    per_connection = checked_buffer_add(per_connection.bytes, options.limits.body_bytes_max);
    if !per_connection.ok {
        return per_connection;
    }
    per_connection = checked_buffer_add(per_connection.bytes, server_read_bytes(options));
    if !per_connection.ok {
        return per_connection;
    }
    if server_tls_provider(options) != 0 {
        per_connection = checked_buffer_add(per_connection.bytes, TLS_SESSION_BYTES);
        if !per_connection.ok {
            return per_connection;
        }
    }
    per_connection = checked_buffer_add(per_connection.bytes, RESPONSE_TRAILER_OWNER_BYTES
        + server_h1_informational_capacity(options) + INFORMATIONAL_OWNER_DESCRIPTOR_BYTES
        + timing_owner_bytes(options));
    if !per_connection.ok {
        return per_connection;
    }
    let base = checked_buffer_mul(options.connections_max, per_connection.bytes);
    if !base.ok {
        return base;
    }
    let h2 = checked_h2_buffer_bytes(options);
    if !h2.ok {
        return h2;
    }
    let ordinary = checked_buffer_add(base.bytes, h2.bytes);
    if !ordinary.ok {
        return ordinary;
    }
    let status = status_buffer_bytes(options);
    if !status.ok {
        return status;
    }
    return checked_buffer_add(ordinary.bytes, status.bytes);
}

fn status_buffer_bytes(options: ServerOptions) -> BufferSizeResult {
    if options.status_modules == 0 && !options.status_duration_stats {
        return BufferSizeResult {
            ok: true,
            ..
        };
    }
    if options.status_expected < 1 || options.status_expected > 4 {
        return BufferSizeResult {
            ok: false
        };
    }
    let peers = checked_buffer_mul(options.status_expected, 16384);
    if !peers.ok {
        return peers;
    }
    let fixed = checked_buffer_add(196608, peers.bytes);
    if !fixed.ok {
        return fixed;
    }
    let with_prom = if (options.status_modules & STATUS_PROMETHEUS) != 0 {
        checked_buffer_add(fixed.bytes, 32768)
    } else {
        fixed
    };
    if !with_prom.ok {
        return with_prom;
    }
    if !options.status_duration_stats && (options.status_modules & STATUS_REQUESTS) == 0 {
        return with_prom;
    }
    let slots = checked_buffer_add(options.connections_max, server_http2_stream_capacity(options));
    if !slots.ok {
        return slots;
    }
    let sidecars = checked_buffer_mul(slots.bytes, if options.status_duration_stats {
            64
        } else {
            32
        });
    if !sidecars.ok {
        return sidecars;
    }
    return checked_buffer_add(with_prom.bytes, sidecars.bytes);
}

fn protocol_tls_provider(protocols: ListenerProtocols, legacy: i64) -> i64 {
    return match protocols {
        Http1 => legacy,
        Http1AndHttp2 selected => selected.tls_provider,
    };
}

fn server_http2_enabled(options: ServerOptions) -> bool {
    if h2_listener(options.protocols) {
        return true;
    }
    for protocols in options.listener_protocols {
        if h2_listener(protocols) {
            return true;
        }
    }
    return false;
}

fn h2_buffer_bytes(options: ServerOptions) -> i64 {
    let size = checked_h2_buffer_bytes(options);
    return if size.ok {
        size.bytes
    } else {
        -1
    };
}

fn server_tls_provider(options: ServerOptions) -> i64 {
    return protocol_tls_provider(options.protocols, options.tls_provider);
}
