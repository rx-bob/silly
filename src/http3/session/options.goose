namespace http3;

import src.http3.resumption.key_update;
import src.http3.resumption.migration;
import src.http3.resumption.ticket;
import src.http3.session.handshake;

struct Http3ListenerConfig {
    enabled: bool = false,
    provider: i64 = 0,
    context: i64 = 0,
    port: i32 = 0,
    max_streams: i64 = 100,
    input_window_size: i64 = 262144,
    max_concurrent_streaming_requests: i64 = 1,
    max_running_requests: i64 = 16,
    max_connections: i64 = 128,
    num_quic_threads: i64 = 1,
    max_field_section_size: u64 = 16384,
    idle_timeout_ms: i64 = 30000,
    graceful_shutdown_timeout_ms: i64 = 5000,
    advertise_alt_svc: bool = false,
    qpack_encoder_table_capacity: i64 = 4096,
    qpack_decoder_table_capacity: i64 = 4096,
    qpack_blocked_streams: i64 = 16,
    handshake: Http3HandshakePolicy = Http3HandshakePolicy {
    },
    resumption: Http3ResumptionPolicy = Http3ResumptionPolicy {
    },
    migration: Http3MigrationPolicy = Http3MigrationPolicy {
    },
    key_update: Http3KeyUpdatePolicy = Http3KeyUpdatePolicy {
    },
}

fn default_http3_listener_config() -> Http3ListenerConfig {
    return Http3ListenerConfig {
    };
}

fn configure_http3_listener(http3_config_slot: i64&, cfg_handle: i64) {
    http3_config_slot = cfg_handle;
}

fn http3_config_from_handle(handle: i64) -> Http3ListenerConfig {
    if handle <= 0 {
        return default_http3_listener_config();
    }
    var cfg = default_http3_listener_config();
    cfg.enabled = true;
    cfg.advertise_alt_svc = true;
    cfg.port = handle as i32;
    return cfg;
}

fn http3_alt_svc_enabled(cfg: Http3ListenerConfig) -> bool {
    return cfg.enabled && cfg.advertise_alt_svc && cfg.port > 0;
}

fn append_u32_ascii(out: u8[>..]&, value: i32) {
    if value <= 0 {
        out.push('0');
        return;
    }
    var digits: u8[16] = [0; 16];
    var count: i64 = 0;
    var n = value;
    while n > 0 && count < 16 {
        digits[count] = ('0' + (n % 10)) as u8;
        n = n / 10;
        count = count + 1;
    }
    var i = count - 1;
    while i >= 0 {
        out.push(digits[i]);
        i = i - 1;
    }
}

fn http3_alt_svc_header_value(cfg: Http3ListenerConfig, out: u8[>..]&) -> bool {
    if !http3_alt_svc_enabled(cfg) {
        return false;
    }
    out.resize(0, 0);
    let prefix = "h3=\":";
    for b in prefix {
        out.push(b);
    }
    append_u32_ascii(out, cfg.port);
    let suffix = "\"; ma=86400";
    for b in suffix {
        out.push(b);
    }
    return true;
}

fn h3_maybe_append_alt_svc_line(cfg: Http3ListenerConfig, is_tls: bool, out: u8[>..]&) -> bool {
    if !is_tls || !http3_alt_svc_enabled(cfg) {
        return false;
    }
    let prefix = "Alt-Svc: h3=\":";
    for b in prefix {
        out.push(b);
    }
    append_u32_ascii(out, cfg.port);
    let suffix = "\"; ma=86400\r\n";
    for b in suffix {
        out.push(b);
    }
    return true;
}
