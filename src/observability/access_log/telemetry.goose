namespace silly;

const ACCESS_ENV_CAP = 16;
const ACCESS_ENV_STORAGE_CAP = 1024;
const ACCESS_RESP_HDR_CAP = 64;
const ACCESS_RESP_HDR_STORAGE_CAP = 4096;

struct AccessTimingUs {
    accepted_us: i64 = -1,
    request_us: i64 = -1,
    head_us: i64 = -1,
    body_us: i64 = -1,
    final_us: i64 = -1,
    terminal_us: i64 = -1,
    wall_us: i64 = -1,
}

struct AccessTlsTelemetry {
    active: bool = false,
    backend: u8[16] = [0; 16],
    backend_bytes: i64 = 0,
    protocol_version: u8[16] = [0; 16],
    protocol_version_bytes: i64 = 0,
    cipher: u8[64] = [0; 64],
    cipher_bytes: i64 = 0,
    cipher_bits: i64 = -1,
    session_reused: i64 = -1,
    session_id: u8[128] = [0; 128],
    session_id_bytes: i64 = 0,
    server_name: u8[256] = [0; 256],
    server_name_bytes: i64 = 0,
    negotiated_protocol: u8[32] = [0; 32],
    negotiated_protocol_bytes: i64 = 0,
    ech_config_id: i64 = -1,
    ech_kem: u8[32] = [0; 32],
    ech_kem_bytes: i64 = 0,
    ech_cipher: u8[64] = [0; 64],
    ech_cipher_bytes: i64 = 0,
    ech_cipher_bits: i64 = -1,
}

struct AccessH2Telemetry {
    active: bool = false,
    stream_id: i64 = -1,
    priority_received_set: bool = false,
    priority_received_exclusive: bool = false,
    priority_received_parent: i64 = 0,
    priority_received_weight: i64 = 16,
    priority_actual_parent: i64 = 0,
    priority_actual_weight: i64 = 16,
    extensible_priorities: u8[64] = [0; 64],
    extensible_priorities_bytes: i64 = 0,
}

struct AccessH3Telemetry {
    active: bool = false,
    stream_id: i64 = -1,
    qpack_blocked: i64 = -1,
    quic_version: i64 = -1,
    request_stream_bytes: i64 = -1,
    response_stream_bytes: i64 = -1,
    pkt_recv: i64 = -1,
    pkt_sent: i64 = -1,
    pkt_lost: i64 = -1,
    bytes_recv: i64 = -1,
    bytes_sent: i64 = -1,
    min_rtt_us: i64 = -1,
    smoothed_rtt_us: i64 = -1,
    rttvar_us: i64 = -1,
    latest_rtt_us: i64 = -1,
    cwnd: i64 = -1,
    bytes_in_flight: i64 = -1,
    key_updates: i64 = -1,
}

struct AccessProxyTelemetry {
    active: bool = false,
    idle_time_us: i64 = -1,
    connect_time_us: i64 = -1,
    request_time_us: i64 = -1,
    process_time_us: i64 = -1,
    response_time_us: i64 = -1,
    total_time_us: i64 = -1,
    req_header_bytes: i64 = -1,
    req_body_bytes: i64 = -1,
    resp_header_bytes: i64 = -1,
    resp_body_bytes: i64 = -1,
    tls: AccessTlsTelemetry = AccessTlsTelemetry {
    },
    upstream_protocol: u8[16] = [0; 16],
    upstream_protocol_bytes: i64 = 0,
}

struct AccessEnvEntry {
    name_start: i64 = 0,
    name_bytes: i64 = 0,
    val_start: i64 = 0,
    val_bytes: i64 = 0,
}

struct AccessEnvVars {
    count: i64 = 0,
    used_bytes: i64 = 0,
    entries: AccessEnvEntry[ACCESS_ENV_CAP] = [AccessEnvEntry {
    }; ACCESS_ENV_CAP],
    storage: u8[ACCESS_ENV_STORAGE_CAP] = [0; ACCESS_ENV_STORAGE_CAP],
}

struct AccessRespHeaderEntry {
    name_start: i64 = 0,
    name_bytes: i64 = 0,
    val_start: i64 = 0,
    val_bytes: i64 = 0,
}

struct AccessRespHeaders {
    count: i64 = 0,
    used_bytes: i64 = 0,
    entries: AccessRespHeaderEntry[ACCESS_RESP_HDR_CAP] = [AccessRespHeaderEntry {
    }; ACCESS_RESP_HDR_CAP],
    storage: u8[ACCESS_RESP_HDR_STORAGE_CAP] = [0; ACCESS_RESP_HDR_STORAGE_CAP],
}

struct AccessTelemetry {
    capture_mask: i64 = 0,
    local_addr: u8[64] = [0; 64],
    local_addr_bytes: i64 = 0,
    local_port: i64 = -1,
    remote_port: i64 = -1,
    host_name: u8[256] = [0; 256],
    host_name_bytes: i64 = 0,
    protocol: u8[16] = [0; 16],
    protocol_bytes: i64 = 0,
    url_path: u8[512] = [0; 512],
    url_path_bytes: i64 = 0,
    query: u8[512] = [0; 512],
    query_bytes: i64 = 0,
    remote_user: u8[128] = [0; 128],
    remote_user_bytes: i64 = 0,
    connection_id: i64 = -1,
    request_id: i64 = -1,
    http1_request_index: i64 = -1,
    request_header_bytes: i64 = -1,
    request_header_count: i64 = -1,
    request_header_text_bytes: i64 = -1,
    request_body_bytes: i64 = -1,
    response_header_bytes: i64 = -1,
    response_header_count: i64 = -1,
    response_header_text_bytes: i64 = -1,
    orig_status: i64 = -1,
    orig_frozen: bool = false,
    cc_name: u8[32] = [0; 32],
    cc_name_bytes: i64 = 0,
    delivery_rate: i64 = -1,
    timing: AccessTimingUs = AccessTimingUs {
    },
    tls: AccessTlsTelemetry = AccessTlsTelemetry {
    },
    h2: AccessH2Telemetry = AccessH2Telemetry {
    },
    h3: AccessH3Telemetry = AccessH3Telemetry {
    },
    proxy: AccessProxyTelemetry = AccessProxyTelemetry {
    },
    env: AccessEnvVars = AccessEnvVars {
    },
    orig_resp_headers: AccessRespHeaders = AccessRespHeaders {
    },
    final_resp_headers: AccessRespHeaders = AccessRespHeaders {
    },
}

fn reset_access_telemetry(t: AccessTelemetry&) {
    t = AccessTelemetry {
    };
}
