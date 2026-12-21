namespace h3_session_pool;

struct H3RuntimeStats {
    fallback_requests: i64 = 0,
    ecn_ce_events: i64 = 0,
    sessions_opened: i64 = 0,
    requests_started: i64 = 0,
}

struct H3EngineEntry {
    engine: i64 = 0,
    verify_peer: i64 = 1,
    ca_file: u8[..512] = [],
}

struct H3RequestSlot {
    active: bool = false,
    session_id: i64 = -1,
    stream_id: i64 = -1,
    headers_sent: bool = false,
    body_fin_sent: bool = false,
    upload_stream_mode: bool = false,
    upload_eof: bool = false,
    pre_commit_safe: bool = true,
    body_bytes_sent: i64 = 0,
    fail_reason: H3FallbackReason = H3FallbackReason.None,
    needs_fallback: bool = false,
    delegated_native_token: i64 = 0,
    headers_ready: bool = false,
    status: i64 = 0,
    req_headers: u8[..16384] = [],
    req_body: u8[..16384] = [],
    resp_info: u8[..8192] = [],
    info_pending_count: i64 = 0,
    resp_headers: u8[..16384] = [],
    resp_body: u8[..65536] = [],
    resp_trailers: u8[..8192] = [],
    has_trailers: bool = false,
    decoder: H3ResponseStreamDecoder = h3_resp_decoder_new(-1, 65536),
    read_offset: i64 = 0,
    capture_proxy_timing: bool = false,
    capture_proxy_bytes: bool = false,
    capture_proxy_tls: bool = false,
    timing_start_ms: i64 = -1,
    timing_ready_ms: i64 = -1,
    timing_sent_ms: i64 = -1,
    timing_response_ms: i64 = -1,
    timing_complete_ms: i64 = -1,
    req_header_bytes: i64 = 0,
    req_body_bytes: i64 = 0,
    resp_header_bytes: i64 = 0,
    resp_body_bytes: i64 = 0,
}
