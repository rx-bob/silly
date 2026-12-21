namespace silly_client;

extern fn silly_client_log_claim(epoch: i64, token: i64, cancel: i64, fields: i64[:], correlation: u8[:]) -> i64;

extern fn silly_client_log_discard(epoch: i64, token: i64, cancel: i64) -> i64;

extern fn silly_client_finished_worker(epoch: i64) -> i64;

extern fn silly_client_start(options: const i64[:], ca_file: const u8[:]) -> i64;

extern fn silly_client_submit(epoch: i64, url: const u8[:]) -> i64;

extern fn silly_client_poll(epoch: i64, token: i64, fields: i64[:]) -> i64;

extern fn silly_client_read(epoch: i64, token: i64, output: u8[:]) -> i64;

extern fn silly_client_headers(epoch: i64, token: i64, output: u8[:]) -> i64;

extern fn silly_client_trailer_status(epoch: i64, token: i64) -> i64;

extern fn silly_client_trailers(epoch: i64, token: i64, output: u8[:]) -> i64;

extern fn silly_client_cancel(epoch: i64, token: i64) -> i64;

extern fn silly_client_release(epoch: i64, token: i64) -> i64;

extern fn silly_client_wake_fd(epoch: i64) -> i64;

extern fn silly_client_drain(epoch: i64) -> i64;

extern fn silly_client_stop(epoch: i64) -> i64;

extern fn silly_client_finish(epoch: i64) -> i64;

extern fn silly_client_request(epoch: i64, url: const u8[:], method: const u8[:],
    headers: const u8[:], body: const u8[:], options: const i64[:]) -> i64;

extern fn silly_client_request_with_proxy(owner: const i64[:], url: const u8[:],
    method: const u8[:], headers: const u8[:], body: const u8[:], options: const i64[:]) -> i64;

extern fn silly_client_upload(epoch: i64, token: i64, bytes: const u8[:]) -> i64;

extern fn silly_client_upload_end(epoch: i64, token: i64) -> i64;

extern fn silly_client_response(epoch: i64, token: i64, fields: i64[:]) -> i64;

extern fn silly_client_redirect_url(epoch: i64, token: i64, output: u8[:]) -> i64;

extern fn silly_client_upstream_base(epoch: i64, token: i64, output: u8[:]) -> i64;

extern fn silly_client_abandon(epoch: i64, token: i64) -> i64;

extern fn silly_client_take_informational(epoch: i64, token: i64, output: u8[:]) -> i64;

extern fn silly_client_validate_backend(url: const u8[:]) -> i64;

extern fn silly_client_register_pool(epoch: i64, name: const u8[:], urls: const u8[:], fields: const i64[:]) -> i64;

extern fn silly_client_pool_request(owner: const i64[:], suffix: const u8[:], method: const u8[:],
    headers: const u8[:], body: const u8[:], options: const i64[:]) -> i64;

extern fn silly_client_pool_selection(epoch: i64, fields: i64[:], weights: i64[:],
    leases: i64[:], tried: u64[:]) -> i64;

extern fn silly_client_pool_selected(epoch: i64, token: i64, fields: const i64[:]) -> i64;

extern fn silly_client_request_with_tls(owner: const i64[:], texts: const u8[:], lengths: const i64[:],
    body: const u8[:], options: const i64[:], tls: const i64[:]) -> i64;

extern fn silly_client_upstream_tls_stats(epoch: i64, fields: i64[:]) -> i64;

extern fn silly_client_http2_supported() -> i64;

extern fn silly_client_upstream_http2_stats(epoch: i64, fields: i64[:]) -> i64;

extern fn silly_client_request_with_policy(owner: const i64[:], texts: const u8[:], lengths: const i64[:],
    body: const u8[:], options: const i64[:], policy: const i64[:]) -> i64;

extern fn silly_client_tunnel_pool_info(epoch: i64, pool_id: i64, fields: i64[:], weights: i64[:],
    leases: i64[:]) -> i64;

extern fn silly_client_tunnel_pool_reserve(epoch: i64, pool_id: i64, lease_fields: i64[:],
    cursor_fields: i64[:], url_out: u8[:], unix_out: u8[:]) -> i64;

extern fn silly_client_tunnel_pool_grant(epoch: i64, pool_id: i64, lease_fields: i64[:]) -> i64;

extern fn silly_client_tunnel_pool_finish(epoch: i64, pool_id: i64, lease_fields: i64[:],
    event: i64) -> i64;

extern fn silly_client_tunnel_tls_dispatch(sni_host: const u8[:], ca_file: const u8[:],
    verify: i64, out: i64[:]) -> i64;

extern fn silly_client_quic_register(ops_ptr: i64) -> i64;

extern fn silly_client_http3_supported() -> i64;

extern fn silly_client_quic_engine_new(verify_peer: i64, ca_file: const u8[:], max_conns: i64) -> i64;

extern fn silly_client_quic_engine_free(eng: i64);

extern fn silly_client_quic_conn_open(eng: i64, sni_host: const u8[:], peer20: const u8[:],
    local20: const u8[:], meta_i64: i64[:]) -> i64;

extern fn silly_client_quic_conn_recv(eng: i64, conn_id: i64, pkt: const u8[:],
    peer20: const u8[:], local20: const u8[:], ecn_meta: i64[:]) -> i64;

extern fn silly_client_quic_conn_write_pkt(eng: i64, conn_id: i64, out_pkt: u8[:],
    out_meta: i64[:]) -> i64;

extern fn silly_client_quic_open_bidi_stream(eng: i64, conn_id: i64) -> i64;

extern fn silly_client_quic_open_uni_stream(eng: i64, conn_id: i64) -> i64;

extern fn silly_client_quic_write_stream(eng: i64, conn_id: i64, data: const u8[:],
    out_pkt: u8[:], stream_meta: i64[:], out_meta: i64[:]) -> i64;

extern fn silly_client_quic_shutdown_stream(eng: i64, conn_id: i64, stream_id: i64,
    app_err: i64) -> i64;

extern fn silly_client_quic_close_conn(eng: i64, conn_id: i64, app_err: i64, out_pkt: u8[:]) -> i64;

extern fn silly_client_quic_handle_expiry(eng: i64) -> i64;

extern fn silly_client_quic_poll_event(eng: i64, meta_i64: i64[:], out_data: u8[:]) -> i64;

extern fn silly_client_quic_udp_open_client(peer_addr20: const u8[:], ecn_enabled: i64) -> i64;

extern fn silly_client_quic_udp_recv_ecn(fd: i64, buf: u8[:], peer20: u8[:],
    local20: u8[:], out_ecn: i64[:]) -> i64;

extern fn silly_client_quic_udp_send_ecn(fd: i64, buf: const u8[:], peer20: const u8[:],
    ecn: i64, last_ecn_io: i64[:]) -> i64;

extern fn silly_client_quic_udp_close(fd: i64) -> i64;

extern fn silly_client_quic_lock();

extern fn silly_client_quic_unlock();

extern fn silly_client_proxy_telemetry(epoch: i64, token: i64, out_i64: i64[:], out_text: u8[:]) -> i64;
