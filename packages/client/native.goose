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
