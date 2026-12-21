namespace silly_quic;

const ADDR_BUF_SIZE: i64 = 20;
const MAX_UDP_PAYLOAD: i64 = 1452;
const ERR_WOULDBLOCK: i64 = -11;
const OK: i64 = 0;
const QUIC_RECV_NEW_INITIAL: i64 = -30;
const QUIC_RECV_DROPPED: i64 = -31;
const QUIC_ERR_KEY_UPDATE_BUSY: i64 = -32;
const QUIC_ERR_HANDSHAKE_TIMEOUT: i64 = -236;

const QUIC_EV_CONN_OPEN: i64 = 1;
const QUIC_EV_STREAM_DATA: i64 = 2;
const QUIC_EV_STREAM_FIN: i64 = 3;
const QUIC_EV_STREAM_RESET: i64 = 4;
const QUIC_EV_STOP_SENDING: i64 = 5;
const QUIC_EV_CONN_CLOSE: i64 = 6;
const QUIC_EV_ERR_OVERFLOW: i64 = 7;
const QUIC_EV_EARLY_CONN_OPEN: i64 = 8;
const QUIC_EV_PATH_VALIDATED: i64 = 9;
const QUIC_EV_PATH_FAILED: i64 = 10;
const QUIC_EV_KEY_UPDATED: i64 = 11;

struct QuicAcceptArgs {
    pkt: const u8[:],
    peer: const u8[:],
    local: const u8[:],
    odcid: const u8[:],
    retry_scid: const u8[:],
    retry_verified: i64,
    params_i64: i64[:],
}

struct QuicRetryGenArgs {
    secret: const u8[:],
    version: i64,
    peer: const u8[:],
    retry_scid: const u8[:],
    odcid: const u8[:],
    now_ns: i64,
}

struct QuicRetryVerifyArgs {
    secret: const u8[:],
    version: i64,
    peer: const u8[:],
    dcid: const u8[:],
    token: const u8[:],
    timeout_ns: i64,
    now_ns: i64,
}

extern fn c_udp_open(addr: const u8[:]) -> i64 = "silly_quic_udp_open";

extern fn c_udp_open_reuseport(addr: const u8[:]) -> i64 = "silly_quic_udp_open_reuseport";

extern fn c_reuseport_lb_supported() -> i64 = "silly_quic_reuseport_lb_supported";

extern fn c_udp_port(fd: i64) -> i64 = "silly_quic_udp_port";

extern fn c_udp_recv(fd: i64, buf: u8[:], peer: u8[:], local: u8[:]) -> i64 = "silly_quic_udp_recv";

extern fn c_udp_send(fd: i64, buf: const u8[:], peer: const u8[:], local: const u8[:]) -> i64 = "silly_quic_udp_send";

extern fn c_udp_close(fd: i64) -> i64 = "silly_quic_udp_close";

extern fn c_engine_new(cert_path: const u8[:], key_path: const u8[:], max_conns: i64) -> i64 = "silly_quic_engine_new";

extern fn c_engine_free(handle: i64) = "silly_quic_engine_free";

extern fn c_engine_recv(handle: i64, pkt: const u8[:], peer: const u8[:],
    local: const u8[:]) -> i64 = "silly_quic_engine_recv";

extern fn c_engine_recv_existing(handle: i64, pkt: const u8[:], peer: const u8[:],
    local: const u8[:]) -> i64 = "silly_quic_engine_recv_existing";

extern fn c_engine_accept_conn(
    handle: i64,
    pkt: const u8[:],
    peer: const u8[:],
    local: const u8[:],
    cids: const u8[:],
    meta_i64: i64[:],
) -> i64 = "silly_quic_engine_accept_conn";

extern fn c_engine_write_pkt(handle: i64, conn_id: i64, out_pkt: u8[:]) -> i64 = "silly_quic_engine_write_pkt";

extern fn c_engine_handle_expiry(handle: i64) -> i64 = "silly_quic_engine_handle_expiry";

extern fn c_engine_conn_count(handle: i64) -> i64 = "silly_quic_engine_conn_count";

extern fn c_engine_handshake_count(handle: i64) -> i64 = "silly_quic_engine_handshake_count";

extern fn c_engine_open_uni_stream(handle: i64, conn_id: i64) -> i64 = "silly_quic_engine_open_uni_stream";

extern fn c_engine_write_stream(handle: i64, conn_id: i64, stream_id: i64, data: const u8[:],
    fin: i64, out_pkt: u8[:]) -> i64 = "silly_quic_engine_write_stream";

extern fn c_engine_write_stream_chunk(handle: i64, conn_id: i64, stream_id: i64, data: const u8[:],
    out_pkt: u8[:], out_meta: i64[:]) -> i64 = "silly_quic_engine_write_stream_chunk";

extern fn c_engine_shutdown_stream(handle: i64, conn_id: i64, stream_id: i64,
    app_error_code: i64) -> i64 = "silly_quic_engine_shutdown_stream";

extern fn c_engine_close_conn(handle: i64, conn_id: i64, app_error_code: i64,
    out_pkt: u8[:]) -> i64 = "silly_quic_engine_close_conn";

extern fn c_engine_poll_event(handle: i64, out_data: u8[:], out_meta: i64[:]) -> i64 = "silly_quic_engine_poll_event";

extern fn c_engine_set_transport_params(
    handle: i64,
    max_streams_bidi: i64,
    max_stream_data_bidi_remote: i64,
    max_data: i64,
    max_idle_timeout_ms: i64,
) -> i64 = "silly_quic_engine_set_transport_params";

extern fn c_engine_extend_stream_credit(
    handle: i64,
    conn_id: i64,
    stream_id: i64,
    stream_delta: i64,
    conn_delta: i64,
) -> i64 = "silly_quic_engine_extend_stream_credit";

extern fn c_engine_conn_addrs(
    handle: i64,
    conn_id: i64,
    out_peer: u8[:],
    out_local: u8[:],
) -> i64 = "silly_quic_engine_conn_addrs";

extern fn c_engine_conn_telemetry(
    handle: i64,
    conn_id: i64,
    out_i64: i64[:],
    out_text: u8[:],
) -> i64 = "silly_quic_engine_conn_telemetry";

extern fn c_client_conn_telemetry(
    handle: i64,
    conn_id: i64,
    out_i64: i64[:],
    out_text: u8[:],
) -> i64 = "silly_quic_client_conn_telemetry";

fn udp_open(addr: const u8[:]) -> i64 {
    return c_udp_open(addr);
}

/// Open a non-blocking UDP socket with kernel reuseport load balancing if supported.
fn udp_open_reuseport(addr: const u8[:]) -> i64 {
    return c_udp_open_reuseport(addr);
}

/// Return 1 when kernel reuseport load balancing is supported, 0 otherwise.
fn reuseport_lb_supported() -> i64 {
    return c_reuseport_lb_supported();
}

fn udp_port(fd: i64) -> i64 {
    return c_udp_port(fd);
}

fn udp_recv(fd: i64, buf: u8[:], peer: u8[:], local: u8[:]) -> i64 {
    return c_udp_recv(fd, buf, peer, local);
}

fn udp_send(fd: i64, buf: const u8[:], peer: const u8[:], local: const u8[:]) -> i64 {
    return c_udp_send(fd, buf, peer, local);
}

fn udp_close(fd: i64) -> i64 {
    return c_udp_close(fd);
}

fn engine_new(cert_path: const u8[:], key_path: const u8[:], max_conns: i64) -> i64 {
    return c_engine_new(cert_path, key_path, max_conns);
}

fn engine_free(handle: i64) {
    c_engine_free(handle);
}

fn engine_recv(handle: i64, pkt: const u8[:], peer: const u8[:], local: const u8[:]) -> i64 {
    return c_engine_recv(handle, pkt, peer, local);
}

fn engine_recv_existing(handle: i64, pkt: const u8[:], peer: const u8[:],
    local: const u8[:]) -> i64 {
        return c_engine_recv_existing(handle, pkt, peer, local);
    }

fn engine_accept_conn(handle: i64, args: QuicAcceptArgs) -> i64 {
    var cids: u8[40] = [0; 40];
    let odcid_len = args.odcid.len;
    let rscid_len = args.retry_scid.len;
    if odcid_len + rscid_len > 40 {
        return -22;
    }
    for i in odcid_len {
        cids[i] = args.odcid[i];
    }
    for i in rscid_len {
        cids[odcid_len + i] = args.retry_scid[i];
    }
    var meta_i64: i64[8] = [0; 8];
    for i in 5 {
        meta_i64[i] = args.params_i64[i];
    }
    meta_i64[5] = args.retry_verified;
    meta_i64[6] = odcid_len;
    meta_i64[7] = rscid_len;
    return c_engine_accept_conn(
        handle,
        args.pkt,
        args.peer,
        args.local,
        cids[..odcid_len + rscid_len],
        meta_i64,
    );
}

fn engine_write_pkt(handle: i64, conn_id: i64, out_pkt: u8[:]) -> i64 {
    return c_engine_write_pkt(handle, conn_id, out_pkt);
}

fn engine_handle_expiry(handle: i64) -> i64 {
    return c_engine_handle_expiry(handle);
}

fn engine_conn_count(handle: i64) -> i64 {
    return c_engine_conn_count(handle);
}

fn engine_handshake_count(handle: i64) -> i64 {
    return c_engine_handshake_count(handle);
}

fn engine_open_uni_stream(handle: i64, conn_id: i64) -> i64 {
    return c_engine_open_uni_stream(handle, conn_id);
}

fn engine_write_stream(handle: i64, conn_id: i64, stream_id: i64, data: const u8[:], fin: i64, out_pkt: u8[:]) -> i64 {
    return c_engine_write_stream(handle, conn_id, stream_id, data, fin, out_pkt);
}

fn engine_write_stream_chunk(handle: i64, conn_id: i64, stream_id: i64, data: const u8[:],
    out_pkt: u8[:], out_meta: i64[:]) -> i64 {
        return c_engine_write_stream_chunk(handle, conn_id, stream_id, data, out_pkt, out_meta);
    }

fn engine_shutdown_stream(handle: i64, conn_id: i64, stream_id: i64, app_error_code: i64) -> i64 {
    return c_engine_shutdown_stream(handle, conn_id, stream_id, app_error_code);
}

fn engine_close_conn(handle: i64, conn_id: i64, app_error_code: i64, out_pkt: u8[:]) -> i64 {
    return c_engine_close_conn(handle, conn_id, app_error_code, out_pkt);
}

fn engine_poll_event(handle: i64, out_data: u8[:], out_meta: i64[:]) -> i64 {
    return c_engine_poll_event(handle, out_data, out_meta);
}

fn fill_loopback_v4(buf: u8[:], port: u16) {
    var i = 0;
    while i < 20 {
        buf[i] = 0;
        i = i + 1;
    }
    buf[0] = 4;
    buf[1] = (port >> 8) as u8;
    buf[2] = (port & 0xff) as u8;
    buf[4] = 127;
    buf[5] = 0;
    buf[6] = 0;
    buf[7] = 1;
}

fn fill_loopback_v6(buf: u8[:], port: u16) {
    var i = 0;
    while i < 20 {
        buf[i] = 0;
        i = i + 1;
    }
    buf[0] = 6;
    buf[1] = (port >> 8) as u8;
    buf[2] = (port & 0xff) as u8;
    buf[19] = 1;
}

fn addr_port(addr: const u8[:]) -> u16 {
    if addr.len < 3 {
        return 0;
    }
    return ((addr[1] as u16) << 8) | addr[2];
}

extern fn c_now_ns() -> i64 = "silly_quic_now_ns";

extern fn c_rand_bytes(out: u8[:]) -> i64 = "silly_quic_rand_bytes";

extern fn c_decode_initial_hd(pkt: const u8[:], out_meta: i64[:], out_dcid: u8[:],
    out_scid: u8[:], out_token: u8[:]) -> i64 = "silly_quic_decode_initial_hd";

extern fn c_generate_retry_token(
    secret: const u8[:],
    peer: const u8[:],
    retry_scid: const u8[:],
    odcid: const u8[:],
    meta_i64: i64[:],
    out_token: u8[:],
) -> i64 = "silly_quic_generate_retry_token";

extern fn c_verify_retry_token(
    secret: const u8[:],
    peer: const u8[:],
    dcid: const u8[:],
    token: const u8[:],
    meta_i64: i64[:],
    out_odcid: u8[:],
) -> i64 = "silly_quic_verify_retry_token";

extern fn c_write_retry(version: i64, dcid: const u8[:], scid: const u8[:],
    odcid: const u8[:], token: const u8[:], out_pkt: u8[:]) -> i64 = "silly_quic_write_retry";

fn now_ns() -> i64 {
    return c_now_ns();
}

fn rand_bytes(out: u8[:]) -> i64 {
    return c_rand_bytes(out);
}

fn decode_initial_hd(pkt: const u8[:], out_meta: i64[:], out_dcid: u8[:],
    out_scid: u8[:], out_token: u8[:]) -> i64 {
        return c_decode_initial_hd(pkt, out_meta, out_dcid, out_scid, out_token);
    }

fn generate_retry_token(args: QuicRetryGenArgs, out_token: u8[:]) -> i64 {
    var meta_i64: i64[2] = [args.version, args.now_ns];
    return c_generate_retry_token(
        args.secret,
        args.peer,
        args.retry_scid,
        args.odcid,
        meta_i64,
        out_token,
    );
}

fn verify_retry_token(args: QuicRetryVerifyArgs, out_odcid: u8[:]) -> i64 {
    var meta_i64: i64[3] = [args.version, args.timeout_ns, args.now_ns];
    return c_verify_retry_token(
        args.secret,
        args.peer,
        args.dcid,
        args.token,
        meta_i64,
        out_odcid,
    );
}

fn write_retry(version: i64, dcid: const u8[:], scid: const u8[:],
    odcid: const u8[:], token: const u8[:], out_pkt: u8[:]) -> i64 {
        return c_write_retry(version, dcid, scid, odcid, token, out_pkt);
    }

/// Configure initial QUIC transport parameters on the engine for future connections.
fn engine_set_transport_params(
    handle: i64,
    max_streams_bidi: i64,
    max_stream_data_bidi_remote: i64,
    max_data: i64,
    max_idle_timeout_ms: i64,
) -> i64 {
    return c_engine_set_transport_params(
        handle,
        max_streams_bidi,
        max_stream_data_bidi_remote,
        max_data,
        max_idle_timeout_ms,
    );
}

/// Extend stream and/or connection flow-control credit for an active connection.
fn engine_extend_stream_credit(
    handle: i64,
    conn_id: i64,
    stream_id: i64,
    stream_delta: i64,
    conn_delta: i64,
) -> i64 {
    return c_engine_extend_stream_credit(handle, conn_id, stream_id, stream_delta, conn_delta);
}

/// Copy encoded peer and local socket addresses for a connection into 20-byte buffers.
fn engine_conn_addrs(handle: i64, conn_id: i64, out_peer: u8[:], out_local: u8[:]) -> i64 {
    return c_engine_conn_addrs(handle, conn_id, out_peer, out_local);
}
