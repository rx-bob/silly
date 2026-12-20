namespace silly_quic_provider;

import quic;

struct QuicEngineVtable {
    handle: i64,
}

fn provider_create(cert_path: const u8[:], key_path: const u8[:], max_conns: i64) -> QuicEngineVtable {
    return QuicEngineVtable {
        handle: silly_quic::engine_new(cert_path, key_path, max_conns)
    };
}

fn provider_destroy(v: QuicEngineVtable) -> QuicEngineVtable {
    if v.handle != 0 {
        silly_quic::engine_free(v.handle);
    }
    return QuicEngineVtable {
        handle: 0
    };
}

fn provider_is_valid(v: QuicEngineVtable) -> bool {
    return v.handle != 0;
}

fn provider_recv(v: QuicEngineVtable, pkt: const u8[:], peer: const u8[:], local: const u8[:]) -> i64 {
    if v.handle == 0 {
        return -22;
    }
    return silly_quic::engine_recv(v.handle, pkt, peer, local);
}

fn provider_recv_existing(v: QuicEngineVtable, pkt: const u8[:], peer: const u8[:],
    local: const u8[:]) -> i64 {
        if v.handle == 0 {
            return -22;
        }
        return silly_quic::engine_recv_existing(v.handle, pkt, peer, local);
    }

fn provider_accept_conn(v: QuicEngineVtable, args: silly_quic::QuicAcceptArgs) -> i64 {
    if v.handle == 0 {
        return -22;
    }
    return silly_quic::engine_accept_conn(v.handle, args);
}

fn provider_write_pkt(v: QuicEngineVtable, conn_id: i64, out_pkt: u8[:]) -> i64 {
    if v.handle == 0 {
        return -22;
    }
    return silly_quic::engine_write_pkt(v.handle, conn_id, out_pkt);
}

fn provider_open_uni_stream(v: QuicEngineVtable, conn_id: i64) -> i64 {
    if v.handle == 0 {
        return -22;
    }
    return silly_quic::engine_open_uni_stream(v.handle, conn_id);
}

fn provider_write_stream(v: QuicEngineVtable, conn_id: i64, stream_id: i64, data: const u8[:],
    fin: i64, out_pkt: u8[:]) -> i64 {
        if v.handle == 0 {
            return -22;
        }
        return silly_quic::engine_write_stream(v.handle, conn_id, stream_id, data, fin, out_pkt);
    }

fn provider_write_stream_chunk(v: QuicEngineVtable, conn_id: i64, stream_id: i64, data: const u8[:],
    fin: i64, out_pkt: u8[:], out_meta: i64[:]) -> i64 {
        if v.handle == 0 {
            return -22;
        }
        return silly_quic::engine_write_stream_chunk(v.handle, conn_id, stream_id, data, fin, out_pkt, out_meta);
    }

fn provider_shutdown_stream(v: QuicEngineVtable, conn_id: i64, stream_id: i64, app_error_code: i64) -> i64 {
    if v.handle == 0 {
        return -22;
    }
    return silly_quic::engine_shutdown_stream(v.handle, conn_id, stream_id, app_error_code);
}

fn provider_close_conn(v: QuicEngineVtable, conn_id: i64, app_error_code: i64, out_pkt: u8[:]) -> i64 {
    if v.handle == 0 {
        return -22;
    }
    return silly_quic::engine_close_conn(v.handle, conn_id, app_error_code, out_pkt);
}

fn provider_handle_expiry(v: QuicEngineVtable) -> i64 {
    if v.handle == 0 {
        return -1;
    }
    return silly_quic::engine_handle_expiry(v.handle);
}

fn provider_poll_event(v: QuicEngineVtable, out_data: u8[:], out_meta: i64[:]) -> i64 {
    if v.handle == 0 {
        return 0;
    }
    return silly_quic::engine_poll_event(v.handle, out_data, out_meta);
}

fn provider_conn_count(v: QuicEngineVtable) -> i64 {
    if v.handle == 0 {
        return 0;
    }
    return silly_quic::engine_conn_count(v.handle);
}

fn provider_handshake_count(v: QuicEngineVtable) -> i64 {
    if v.handle == 0 {
        return 0;
    }
    return silly_quic::engine_handshake_count(v.handle);
}

/// Configure initial QUIC transport parameters on the provider engine.
fn provider_set_transport_params(
    v: QuicEngineVtable,
    max_streams_bidi: i64,
    max_stream_data_bidi_remote: i64,
    max_data: i64,
    max_idle_timeout_ms: i64,
) -> i64 {
    if v.handle == 0 {
        return -22;
    }
    return silly_quic::engine_set_transport_params(
        v.handle,
        max_streams_bidi,
        max_stream_data_bidi_remote,
        max_data,
        max_idle_timeout_ms,
    );
}

/// Extend stream and/or connection flow-control credit on the provider engine.
fn provider_extend_stream_credit(
    v: QuicEngineVtable,
    conn_id: i64,
    stream_id: i64,
    stream_delta: i64,
    conn_delta: i64,
) -> i64 {
    if v.handle == 0 {
        return -22;
    }
    return silly_quic::engine_extend_stream_credit(
        v.handle,
        conn_id,
        stream_id,
        stream_delta,
        conn_delta,
    );
}

/// Copy encoded peer and local socket addresses for a connection.
fn provider_conn_addrs(v: QuicEngineVtable, conn_id: i64, out_peer: u8[:], out_local: u8[:]) -> i64 {
    if v.handle == 0 {
        return -22;
    }
    return silly_quic::engine_conn_addrs(v.handle, conn_id, out_peer, out_local);
}

/// Return 1 when kernel reuseport load balancing is supported, 0 otherwise.
fn provider_reuseport_lb_supported() -> i64 {
    return silly_quic::reuseport_lb_supported();
}

/// Open a non-blocking UDP socket with kernel reuseport load balancing if supported.
fn provider_udp_open_reuseport(addr: const u8[:]) -> i64 {
    return silly_quic::udp_open_reuseport(addr);
}
