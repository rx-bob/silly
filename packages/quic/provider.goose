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

fn provider_accept_conn(v: QuicEngineVtable, pkt: const u8[:], peer: const u8[:],
                      local: const u8[:], odcid: const u8[:],
                      retry_scid: const u8[:], retry_verified: i64,
                      params_i64: i64[:]) -> i64 {
    if v.handle == 0 {
        return -22;
    }
    return silly_quic::engine_accept_conn(v.handle, pkt, peer, local, odcid,
                                          retry_scid, retry_verified,
                                          params_i64);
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
