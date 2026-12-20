namespace silly_quic_dispatch;

import quic from "../../packages/quic";

import quic.quic;

const QUIC_EV_CONN_OPEN: i64 = 1;
const QUIC_EV_STREAM_DATA: i64 = 2;
const QUIC_EV_STREAM_FIN: i64 = 3;
const QUIC_EV_STREAM_RESET: i64 = 4;
const QUIC_EV_STOP_SENDING: i64 = 5;
const QUIC_EV_CONN_CLOSE: i64 = 6;

struct QuicProvider {
    handle: i64,
}

fn quic_provider_open(cert_path: const u8[:], key_path: const u8[:], max_conns: i64) -> QuicProvider {
    let h = silly_quic::engine_new(cert_path, key_path, max_conns);
    return QuicProvider {
        handle: h
    };
}

fn quic_provider_is_valid(p: QuicProvider) -> bool {
    return p.handle != 0;
}

fn quic_provider_recv(p: QuicProvider, pkt: const u8[:], peer: const u8[:], local: const u8[:]) -> i64 {
    if p.handle == 0 {
        return -22;
    }
    return silly_quic::engine_recv(p.handle, pkt, peer, local);
}

fn quic_provider_write_pkt(p: QuicProvider, conn_id: i64, out_pkt: u8[:]) -> i64 {
    if p.handle == 0 {
        return -22;
    }
    return silly_quic::engine_write_pkt(p.handle, conn_id, out_pkt);
}

fn quic_provider_handle_expiry(p: QuicProvider) -> i64 {
    if p.handle == 0 {
        return -1;
    }
    return silly_quic::engine_handle_expiry(p.handle);
}

fn quic_provider_conn_count(p: QuicProvider) -> i64 {
    if p.handle == 0 {
        return 0;
    }
    return silly_quic::engine_conn_count(p.handle);
}

fn quic_provider_open_uni_stream(p: QuicProvider, conn_id: i64) -> i64 {
    if p.handle == 0 {
        return -22;
    }
    return silly_quic::engine_open_uni_stream(p.handle, conn_id);
}

fn quic_provider_write_stream(p: QuicProvider, conn_id: i64, stream_id: i64, data: const u8[:],
    fin: i64, out_pkt: u8[:]) -> i64 {
        if p.handle == 0 {
            return -22;
        }
        return silly_quic::engine_write_stream(p.handle, conn_id, stream_id, data, fin, out_pkt);
    }

fn quic_provider_shutdown_stream(p: QuicProvider, conn_id: i64, stream_id: i64, app_error_code: i64) -> i64 {
    if p.handle == 0 {
        return -22;
    }
    return silly_quic::engine_shutdown_stream(p.handle, conn_id, stream_id, app_error_code);
}

fn quic_provider_close_conn(p: QuicProvider, conn_id: i64, app_error_code: i64, out_pkt: u8[:]) -> i64 {
    if p.handle == 0 {
        return -22;
    }
    return silly_quic::engine_close_conn(p.handle, conn_id, app_error_code, out_pkt);
}

fn quic_provider_poll_event(p: QuicProvider, out_data: u8[:], out_meta: i64[:]) -> i64 {
    if p.handle == 0 {
        return 0;
    }
    return silly_quic::engine_poll_event(p.handle, out_data, out_meta);
}

fn quic_provider_close(p: QuicProvider) -> QuicProvider {
    if p.handle != 0 {
        silly_quic::engine_free(p.handle);
    }
    return QuicProvider {
        handle: 0
    };
}
