#include "quic_internal.h"
#include "telemetry/quic_telemetry.h"
#include <string.h>

int64_t silly_quic_client_conn_recv(int64_t handle, int64_t conn_id, QuicConstBytes pkt,
    QuicConstBytes peer20, QuicConstBytes local20, int64_t ecn, int64_t ecn_enabled) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    QuicConn *qc = ce ? silly_quic_find_conn_by_id(&ce->base, conn_id) : NULL;
    if (!qc || !pkt.data || pkt.len <= 0) {
        return QUIC_ERR_INVAL;
    }
    QuicSockAddr peer, local;
    if (silly_quic_decode_addr(peer20, &peer) != QUIC_OK ||
        silly_quic_decode_addr(local20, &local) != QUIC_OK) {
        return QUIC_ERR_INVAL;
    }
    uint32_t ecn_val = ecn_enabled ? (uint32_t)(ecn & 0x03) : NGTCP2_ECN_NOT_ECT;
    if (ecn_enabled && ecn_val == NGTCP2_ECN_CE) {
        silly_quic_push_event(&ce->base, QUIC_EV_ECN_CE, conn_id, -1, 0, NULL, 0);
    }
    ngtcp2_path path = {
        { (struct sockaddr *)&qc->local_addr.ss, qc->local_addr.len },
        { (struct sockaddr *)&peer.ss, peer.len },
        NULL,
    };
    ngtcp2_pkt_info pi = { .ecn = ecn_val };
    int rv = ngtcp2_conn_read_pkt(
        qc->conn, &path, &pi, pkt.data, (size_t)pkt.len, silly_quic_timestamp());
    if (rv != 0) {
        return (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING) ? QUIC_ERR_SYS : rv;
    }
    return QUIC_OK;
}

int64_t silly_quic_client_conn_write_pkt(
    int64_t handle, int64_t conn_id, QuicBytes out_pkt, QuicI64Slice out_meta) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    QuicConn *qc = ce ? silly_quic_find_conn_by_id(&ce->base, conn_id) : NULL;
    if (!qc || !out_pkt.data || out_pkt.len <= 0) {
        return QUIC_ERR_INVAL;
    }
    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    ngtcp2_ssize n = ngtcp2_conn_write_pkt(
        qc->conn, NULL, &pi, out_pkt.data, (size_t)out_pkt.len, silly_quic_timestamp());
    if (n < 0) {
        return (n == NGTCP2_ERR_WRITE_MORE) ? 0 : (int64_t)n;
    }
    if (out_meta.data && out_meta.len >= 1) {
        out_meta.data[0] = qc->resumed ? (int64_t)pi.ecn : NGTCP2_ECN_NOT_ECT;
    }
    return (int64_t)n;
}

int64_t silly_quic_client_open_bidi_stream(int64_t handle, int64_t conn_id) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    QuicConn *qc = ce ? silly_quic_find_conn_by_id(&ce->base, conn_id) : NULL;
    if (!qc) {
        return QUIC_ERR_INVAL;
    }
    int64_t sid = -1;
    int rv = ngtcp2_conn_open_bidi_stream(qc->conn, &sid, NULL);
    return rv == 0 ? sid : (int64_t)rv;
}

int64_t silly_quic_client_open_uni_stream(int64_t handle, int64_t conn_id) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    QuicConn *qc = ce ? silly_quic_find_conn_by_id(&ce->base, conn_id) : NULL;
    if (!qc) {
        return QUIC_ERR_INVAL;
    }
    int64_t sid = -1;
    int rv = ngtcp2_conn_open_uni_stream(qc->conn, &sid, NULL);
    return rv == 0 ? sid : (int64_t)rv;
}

int64_t silly_quic_client_write_stream(int64_t handle, int64_t conn_id, int64_t stream_id,
    QuicConstBytes data, int64_t fin, QuicBytes out_pkt, QuicI64Slice out_meta) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    QuicConn *qc = ce ? silly_quic_find_conn_by_id(&ce->base, conn_id) : NULL;
    if (!qc || !out_pkt.data || out_pkt.len <= 0) {
        return QUIC_ERR_INVAL;
    }
    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    ngtcp2_vec datav = { .base = (uint8_t *)data.data, .len = (size_t)data.len };
    ngtcp2_ssize ndatalen = 0;
    uint32_t flags = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : NGTCP2_WRITE_STREAM_FLAG_NONE;
    ngtcp2_ssize n =
        ngtcp2_conn_writev_stream(qc->conn, NULL, &pi, out_pkt.data, (size_t)out_pkt.len, &ndatalen,
            flags, stream_id, &datav, data.len > 0 ? 1 : 0, silly_quic_timestamp());
    if (n < 0) {
        return (int64_t)n;
    }
    if (out_meta.data && out_meta.len >= 1) {
        out_meta.data[0] = qc->resumed ? (int64_t)pi.ecn : NGTCP2_ECN_NOT_ECT;
    }
    if (out_meta.data && out_meta.len >= 2) {
        out_meta.data[1] = (int64_t)ndatalen;
    }
    return (int64_t)n;
}

int64_t silly_quic_client_shutdown_stream(
    int64_t handle, int64_t conn_id, int64_t stream_id, int64_t app_err) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    QuicConn *qc = ce ? silly_quic_find_conn_by_id(&ce->base, conn_id) : NULL;
    if (!qc) {
        return QUIC_ERR_INVAL;
    }
    return (int64_t)ngtcp2_conn_shutdown_stream(qc->conn, 0, stream_id, (uint64_t)app_err);
}

int64_t silly_quic_client_close_conn(
    int64_t handle, int64_t conn_id, int64_t app_err, QuicBytes out_pkt) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    QuicConn *qc = ce ? silly_quic_find_conn_by_id(&ce->base, conn_id) : NULL;
    if (!qc || !out_pkt.data || out_pkt.len <= 0) {
        return QUIC_ERR_INVAL;
    }
    ngtcp2_ccerr ccerr;
    ngtcp2_ccerr_set_application_error(&ccerr, (uint64_t)app_err, NULL, 0);
    ngtcp2_ssize n = ngtcp2_conn_write_connection_close(
        qc->conn, NULL, NULL, out_pkt.data, (size_t)out_pkt.len, &ccerr, silly_quic_timestamp());
    silly_quic_conn_cleanup(qc);
    return (int64_t)n;
}

int64_t silly_quic_client_handle_expiry(int64_t handle) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    if (!ce) {
        return QUIC_ERR_INVAL;
    }
    ngtcp2_tstamp ts = silly_quic_timestamp();
    for (size_t i = 0; i < ce->base.max_conns; i++) {
        QuicConn *qc = &ce->base.conns[i];
        if (qc->in_use && qc->conn) {
            int rv = ngtcp2_conn_handle_expiry(qc->conn, ts);
            if (rv != 0) {
                silly_quic_push_event(
                    &ce->base, QUIC_EV_CONN_CLOSE, qc->conn_id, -1, (uint64_t)(-rv), NULL, 0);
            }
        }
    }
    return QUIC_OK;
}

int64_t silly_quic_client_poll_event(int64_t handle, QuicI64Slice meta_i64, QuicBytes out_data) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    if (!ce || !meta_i64.data || meta_i64.len < 4) {
        return QUIC_ERR_INVAL;
    }
    if (ce->base.ev_count == 0) {
        return 0;
    }
    QuicEvent *ev = &ce->base.events[ce->base.ev_head];
    ce->base.ev_head = (ce->base.ev_head + 1) % QUIC_EVENT_RING_CAP;
    ce->base.ev_count--;
    meta_i64.data[0] = ev->type;
    meta_i64.data[1] = ev->conn_id;
    meta_i64.data[2] = ev->stream_id;
    meta_i64.data[3] = (int64_t)ev->error_code;
    int64_t copy_len = ev->data_len;
    if (out_data.data && out_data.len > 0 && copy_len > 0) {
        if (copy_len > out_data.len) {
            copy_len = out_data.len;
        }
        memcpy(out_data.data, ev->data, (size_t)copy_len);
    } else {
        copy_len = 0;
    }
    return copy_len + 1;
}

int64_t silly_quic_client_conn_telemetry(
    int64_t handle, int64_t conn_id, QuicI64Slice out_i64, QuicBytes out_text) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    if (!ce) {
        return QUIC_ERR_INVAL;
    }
    return silly_quic_conn_telemetry_fill(
        silly_quic_find_conn_by_id(&ce->base, conn_id), out_i64, out_text);
}
