#include "quic_internal.h"
#include <stddef.h>

/**
 * Apply configured transport parameters from QuicEngine to ngtcp2_transport_params.
 */
void silly_quic_apply_transport_params(const QuicEngine *eng, ngtcp2_transport_params *params) {
    if (!eng || !params) {
        return;
    }
    params->initial_max_stream_data_bidi_local = eng->initial_max_stream_data_bidi_remote;
    params->initial_max_stream_data_bidi_remote = eng->initial_max_stream_data_bidi_remote;
    params->initial_max_stream_data_uni = (uint64_t)16 * 1024;
    params->initial_max_data = eng->initial_max_data;
    params->initial_max_streams_bidi = eng->initial_max_streams_bidi;
    params->initial_max_streams_uni = 16;
    params->max_idle_timeout = eng->max_idle_timeout_ns;
    params->disable_active_migration = (uint8_t)(eng->disable_active_migration ? 1 : 0);
    params->active_connection_id_limit =
        eng->active_connection_id_limit > 0 ? eng->active_connection_id_limit : 8;
}

/**
 * Configure initial QUIC transport parameters on the engine for future connections.
 */
int64_t silly_quic_engine_set_transport_params(int64_t handle, int64_t max_streams_bidi,
    int64_t max_stream_data_bidi_remote, int64_t max_data, int64_t max_idle_timeout_ms) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || max_streams_bidi <= 0 || max_stream_data_bidi_remote <= 0 || max_data <= 0 ||
        max_idle_timeout_ms <= 0) {
        return QUIC_ERR_INVAL;
    }
    eng->initial_max_streams_bidi = (uint64_t)max_streams_bidi;
    eng->initial_max_stream_data_bidi_remote = (uint64_t)max_stream_data_bidi_remote;
    eng->initial_max_data = (uint64_t)max_data;
    eng->max_idle_timeout_ns = (uint64_t)max_idle_timeout_ms * NGTCP2_MILLISECONDS;
    return QUIC_OK;
}

/**
 * Extend stream and/or connection flow-control credit for an active connection.
 */
int64_t silly_quic_engine_extend_stream_credit(
    int64_t handle, int64_t conn_id, int64_t stream_id, int64_t stream_delta, int64_t conn_delta) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || stream_delta < 0 || conn_delta < 0) {
        return QUIC_ERR_INVAL;
    }
    QuicConn *qc = silly_quic_find_conn_by_id(eng, conn_id);
    if (!qc || !qc->conn || qc->closing) {
        return QUIC_ERR_INVAL;
    }
    if (stream_delta > 0 && stream_id >= 0) {
        int rv = ngtcp2_conn_extend_max_stream_offset(qc->conn, stream_id, (uint64_t)stream_delta);
        if (rv != 0) {
            return rv == NGTCP2_ERR_INVALID_ARGUMENT ? QUIC_ERR_INVAL : QUIC_ERR_SYS;
        }
    }
    if (conn_delta > 0) {
        ngtcp2_conn_extend_max_offset(qc->conn, (uint64_t)conn_delta);
    }
    return QUIC_OK;
}

/**
 * Copy encoded peer and local socket addresses for a connection into 20-byte buffers.
 */
int64_t silly_quic_engine_conn_addrs(
    int64_t handle, int64_t conn_id, QuicBytes out_peer, QuicBytes out_local) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || !out_peer.data || out_peer.len < QUIC_ADDR_BUF_SIZE || !out_local.data ||
        out_local.len < QUIC_ADDR_BUF_SIZE) {
        return QUIC_ERR_INVAL;
    }
    QuicConn *qc = silly_quic_find_conn_by_id(eng, conn_id);
    if (!qc) {
        return QUIC_ERR_INVAL;
    }
    int rv = silly_quic_encode_addr(
        (const struct sockaddr *)&qc->peer_addr.ss, out_peer.data, out_peer.len);
    if (rv != QUIC_OK) {
        return rv;
    }
    return silly_quic_encode_addr(
        (const struct sockaddr *)&qc->local_addr.ss, out_local.data, out_local.len);
}

int64_t silly_quic_engine_write_stream_chunk(int64_t handle, int64_t conn_id, int64_t stream_id,
    QuicConstBytes data, QuicBytes out_pkt, QuicI64Slice out_meta) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || !out_pkt.data || out_pkt.len <= 0 || !out_meta.data || out_meta.len < 2) {
        return QUIC_ERR_INVAL;
    }
    int64_t fin = out_meta.data[0];
    QuicConn *qc = silly_quic_find_conn_by_id(eng, conn_id);
    if (!qc || !qc->conn) {
        return QUIC_ERR_INVAL;
    }
    size_t destlen = silly_quic_amp_clamp(qc, (size_t)out_pkt.len);
    if (destlen == 0) {
        out_meta.data[0] = 0;
        out_meta.data[1] = 0;
        return 0;
    }
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi = { 0 };
    ngtcp2_vec vec = { (uint8_t *)(uintptr_t)data.data,
        data.data && data.len > 0 ? (size_t)data.len : 0 };
    uint32_t flags = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
    ngtcp2_ssize datalen = -1;
    ngtcp2_ssize n = ngtcp2_conn_writev_stream(qc->conn, &ps.path, &pi, out_pkt.data, destlen,
        &datalen, flags, stream_id, &vec, vec.len > 0 ? 1 : 0, silly_quic_timestamp());
    out_meta.data[0] = (int64_t)datalen;
    out_meta.data[1] = (n == NGTCP2_ERR_WRITE_MORE) ? 1 : 0;
    if (n > 0) {
        qc->bytes_sent += (uint64_t)n;
    }
    if (n == NGTCP2_ERR_WRITE_MORE) {
        return 0;
    }
    return n < 0 ? QUIC_ERR_SYS : (int64_t)n;
}
