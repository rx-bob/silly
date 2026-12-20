#include "quic_internal.h"

#include <netinet/in.h>
#include <string.h>

int silly_quic_sockaddr_eq(const struct sockaddr *a, const struct sockaddr *b) {
    if (!a || !b || a->sa_family != b->sa_family) {
        return 0;
    }
    if (a->sa_family == AF_INET) {
        const struct sockaddr_in *sa = (const struct sockaddr_in *)a;
        const struct sockaddr_in *sb = (const struct sockaddr_in *)b;
        return sa->sin_port == sb->sin_port && sa->sin_addr.s_addr == sb->sin_addr.s_addr;
    }
    if (a->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sa = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *sb = (const struct sockaddr_in6 *)b;
        return sa->sin6_port == sb->sin6_port &&
            memcmp(&sa->sin6_addr, &sb->sin6_addr, sizeof(sa->sin6_addr)) == 0;
    }
    return 0;
}

static void copy_ngtcp2_addr(const ngtcp2_addr *src, QuicSockAddr *dst) {
    if (src && src->addr && src->addrlen > 0 && src->addrlen <= sizeof(dst->ss)) {
        memcpy(&dst->ss, src->addr, src->addrlen);
        dst->len = (socklen_t)src->addrlen;
    }
}

static int encode_path_addrs(const ngtcp2_path *path, QuicBytes out_peer, QuicBytes out_local) {
    if (silly_quic_encode_addr(path->remote.addr, out_peer.data, out_peer.len) != QUIC_OK) {
        return QUIC_ERR_SYS;
    }
    return silly_quic_encode_addr(path->local.addr, out_local.data, out_local.len);
}

static void account_sent_bytes(QuicConn *qc, const struct sockaddr *dest_peer, size_t n) {
    if (qc->probing_active &&
        silly_quic_sockaddr_eq(dest_peer, (const struct sockaddr *)&qc->probing_peer_addr.ss)) {
        qc->probing_bytes_sent += (uint64_t)n;
    } else {
        qc->bytes_sent += (uint64_t)n;
    }
}

int64_t silly_quic_engine_set_migration_policy(
    int64_t handle, int64_t active_migration_enabled, int64_t active_cid_limit) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng) {
        return QUIC_ERR_INVAL;
    }
    eng->disable_active_migration = active_migration_enabled ? 0 : 1;
    if (active_cid_limit <= 0) {
        eng->active_connection_id_limit = 8;
    } else if (active_cid_limit < 2) {
        eng->active_connection_id_limit = 2;
    } else if (active_cid_limit > 8) {
        eng->active_connection_id_limit = 8;
    } else {
        eng->active_connection_id_limit = (uint64_t)active_cid_limit;
    }
    return QUIC_OK;
}

size_t silly_quic_path_amp_clamp(
    const QuicConn *qc, const struct sockaddr *dest_peer, size_t len) {
    if (qc->probing_active &&
        silly_quic_sockaddr_eq(dest_peer, (const struct sockaddr *)&qc->probing_peer_addr.ss)) {
        uint64_t limit = qc->amp_limit * qc->probing_bytes_recv;
        uint64_t budget = limit > qc->probing_bytes_sent ? (limit - qc->probing_bytes_sent) : 0;
        return (uint64_t)len > budget ? (size_t)budget : len;
    }
    return silly_quic_amp_clamp(qc, len);
}

int64_t silly_quic_engine_write_pkt_path(int64_t handle, int64_t conn_id, QuicBytes out_pkt,
    QuicBytes out_peer, QuicBytes out_local) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || !out_pkt.data || out_pkt.len <= 0 || !out_peer.data ||
        out_peer.len < QUIC_ADDR_BUF_SIZE || !out_local.data ||
        out_local.len < QUIC_ADDR_BUF_SIZE) {
        return QUIC_ERR_INVAL;
    }
    QuicConn *qc = silly_quic_find_conn_by_id(eng, conn_id);
    if (!qc || !qc->conn) {
        return 0;
    }
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi = { 0 };
    ngtcp2_ssize n = ngtcp2_conn_write_pkt(
        qc->conn, &ps.path, &pi, out_pkt.data, (size_t)out_pkt.len, silly_quic_timestamp());
    if (n <= 0) {
        return 0;
    }
    if (silly_quic_path_amp_clamp(qc, ps.path.remote.addr, (size_t)n) < (size_t)n) {
        return 0;
    }
    if (encode_path_addrs(&ps.path, out_peer, out_local) != QUIC_OK) {
        return QUIC_ERR_SYS;
    }
    account_sent_bytes(qc, ps.path.remote.addr, (size_t)n);
    return (int64_t)n;
}

int64_t silly_quic_engine_write_stream_chunk_path(int64_t handle, int64_t conn_id,
    int64_t stream_id, QuicConstBytes data, QuicBytes out_pkt, QuicI64Slice out_meta,
    QuicBytes out_peer, QuicBytes out_local) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || !out_pkt.data || out_pkt.len <= 0 || !out_meta.data || out_meta.len < 2 ||
        !out_peer.data || out_peer.len < QUIC_ADDR_BUF_SIZE || !out_local.data ||
        out_local.len < QUIC_ADDR_BUF_SIZE) {
        return QUIC_ERR_INVAL;
    }
    int64_t fin = out_meta.data[0];
    QuicConn *qc = silly_quic_find_conn_by_id(eng, conn_id);
    if (!qc || !qc->conn) {
        return QUIC_ERR_INVAL;
    }
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi = { 0 };
    ngtcp2_vec vec = { (uint8_t *)(uintptr_t)data.data,
        data.data && data.len > 0 ? (size_t)data.len : 0 };
    uint32_t flags = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
    ngtcp2_ssize datalen = -1;
    ngtcp2_ssize n = ngtcp2_conn_writev_stream(qc->conn, &ps.path, &pi, out_pkt.data,
        (size_t)out_pkt.len, &datalen, flags, stream_id, &vec, vec.len > 0 ? 1 : 0,
        silly_quic_timestamp());
    if (n > 0 && silly_quic_path_amp_clamp(qc, ps.path.remote.addr, (size_t)n) < (size_t)n) {
        out_meta.data[0] = 0;
        out_meta.data[1] = 0;
        return 0;
    }
    out_meta.data[0] = (int64_t)datalen;
    out_meta.data[1] = (n == NGTCP2_ERR_WRITE_MORE) ? 1 : 0;
    if (n > 0) {
        if (encode_path_addrs(&ps.path, out_peer, out_local) != QUIC_OK) {
            return QUIC_ERR_SYS;
        }
        account_sent_bytes(qc, ps.path.remote.addr, (size_t)n);
    }
    if (n == NGTCP2_ERR_WRITE_MORE) {
        return 0;
    }
    return n < 0 ? QUIC_ERR_SYS : (int64_t)n;
}

int64_t silly_quic_engine_write_stream_path(int64_t handle, int64_t conn_id, int64_t stream_id,
    QuicConstBytes data, int64_t fin, QuicBytes out_pkt, QuicBytes out_peer, QuicBytes out_local) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || !out_pkt.data || out_pkt.len <= 0 || !out_peer.data ||
        out_peer.len < QUIC_ADDR_BUF_SIZE || !out_local.data ||
        out_local.len < QUIC_ADDR_BUF_SIZE) {
        return QUIC_ERR_INVAL;
    }
    QuicConn *qc = silly_quic_find_conn_by_id(eng, conn_id);
    if (!qc || !qc->conn) {
        return QUIC_ERR_INVAL;
    }
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi = { 0 };
    ngtcp2_vec vec = { (uint8_t *)(uintptr_t)data.data,
        data.data && data.len > 0 ? (size_t)data.len : 0 };
    uint32_t flags = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
    ngtcp2_ssize n = ngtcp2_conn_writev_stream(qc->conn, &ps.path, &pi, out_pkt.data,
        (size_t)out_pkt.len, NULL, flags, stream_id, &vec, vec.len > 0 ? 1 : 0,
        silly_quic_timestamp());
    if (n > 0) {
        if (silly_quic_path_amp_clamp(qc, ps.path.remote.addr, (size_t)n) < (size_t)n) {
            return 0;
        }
        if (encode_path_addrs(&ps.path, out_peer, out_local) != QUIC_OK) {
            return QUIC_ERR_SYS;
        }
        account_sent_bytes(qc, ps.path.remote.addr, (size_t)n);
    }
    return n < 0 ? QUIC_ERR_SYS : (int64_t)n;
}

int silly_quic_begin_path_validation_cb(ngtcp2_conn *conn, uint32_t flags,
    const ngtcp2_path *path, const ngtcp2_path *fallback_path, void *user_data) {
    (void)conn;
    (void)flags;
    (void)fallback_path;
    QuicConn *qc = (QuicConn *)user_data;
    if (qc && path) {
        qc->probing_active = 1;
        copy_ngtcp2_addr(&path->remote, &qc->probing_peer_addr);
    }
    return 0;
}

int silly_quic_path_validation_cb(ngtcp2_conn *conn, uint32_t flags, const ngtcp2_path *path,
    const ngtcp2_path *old_path, ngtcp2_path_validation_result res, void *user_data) {
    (void)conn;
    (void)flags;
    (void)old_path;
    QuicConn *qc = (QuicConn *)user_data;
    if (!qc) {
        return 0;
    }
    if (res == NGTCP2_PATH_VALIDATION_RESULT_SUCCESS && path) {
        copy_ngtcp2_addr(&path->remote, &qc->peer_addr);
        copy_ngtcp2_addr(&path->local, &qc->local_addr);
        qc->probing_active = 0;
        qc->probing_bytes_recv = 0;
        qc->probing_bytes_sent = 0;
        uint8_t payload[QUIC_ADDR_BUF_SIZE * 2];
        QuicBytes p_buf = { payload, QUIC_ADDR_BUF_SIZE };
        QuicBytes l_buf = { payload + QUIC_ADDR_BUF_SIZE, QUIC_ADDR_BUF_SIZE };
        if (encode_path_addrs(path, p_buf, l_buf) == QUIC_OK) {
            silly_quic_push_event(
                qc->engine, QUIC_EV_PATH_VALIDATED, qc->conn_id, -1, 0, payload, sizeof(payload));
        }
    } else {
        qc->probing_active = 0;
        silly_quic_push_event(qc->engine, QUIC_EV_PATH_FAILED, qc->conn_id, -1, 0, NULL, 0);
    }
    return 0;
}

int silly_quic_remove_connection_id_cb(
    ngtcp2_conn *conn, const ngtcp2_cid *cid, void *user_data) {
    (void)conn;
    (void)cid;
    (void)user_data;
    return 0;
}

int silly_quic_update_key_cb(ngtcp2_conn *conn, uint8_t *rx_secret, uint8_t *tx_secret,
    ngtcp2_crypto_aead_ctx *rx_aead_ctx, uint8_t *rx_iv,
    ngtcp2_crypto_aead_ctx *tx_aead_ctx, uint8_t *tx_iv,
    const uint8_t *current_rx_secret, const uint8_t *current_tx_secret,
    size_t secretlen, void *user_data) {
    int rv = ngtcp2_crypto_update_key_cb(conn, rx_secret, tx_secret, rx_aead_ctx, rx_iv,
        tx_aead_ctx, tx_iv, current_rx_secret, current_tx_secret, secretlen, user_data);
    if (rv == 0) {
        QuicConn *qc = (QuicConn *)user_data;
        if (qc) {
            qc->key_phase ^= 1;
            qc->key_updates++;
            silly_quic_push_event(
                qc->engine, QUIC_EV_KEY_UPDATED, qc->conn_id, -1, (uint64_t)qc->key_phase, NULL, 0);
        }
    }
    return rv;
}

int64_t silly_quic_engine_initiate_key_update(int64_t handle, int64_t conn_id) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng) {
        return QUIC_ERR_INVAL;
    }
    QuicConn *qc = silly_quic_find_conn_by_id(eng, conn_id);
    if (!qc || !qc->conn || qc->closing) {
        return QUIC_ERR_INVAL;
    }
    int rv = ngtcp2_conn_initiate_key_update(qc->conn, silly_quic_timestamp());
    if (rv == 0) {
        return QUIC_OK;
    }
    return rv == NGTCP2_ERR_INVALID_STATE ? QUIC_ERR_KEY_UPDATE_BUSY : QUIC_ERR_SYS;
}
