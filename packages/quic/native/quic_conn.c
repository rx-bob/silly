#define _POSIX_C_SOURCE 200809L

#include "quic_internal.h"

#include <openssl/rand.h>
#include <string.h>

static ngtcp2_conn *get_conn_ref_cb(ngtcp2_crypto_conn_ref *conn_ref) {
    QuicConn *qc = (QuicConn *)conn_ref->user_data;
    return qc ? qc->conn : NULL;
}

void silly_quic_conn_cleanup(QuicConn *qc) {
    if (!qc->in_use) {
        return;
    }
    if (qc->conn) {
        ngtcp2_conn_del(qc->conn);
        qc->conn = NULL;
    }
    if (qc->ossl_ctx) {
        ngtcp2_crypto_ossl_ctx_del(qc->ossl_ctx);
        qc->ossl_ctx = NULL;
    }
    if (qc->ssl) {
        SSL_free(qc->ssl);
        qc->ssl = NULL;
    }
    qc->in_use = 0;
}

QuicConn *silly_quic_find_conn_by_id(QuicEngine *eng, int64_t conn_id) {
    for (size_t i = 0; i < eng->max_conns; i++) {
        if (eng->conns[i].in_use && eng->conns[i].conn_id == conn_id) {
            return &eng->conns[i];
        }
    }
    return NULL;
}

static QuicConn *find_conn_by_dcid(QuicEngine *eng, const uint8_t *dcid,
                                   size_t dcidlen) {
    ngtcp2_cid scids[16];
    for (size_t i = 0; i < eng->max_conns; i++) {
        QuicConn *qc = &eng->conns[i];
        if (!qc->in_use) {
            continue;
        }
        if (qc->scid.datalen == dcidlen &&
            memcmp(qc->scid.data, dcid, dcidlen) == 0) {
            return qc;
        }
        if (qc->conn) {
            size_t n = ngtcp2_conn_get_scid(qc->conn, NULL);
            if (n > 16) {
                n = 16;
            }
            ngtcp2_conn_get_scid(qc->conn, scids);
            for (size_t j = 0; j < n; j++) {
                if (scids[j].datalen == dcidlen &&
                    memcmp(scids[j].data, dcid, dcidlen) == 0) {
                    return qc;
                }
            }
        }
    }
    return NULL;
}

static QuicConn *alloc_conn(QuicEngine *eng) {
    for (size_t i = 0; i < eng->max_conns; i++) {
        if (!eng->conns[i].in_use) {
            memset(&eng->conns[i], 0, sizeof(QuicConn));
            eng->conns[i].in_use = 1;
            eng->conns[i].engine = eng;
            eng->conns[i].conn_id = eng->next_conn_id++;
            return &eng->conns[i];
        }
    }
    return NULL;
}

static int decode_addr(QuicConstBytes addr, QuicSockAddr *out) {
    if (!addr.data || addr.len < QUIC_ADDR_BUF_SIZE) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    uint8_t fam = addr.data[0];
    uint16_t port = (uint16_t)(((uint16_t)addr.data[1] << 8) | addr.data[2]);
    if (fam == 4) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&out->ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        memcpy(&s4->sin_addr, addr.data + 4, 4);
        out->len = sizeof(struct sockaddr_in);
        return 0;
    }
    if (fam == 6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&out->ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        memcpy(&s6->sin6_addr, addr.data + 4, 16);
        out->len = sizeof(struct sockaddr_in6);
        return 0;
    }
    return -1;
}

static int setup_new_conn(QuicEngine *eng, QuicConn *qc,
                          const ngtcp2_pkt_hd *hd,
                          const QuicSockAddr *peer,
                          const QuicSockAddr *local) {
    qc->peer_addr = *peer;
    qc->local_addr = *local;
    qc->scid.datalen = NGTCP2_MAX_CIDLEN;
    if (RAND_bytes(qc->scid.data, (int)qc->scid.datalen) != 1) {
        return -1;
    }
    qc->ssl = SSL_new(eng->ssl_ctx);
    if (!qc->ssl) {
        return -1;
    }
    if (ngtcp2_crypto_ossl_configure_server_session(qc->ssl) != 0) {
        return -1;
    }
    SSL_set_accept_state(qc->ssl);
    qc->conn_ref.get_conn = get_conn_ref_cb;
    qc->conn_ref.user_data = qc;
    SSL_set_app_data(qc->ssl, &qc->conn_ref);
    if (ngtcp2_crypto_ossl_ctx_new(&qc->ossl_ctx, qc->ssl) != 0) {
        return -1;
    }

    ngtcp2_callbacks cb;
    silly_quic_fill_callbacks(&cb);

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = silly_quic_timestamp();

    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_stream_data_bidi_local = 256 * 1024;
    params.initial_max_stream_data_bidi_remote = 256 * 1024;
    params.initial_max_stream_data_uni = 16 * 1024;
    params.initial_max_data = 1024 * 1024;
    params.initial_max_streams_bidi = 100;
    params.initial_max_streams_uni = 3;
    params.max_idle_timeout = 30 * NGTCP2_SECONDS;
    params.max_udp_payload_size = 1452;
    params.original_dcid = hd->dcid;
    params.original_dcid_present = 1;

    ngtcp2_path path = {
        {(struct sockaddr *)&qc->local_addr.ss, qc->local_addr.len},
        {(struct sockaddr *)&qc->peer_addr.ss, qc->peer_addr.len},
        NULL,
    };
    int rv = ngtcp2_conn_server_new(&qc->conn, &hd->scid, &qc->scid, &path,
                                    hd->version, &cb, &settings, &params,
                                    NULL, qc);
    if (rv != 0) {
        return -1;
    }
    ngtcp2_conn_set_tls_native_handle(qc->conn, qc->ossl_ctx);
    return 0;
}

int64_t silly_quic_engine_recv(int64_t handle, QuicConstBytes pkt,
                               QuicConstBytes peer, QuicConstBytes local) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || !pkt.data || pkt.len <= 0) {
        return QUIC_ERR_INVAL;
    }
    QuicSockAddr peer_sa, local_sa;
    if (decode_addr(peer, &peer_sa) != 0 || decode_addr(local, &local_sa) != 0) {
        return QUIC_ERR_INVAL;
    }
    ngtcp2_version_cid vc;
    if (ngtcp2_pkt_decode_version_cid(&vc, pkt.data, (size_t)pkt.len,
                                      NGTCP2_MAX_CIDLEN) != 0) {
        return QUIC_ERR_INVAL;
    }
    QuicConn *qc = find_conn_by_dcid(eng, vc.dcid, vc.dcidlen);
    if (!qc) {
        ngtcp2_pkt_hd hd;
        if (ngtcp2_accept(&hd, pkt.data, (size_t)pkt.len) != 0) {
            return QUIC_ERR_INVAL;
        }
        qc = alloc_conn(eng);
        if (!qc) {
            return 0;
        }
        if (setup_new_conn(eng, qc, &hd, &peer_sa, &local_sa) != 0) {
            silly_quic_conn_cleanup(qc);
            return QUIC_ERR_SYS;
        }
    }
    ngtcp2_path path = {
        {(struct sockaddr *)&qc->local_addr.ss, qc->local_addr.len},
        {(struct sockaddr *)&qc->peer_addr.ss, qc->peer_addr.len},
        NULL,
    };
    ngtcp2_pkt_info pi = {0};
    int rv = ngtcp2_conn_read_pkt(qc->conn, &path, &pi, pkt.data,
                                  (size_t)pkt.len, silly_quic_timestamp());
    if (rv != 0) {
        if (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING) {
            silly_quic_push_event(eng, QUIC_EV_CONN_CLOSE, qc->conn_id, -1, 0, NULL, 0);
            silly_quic_conn_cleanup(qc);
            return 0;
        }
        return QUIC_ERR_SYS;
    }
    if (!qc->handshake_completed && ngtcp2_conn_get_handshake_completed(qc->conn)) {
        qc->handshake_completed = 1;
        silly_quic_push_event(eng, QUIC_EV_CONN_OPEN, qc->conn_id, -1, 0, NULL, 0);
    }
    return qc->conn_id;
}

int64_t silly_quic_engine_write_pkt(int64_t handle, int64_t conn_id,
                                    QuicBytes out_pkt) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || !out_pkt.data || out_pkt.len <= 0) {
        return QUIC_ERR_INVAL;
    }
    QuicConn *qc = silly_quic_find_conn_by_id(eng, conn_id);
    if (!qc || !qc->conn) {
        return 0;
    }
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi = {0};
    ngtcp2_ssize n = ngtcp2_conn_write_pkt(
        qc->conn, &ps.path, &pi, out_pkt.data, (size_t)out_pkt.len,
        silly_quic_timestamp());
    return n < 0 ? 0 : (int64_t)n;
}

int64_t silly_quic_engine_open_uni_stream(int64_t handle, int64_t conn_id) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng) {
        return QUIC_ERR_INVAL;
    }
    QuicConn *qc = silly_quic_find_conn_by_id(eng, conn_id);
    if (!qc || !qc->conn) {
        return QUIC_ERR_INVAL;
    }
    int64_t stream_id = -1;
    int rv = ngtcp2_conn_open_uni_stream(qc->conn, &stream_id, NULL);
    return rv == 0 ? stream_id : QUIC_ERR_SYS;
}

int64_t silly_quic_engine_write_stream(int64_t handle, int64_t conn_id,
                                       int64_t stream_id, QuicConstBytes data,
                                       int64_t fin, QuicBytes out_pkt) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || !out_pkt.data || out_pkt.len <= 0) {
        return QUIC_ERR_INVAL;
    }
    QuicConn *qc = silly_quic_find_conn_by_id(eng, conn_id);
    if (!qc || !qc->conn) {
        return QUIC_ERR_INVAL;
    }
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi = {0};
    ngtcp2_vec vec = {(uint8_t *)(uintptr_t)data.data,
                      data.data && data.len > 0 ? (size_t)data.len : 0};
    uint32_t flags = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
    ngtcp2_ssize n = ngtcp2_conn_writev_stream(
        qc->conn, &ps.path, &pi, out_pkt.data, (size_t)out_pkt.len, NULL,
        flags, stream_id, &vec, vec.len > 0 ? 1 : 0, silly_quic_timestamp());
    return n < 0 ? QUIC_ERR_SYS : (int64_t)n;
}

int64_t silly_quic_engine_shutdown_stream(int64_t handle, int64_t conn_id,
                                          int64_t stream_id,
                                          int64_t app_error_code) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng) {
        return QUIC_ERR_INVAL;
    }
    QuicConn *qc = silly_quic_find_conn_by_id(eng, conn_id);
    if (!qc || !qc->conn) {
        return QUIC_ERR_INVAL;
    }
    int rv = ngtcp2_conn_shutdown_stream(qc->conn, 0, stream_id,
                                         (uint64_t)app_error_code);
    return rv == 0 ? QUIC_OK : QUIC_ERR_SYS;
}

int64_t silly_quic_engine_close_conn(int64_t handle, int64_t conn_id,
                                     int64_t app_error_code,
                                     QuicBytes out_pkt) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || !out_pkt.data || out_pkt.len <= 0) {
        return QUIC_ERR_INVAL;
    }
    QuicConn *qc = silly_quic_find_conn_by_id(eng, conn_id);
    if (!qc || !qc->conn) {
        return 0;
    }
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi = {0};
    ngtcp2_ccerr ccerr;
    ngtcp2_ccerr_set_application_error(&ccerr, (uint64_t)app_error_code, NULL, 0);
    ngtcp2_ssize n = ngtcp2_conn_write_connection_close(
        qc->conn, &ps.path, &pi, out_pkt.data, (size_t)out_pkt.len, &ccerr,
        silly_quic_timestamp());
    silly_quic_push_event(eng, QUIC_EV_CONN_CLOSE, qc->conn_id, -1,
                          (uint64_t)app_error_code, NULL, 0);
    silly_quic_conn_cleanup(qc);
    return n < 0 ? 0 : (int64_t)n;
}

int64_t silly_quic_engine_handle_expiry(int64_t handle) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng) {
        return -1;
    }
    ngtcp2_tstamp now = silly_quic_timestamp();
    ngtcp2_tstamp earliest = UINT64_MAX;
    for (size_t i = 0; i < eng->max_conns; i++) {
        QuicConn *qc = &eng->conns[i];
        if (!qc->in_use || !qc->conn) {
            continue;
        }
        int rv = ngtcp2_conn_handle_expiry(qc->conn, now);
        if (rv != 0) {
            silly_quic_push_event(eng, QUIC_EV_CONN_CLOSE, qc->conn_id, -1, 0, NULL, 0);
            silly_quic_conn_cleanup(qc);
            continue;
        }
        ngtcp2_tstamp exp = ngtcp2_conn_get_expiry(qc->conn);
        if (exp < earliest) {
            earliest = exp;
        }
    }
    if (earliest == UINT64_MAX) {
        return -1;
    }
    if (earliest <= now) {
        return 0;
    }
    return (int64_t)((earliest - now) / NGTCP2_MILLISECONDS);
}
