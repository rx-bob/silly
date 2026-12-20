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
    if (!qc->handshake_completed && qc->engine && qc->engine->active_handshakes > 0) {
        qc->engine->active_handshakes--;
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

static QuicConn *find_conn_by_dcid(QuicEngine *eng, const uint8_t *dcid, size_t dcidlen) {
    ngtcp2_cid scids[16];
    for (size_t i = 0; i < eng->max_conns; i++) {
        QuicConn *qc = &eng->conns[i];
        if (!qc->in_use) {
            continue;
        }
        if (qc->scid.datalen == dcidlen && memcmp(qc->scid.data, dcid, dcidlen) == 0) {
            return qc;
        }
        if (!qc->handshake_completed && qc->odcid.datalen == dcidlen &&
            memcmp(qc->odcid.data, dcid, dcidlen) == 0) {
            return qc;
        }
        if (qc->conn) {
            size_t n = ngtcp2_conn_get_scid(qc->conn, NULL);
            if (n > 16) {
                n = 16;
            }
            ngtcp2_conn_get_scid(qc->conn, scids);
            for (size_t j = 0; j < n; j++) {
                if (scids[j].datalen == dcidlen && memcmp(scids[j].data, dcid, dcidlen) == 0) {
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
            eng->active_handshakes++;
            return &eng->conns[i];
        }
    }
    return NULL;
}

static int setup_new_conn(QuicEngine *eng, QuicConn *qc, const ngtcp2_pkt_hd *hd,
    const QuicSockAddr *peer, const QuicSockAddr *local, const ngtcp2_cid *odcid,
    const ngtcp2_cid *retry_scid, int retry_verified, const int64_t *policy) {
    qc->peer_addr = *peer;
    qc->local_addr = *local;
    qc->amp_limit = (uint64_t)policy[0];
    qc->max_initial_pkts = (uint64_t)policy[1];
    qc->rtt_mult = (uint64_t)policy[2];
    qc->idle_cap_ns = (uint64_t)policy[3] * NGTCP2_MILLISECONDS;
    ngtcp2_tstamp now = silly_quic_timestamp();
    qc->created_ns = now;
    qc->handshake_deadline_ns = now + (uint64_t)policy[4] * NGTCP2_MILLISECONDS;
    qc->odcid = hd->dcid;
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
    silly_quic_setup_conn_resumption(eng, qc);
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
    settings.initial_ts = now;
    settings.handshake_timeout = (uint64_t)policy[4] * NGTCP2_MILLISECONDS;

    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    silly_quic_apply_transport_params(eng, &params);
    params.max_udp_payload_size = 1452;
    params.original_dcid = odcid ? *odcid : hd->dcid;
    params.original_dcid_present = 1;
    if (retry_verified && retry_scid) {
        params.retry_scid = *retry_scid;
        params.retry_scid_present = 1;
        qc->addr_validated = 1;
    }

    ngtcp2_path path = {
        { (struct sockaddr *)&qc->local_addr.ss, qc->local_addr.len },
        { (struct sockaddr *)&qc->peer_addr.ss, qc->peer_addr.len },
        NULL,
    };
    int rv = ngtcp2_conn_server_new(
        &qc->conn, &hd->scid, &qc->scid, &path, hd->version, &cb, &settings, &params, NULL, qc);
    if (rv != 0) {
        return -1;
    }
    ngtcp2_conn_set_tls_native_handle(qc->conn, qc->ossl_ctx);
    return 0;
}

static int64_t read_conn_pkt(QuicEngine *eng, QuicConn *qc, QuicConstBytes pkt, int is_initial,
    const QuicSockAddr *peer_sa, const QuicSockAddr *local_sa) {
    if (!qc->handshake_completed && is_initial) {
        qc->initial_pkts_recv++;
        if (qc->initial_pkts_recv + qc->initial_pkts_sent > qc->max_initial_pkts) {
            silly_quic_conn_cleanup(qc);
            return QUIC_RECV_DROPPED;
        }
    }
    if (!silly_quic_sockaddr_eq(
            (const struct sockaddr *)&peer_sa->ss, (const struct sockaddr *)&qc->peer_addr.ss)) {
        if (!qc->handshake_completed || eng->disable_active_migration) {
            return QUIC_RECV_DROPPED;
        }
        if (!qc->probing_active ||
            !silly_quic_sockaddr_eq((const struct sockaddr *)&peer_sa->ss,
                (const struct sockaddr *)&qc->probing_peer_addr.ss)) {
            qc->probing_peer_addr = *peer_sa;
            qc->probing_active = 1;
            qc->probing_bytes_recv = 0;
            qc->probing_bytes_sent = 0;
        }
        qc->probing_bytes_recv += (uint64_t)pkt.len;
    }
    ngtcp2_path path = {
        { (struct sockaddr *)&local_sa->ss, local_sa->len },
        { (struct sockaddr *)&peer_sa->ss, peer_sa->len },
        NULL,
    };
    ngtcp2_pkt_info pi = { 0 };
    int rv = ngtcp2_conn_read_pkt(
        qc->conn, &path, &pi, pkt.data, (size_t)pkt.len, silly_quic_timestamp());
    if (rv == NGTCP2_ERR_DROP_CONN) {
        silly_quic_conn_cleanup(qc);
        return QUIC_RECV_DROPPED;
    }
    if (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING) {
        silly_quic_push_event(eng, QUIC_EV_CONN_CLOSE, qc->conn_id, -1, 0, NULL, 0);
        silly_quic_conn_cleanup(qc);
        return 0;
    }
    if (rv != 0) {
        return QUIC_ERR_SYS;
    }
    qc->bytes_recv += (uint64_t)pkt.len;
    if (!qc->handshake_completed && ngtcp2_conn_get_handshake_completed(qc->conn)) {
        qc->handshake_completed = 1;
        qc->addr_validated = 1;
        if (eng->active_handshakes > 0) {
            eng->active_handshakes--;
        }
        silly_quic_push_event(eng, QUIC_EV_CONN_OPEN, qc->conn_id, -1, 0, NULL, 0);
    }
    return qc->conn_id;
}

int64_t silly_quic_engine_recv_existing(
    int64_t handle, QuicConstBytes pkt, QuicConstBytes peer, QuicConstBytes local) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || !pkt.data || pkt.len <= 0) {
        return QUIC_ERR_INVAL;
    }
    QuicSockAddr peer_sa;
    QuicSockAddr local_sa;
    if (silly_quic_decode_addr(peer, &peer_sa) != 0 ||
        silly_quic_decode_addr(local, &local_sa) != 0) {
        return QUIC_ERR_INVAL;
    }
    ngtcp2_version_cid vc;
    if (ngtcp2_pkt_decode_version_cid(&vc, pkt.data, (size_t)pkt.len, NGTCP2_MAX_CIDLEN) != 0) {
        return QUIC_ERR_INVAL;
    }
    QuicConn *qc = find_conn_by_dcid(eng, vc.dcid, vc.dcidlen);
    if (!qc) {
        return QUIC_RECV_NEW_INITIAL;
    }
    int is_initial = 0;
    if (!qc->handshake_completed) {
        ngtcp2_pkt_hd hd;
        if (ngtcp2_pkt_decode_hd_long(&hd, pkt.data, (size_t)pkt.len) > 0 &&
            hd.type == NGTCP2_PKT_INITIAL) {
            is_initial = 1;
        }
    }
    return read_conn_pkt(eng, qc, pkt, is_initial, &peer_sa, &local_sa);
}

static const ngtcp2_cid *to_cid(QuicConstBytes b, ngtcp2_cid *cid) {
    if (b.data && b.len > 0 && b.len <= NGTCP2_MAX_CIDLEN) {
        memcpy(cid->data, b.data, (size_t)b.len);
        cid->datalen = (size_t)b.len;
        return cid;
    }
    return NULL;
}

int64_t silly_quic_engine_accept_conn(int64_t handle, QuicConstBytes pkt, QuicConstBytes peer,
    QuicConstBytes local, QuicConstBytes cids, QuicI64Slice meta_i64) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || !pkt.data || pkt.len <= 0 || !meta_i64.data || meta_i64.len < 8) {
        return QUIC_ERR_INVAL;
    }
    int64_t retry_verified = meta_i64.data[5];
    int64_t odcid_len = meta_i64.data[6];
    int64_t rscid_len = meta_i64.data[7];
    if (odcid_len < 0 || rscid_len < 0 || odcid_len + rscid_len > cids.len) {
        return QUIC_ERR_INVAL;
    }
    QuicSockAddr peer_sa;
    QuicSockAddr local_sa;
    if (silly_quic_decode_addr(peer, &peer_sa) != 0 ||
        silly_quic_decode_addr(local, &local_sa) != 0) {
        return QUIC_ERR_INVAL;
    }
    ngtcp2_pkt_hd hd;
    if (ngtcp2_accept(&hd, pkt.data, (size_t)pkt.len) != 0) {
        return QUIC_ERR_INVAL;
    }
    QuicConn *qc = alloc_conn(eng);
    if (!qc) {
        return 0;
    }
    QuicConstBytes odcid = { cids.data, odcid_len };
    QuicConstBytes rscid = { cids.data ? cids.data + odcid_len : NULL, rscid_len };
    ngtcp2_cid odcid_cid;
    ngtcp2_cid rscid_cid;
    if (setup_new_conn(eng, qc, &hd, &peer_sa, &local_sa, to_cid(odcid, &odcid_cid),
            to_cid(rscid, &rscid_cid), (int)retry_verified, meta_i64.data) != 0) {
        silly_quic_conn_cleanup(qc);
        return QUIC_ERR_SYS;
    }
    int64_t rv = read_conn_pkt(eng, qc, pkt, 1, &peer_sa, &local_sa);
    if (rv < 0 && qc->in_use) {
        silly_quic_conn_cleanup(qc);
    }
    return rv;
}

int64_t silly_quic_engine_recv(
    int64_t handle, QuicConstBytes pkt, QuicConstBytes peer, QuicConstBytes local) {
    int64_t rv = silly_quic_engine_recv_existing(handle, pkt, peer, local);
    if (rv != QUIC_RECV_NEW_INITIAL) {
        return rv;
    }
    int64_t def[8] = { 3, 1000, 400, 30000, 30000, 0, 0, 0 };
    QuicConstBytes empty = { NULL, 0 };
    QuicI64Slice pol = { def, 8 };
    return silly_quic_engine_accept_conn(handle, pkt, peer, local, empty, pol);
}

int64_t silly_quic_engine_write_pkt(int64_t handle, int64_t conn_id, QuicBytes out_pkt) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || !out_pkt.data || out_pkt.len <= 0) {
        return QUIC_ERR_INVAL;
    }
    QuicConn *qc = silly_quic_find_conn_by_id(eng, conn_id);
    if (!qc || !qc->conn) {
        return 0;
    }
    size_t destlen = silly_quic_amp_clamp(qc, (size_t)out_pkt.len);
    if (destlen == 0) {
        return 0;
    }
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi = { 0 };
    ngtcp2_ssize n = ngtcp2_conn_write_pkt(
        qc->conn, &ps.path, &pi, out_pkt.data, destlen, silly_quic_timestamp());
    if (n <= 0) {
        return 0;
    }
    qc->bytes_sent += (uint64_t)n;
    if (!qc->handshake_completed) {
        ngtcp2_pkt_hd hd;
        if (ngtcp2_pkt_decode_hd_long(&hd, out_pkt.data, (size_t)n) > 0 &&
            hd.type == NGTCP2_PKT_INITIAL) {
            qc->initial_pkts_sent++;
            if (qc->initial_pkts_sent + qc->initial_pkts_recv > qc->max_initial_pkts) {
                silly_quic_conn_cleanup(qc);
                return 0;
            }
        }
    }
    return (int64_t)n;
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
        if (!qc->handshake_completed) {
            ngtcp2_conn_info cinfo;
            ngtcp2_conn_get_conn_info2(qc->conn, &cinfo);
            uint64_t bound = cinfo.smoothed_rtt * qc->rtt_mult;
            if (bound < 100 * NGTCP2_MILLISECONDS) {
                bound = 100 * NGTCP2_MILLISECONDS;
            }
            if (bound > qc->idle_cap_ns) {
                bound = qc->idle_cap_ns;
            }
            ngtcp2_tstamp cand = qc->created_ns + bound;
            if (cand < qc->handshake_deadline_ns) {
                qc->handshake_deadline_ns = cand;
            }
            if (now >= qc->handshake_deadline_ns) {
                silly_quic_push_event(eng, QUIC_EV_CONN_CLOSE, qc->conn_id, -1, 0, NULL, 0);
                silly_quic_conn_cleanup(qc);
                continue;
            }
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
