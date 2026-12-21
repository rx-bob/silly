#include "quic_internal.h"
#include <arpa/inet.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <stdlib.h>
#include <string.h>
typedef struct {
    QuicEngine base;
    int verify_peer;
} QuicClientEngine;
static ngtcp2_conn *client_get_conn(ngtcp2_crypto_conn_ref *ref) {
    return ((QuicConn *)ref->user_data)->conn;
}
static void client_rand_cb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *ctx) {
    (void)ctx;
    (void)RAND_bytes(dest, (int)destlen);
}
static int client_get_new_cid_cb(
    ngtcp2_conn *conn, ngtcp2_cid *cid, uint8_t *token, size_t cidlen, void *user_data) {
    (void)conn;
    (void)user_data;
    if (RAND_bytes(cid->data, (int)cidlen) != 1 ||
        RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN) != 1) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    cid->datalen = cidlen;
    return 0;
}
static int client_handshake_completed_cb(ngtcp2_conn *conn, void *user_data) {
    (void)conn;
    QuicConn *qc = (QuicConn *)user_data;
    qc->handshake_completed = 1;
    silly_quic_push_event(qc->engine, QUIC_EV_CONN_OPEN, qc->conn_id, -1, 0, NULL, 0);
    return 0;
}
static int client_recv_stream_data_cb(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
    uint64_t offset, const uint8_t *data, size_t datalen, void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)offset;
    (void)stream_user_data;
    QuicConn *qc = (QuicConn *)user_data;
    if (datalen > 0) {
        silly_quic_push_event(
            qc->engine, QUIC_EV_STREAM_DATA, qc->conn_id, stream_id, 0, data, datalen);
    }
    if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) {
        silly_quic_push_event(
            qc->engine, QUIC_EV_STREAM_FIN, qc->conn_id, stream_id, 0, NULL, 0);
    }
    return 0;
}
static int client_stream_close_cb(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
    uint64_t app_error_code, void *user_data, void *stream_user_data) {
    (void)conn;
    (void)stream_user_data;
    QuicConn *qc = (QuicConn *)user_data;
    if (flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET) {
        silly_quic_push_event(qc->engine, QUIC_EV_STREAM_RESET, qc->conn_id, stream_id,
            app_error_code, NULL, 0);
    }
    return 0;
}
static int client_extend_max_streams_bidi_cb(
    ngtcp2_conn *conn, uint64_t max_streams, void *user_data) {
    (void)conn;
    QuicConn *qc = (QuicConn *)user_data;
    silly_quic_push_event(
        qc->engine, QUIC_EV_MAX_STREAMS_BIDI, qc->conn_id, -1, max_streams, NULL, 0);
    return 0;
}
static void client_fill_callbacks(ngtcp2_callbacks *cb) {
    memset(cb, 0, sizeof(*cb));
    cb->client_initial = ngtcp2_crypto_client_initial_cb;
    cb->recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    cb->encrypt = ngtcp2_crypto_encrypt_cb;
    cb->decrypt = ngtcp2_crypto_decrypt_cb;
    cb->hp_mask = ngtcp2_crypto_hp_mask_cb;
    cb->recv_retry = ngtcp2_crypto_recv_retry_cb;
    cb->update_key = ngtcp2_crypto_update_key_cb;
    cb->delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cb->delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cb->get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
    cb->rand = client_rand_cb;
    cb->get_new_connection_id = client_get_new_cid_cb;
    cb->handshake_completed = client_handshake_completed_cb;
    cb->recv_stream_data = client_recv_stream_data_cb;
    cb->stream_close = client_stream_close_cb;
    cb->extend_max_local_streams_bidi = client_extend_max_streams_bidi_cb;
}
static int64_t quic_client_engine_new(
    int64_t verify_peer, QuicConstBytes ca_file, int64_t max_conns) {
    if (ngtcp2_crypto_ossl_init() != 0) { return QUIC_ERR_SYS; }
    QuicClientEngine *ce = (QuicClientEngine *)calloc(1, sizeof(*ce));
    if (!ce) { return QUIC_ERR_SYS; }
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_alpn_protos(ctx, (const unsigned char *)"\x02h3", 3) != 0) {
        SSL_CTX_free(ctx);
        free(ce);
        return QUIC_ERR_SYS;
    }
    if (verify_peer != 0) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        if (ca_file.data && ca_file.len > 0 && ca_file.len < 4096) {
            char path[4096];
            memcpy(path, ca_file.data, (size_t)ca_file.len);
            path[ca_file.len] = '\0';
            if (SSL_CTX_load_verify_locations(ctx, path, NULL) != 1) {
                SSL_CTX_free(ctx);
                free(ce);
                return QUIC_ERR_SYS;
            }
        } else {
            (void)SSL_CTX_set_default_verify_paths(ctx);
        }
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }
    ce->verify_peer = verify_peer != 0 ? 1 : 0;
    ce->base.ssl_ctx = ctx;
    ce->base.max_conns = (max_conns > 0 && max_conns <= QUIC_MAX_CONNS) ? (size_t)max_conns : QUIC_MAX_CONNS;
    ce->base.next_conn_id = 1;
    return (int64_t)(intptr_t)ce;
}
static void quic_client_engine_free(int64_t handle) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    if (!ce) {
        return;
    }
    for (size_t i = 0; i < QUIC_MAX_CONNS; i++) {
        if (ce->base.conns[i].in_use) {
            silly_quic_conn_cleanup(&ce->base.conns[i]);
        }
    }
    SSL_CTX_free(ce->base.ssl_ctx);
    free(ce);
}
static int client_setup_ssl(QuicClientEngine *ce, QuicConn *qc, const char *host) {
    qc->ssl = SSL_new(ce->base.ssl_ctx);
    if (!qc->ssl || ngtcp2_crypto_ossl_ctx_new(&qc->ossl_ctx, qc->ssl) != 0) { return QUIC_ERR_SYS; }
    ngtcp2_crypto_ossl_configure_client_session(qc->ssl);
    SSL_set_connect_state(qc->ssl);
    qc->conn_ref.get_conn = client_get_conn;
    qc->conn_ref.user_data = qc;
    SSL_set_app_data(qc->ssl, &qc->conn_ref);
    if (host[0] != '\0') {
        (void)SSL_set_tlsext_host_name(qc->ssl, host);
        if (ce->verify_peer) {
            struct in_addr in4;
            struct in6_addr in6;
            int ok = (inet_pton(AF_INET, host, &in4) == 1 || inet_pton(AF_INET6, host, &in6) == 1)
                ? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(qc->ssl), host)
                : SSL_set1_host(qc->ssl, host);
            if (ok != 1) { return QUIC_ERR_INVAL; }
        }
    }
    return QUIC_OK;
}
static int64_t quic_client_conn_open(int64_t handle, QuicConstBytes sni_host,
    QuicConstBytes peer20, QuicConstBytes local20, QuicI64Slice meta_i64) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    if (!ce) { return QUIC_ERR_INVAL; }
    QuicConn *qc = NULL;
    for (size_t i = 0; i < ce->base.max_conns; i++) {
        if (!ce->base.conns[i].in_use) {
            qc = &ce->base.conns[i];
            break;
        }
    }
    if (!qc) { return QUIC_ERR_SYS; }
    memset(qc, 0, sizeof(*qc));
    if (silly_quic_decode_addr(peer20, &qc->peer_addr) != QUIC_OK ||
        silly_quic_decode_addr(local20, &qc->local_addr) != QUIC_OK) {
        return QUIC_ERR_INVAL;
    }
    char host[256];
    size_t hlen = (sni_host.data && sni_host.len > 0 && sni_host.len < 255) ? (size_t)sni_host.len : 0;
    memcpy(host, sni_host.data, hlen);
    host[hlen] = '\0';
    qc->in_use = 1;
    qc->engine = &ce->base;
    qc->conn_id = ce->base.next_conn_id++;
    qc->resumed = (meta_i64.data && meta_i64.len >= 1 && meta_i64.data[0] != 0) ? 1 : 0;
    if (client_setup_ssl(ce, qc, host) != QUIC_OK) {
        silly_quic_conn_cleanup(qc);
        return QUIC_ERR_SYS;
    }
    ngtcp2_cid dcid, scid;
    dcid.datalen = 16;
    scid.datalen = 16;
    (void)RAND_bytes(dcid.data, 16);
    (void)RAND_bytes(scid.data, 16);
    ngtcp2_callbacks cb;
    client_fill_callbacks(&cb);
    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = silly_quic_timestamp();
    settings.handshake_timeout = 500 * NGTCP2_MILLISECONDS;
    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_streams_bidi = 64;
    params.initial_max_streams_uni = 64;
    params.initial_max_stream_data_bidi_local = 262144;
    params.initial_max_stream_data_bidi_remote = 262144;
    params.initial_max_stream_data_uni = 262144;
    params.initial_max_data = 1048576;
    params.max_idle_timeout = 30 * NGTCP2_SECONDS;
    ngtcp2_path path = {
        { (struct sockaddr *)&qc->local_addr.ss, qc->local_addr.len },
        { (struct sockaddr *)&qc->peer_addr.ss, qc->peer_addr.len },
        NULL,
    };
    if (ngtcp2_conn_client_new(&qc->conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1, &cb,
            &settings, &params, NULL, qc) != 0) {
        silly_quic_conn_cleanup(qc);
        return QUIC_ERR_SYS;
    }
    ngtcp2_conn_set_tls_native_handle(qc->conn, qc->ossl_ctx);
    return qc->conn_id;
}
static int64_t quic_client_conn_recv(int64_t handle, int64_t conn_id, QuicConstBytes pkt,
    QuicConstBytes peer20, QuicConstBytes local20, int64_t ecn, int64_t ecn_enabled) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    QuicConn *qc = ce ? silly_quic_find_conn_by_id(&ce->base, conn_id) : NULL;
    if (!qc || !pkt.data || pkt.len <= 0) { return QUIC_ERR_INVAL; }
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
    if (rv != 0) { return (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING) ? QUIC_ERR_SYS : rv; }
    return QUIC_OK;
}
static int64_t quic_client_conn_write_pkt(
    int64_t handle, int64_t conn_id, QuicBytes out_pkt, QuicI64Slice out_meta) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    QuicConn *qc = ce ? silly_quic_find_conn_by_id(&ce->base, conn_id) : NULL;
    if (!qc || !out_pkt.data || out_pkt.len <= 0) { return QUIC_ERR_INVAL; }
    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    ngtcp2_ssize n = ngtcp2_conn_write_pkt(
        qc->conn, NULL, &pi, out_pkt.data, (size_t)out_pkt.len, silly_quic_timestamp());
    if (n < 0) { return (n == NGTCP2_ERR_WRITE_MORE) ? 0 : (int64_t)n; }
    if (out_meta.data && out_meta.len >= 1) {
        out_meta.data[0] = qc->resumed ? (int64_t)pi.ecn : NGTCP2_ECN_NOT_ECT;
    }
    return (int64_t)n;
}
static int64_t quic_client_open_bidi_stream(int64_t handle, int64_t conn_id) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    QuicConn *qc = ce ? silly_quic_find_conn_by_id(&ce->base, conn_id) : NULL;
    if (!qc) { return QUIC_ERR_INVAL; }
    int64_t sid = -1;
    int rv = ngtcp2_conn_open_bidi_stream(qc->conn, &sid, NULL);
    return rv == 0 ? sid : (int64_t)rv;
}
static int64_t quic_client_open_uni_stream(int64_t handle, int64_t conn_id) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    QuicConn *qc = ce ? silly_quic_find_conn_by_id(&ce->base, conn_id) : NULL;
    if (!qc) { return QUIC_ERR_INVAL; }
    int64_t sid = -1;
    int rv = ngtcp2_conn_open_uni_stream(qc->conn, &sid, NULL);
    return rv == 0 ? sid : (int64_t)rv;
}
static int64_t quic_client_write_stream(int64_t handle, int64_t conn_id, int64_t stream_id,
    QuicConstBytes data, int64_t fin, QuicBytes out_pkt, QuicI64Slice out_meta) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    QuicConn *qc = ce ? silly_quic_find_conn_by_id(&ce->base, conn_id) : NULL;
    if (!qc || !out_pkt.data || out_pkt.len <= 0) { return QUIC_ERR_INVAL; }
    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    ngtcp2_vec datav = { .base = (uint8_t *)data.data, .len = (size_t)data.len };
    ngtcp2_ssize ndatalen = 0;
    uint32_t flags = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : NGTCP2_WRITE_STREAM_FLAG_NONE;
    ngtcp2_ssize n = ngtcp2_conn_writev_stream(qc->conn, NULL, &pi, out_pkt.data,
        (size_t)out_pkt.len, &ndatalen, flags, stream_id, &datav, data.len > 0 ? 1 : 0,
        silly_quic_timestamp());
    if (n < 0) { return (int64_t)n; }
    if (out_meta.data && out_meta.len >= 1) {
        out_meta.data[0] = qc->resumed ? (int64_t)pi.ecn : NGTCP2_ECN_NOT_ECT;
    }
    if (out_meta.data && out_meta.len >= 2) {
        out_meta.data[1] = (int64_t)ndatalen;
    }
    return (int64_t)n;
}
static int64_t quic_client_shutdown_stream(
    int64_t handle, int64_t conn_id, int64_t stream_id, int64_t app_err) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    QuicConn *qc = ce ? silly_quic_find_conn_by_id(&ce->base, conn_id) : NULL;
    if (!qc) { return QUIC_ERR_INVAL; }
    return (int64_t)ngtcp2_conn_shutdown_stream(qc->conn, 0, stream_id, (uint64_t)app_err);
}
static int64_t quic_client_close_conn(
    int64_t handle, int64_t conn_id, int64_t app_err, QuicBytes out_pkt) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    QuicConn *qc = ce ? silly_quic_find_conn_by_id(&ce->base, conn_id) : NULL;
    if (!qc || !out_pkt.data || out_pkt.len <= 0) { return QUIC_ERR_INVAL; }
    ngtcp2_ccerr ccerr;
    ngtcp2_ccerr_set_application_error(&ccerr, (uint64_t)app_err, NULL, 0);
    ngtcp2_ssize n = ngtcp2_conn_write_connection_close(
        qc->conn, NULL, NULL, out_pkt.data, (size_t)out_pkt.len, &ccerr, silly_quic_timestamp());
    silly_quic_conn_cleanup(qc);
    return (int64_t)n;
}
static int64_t quic_client_handle_expiry(int64_t handle) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    if (!ce) { return QUIC_ERR_INVAL; }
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
static int64_t quic_client_poll_event(int64_t handle, QuicI64Slice meta_i64, QuicBytes out_data) {
    QuicClientEngine *ce = (QuicClientEngine *)(intptr_t)handle;
    if (!ce || !meta_i64.data || meta_i64.len < 4) { return QUIC_ERR_INVAL; }
    if (ce->base.ev_count == 0) { return 0; }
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
static const SillyQuicClientOps SILLY_QUIC_CLIENT_OPS = {
    .version = SILLY_QUIC_CLIENT_OPS_VERSION,
    .engine_new = quic_client_engine_new,
    .engine_free = quic_client_engine_free,
    .conn_open = quic_client_conn_open,
    .conn_recv = quic_client_conn_recv,
    .conn_write_pkt = quic_client_conn_write_pkt,
    .open_bidi_stream = quic_client_open_bidi_stream,
    .open_uni_stream = quic_client_open_uni_stream,
    .write_stream = quic_client_write_stream,
    .shutdown_stream = quic_client_shutdown_stream,
    .close_conn = quic_client_close_conn,
    .handle_expiry = quic_client_handle_expiry,
    .poll_event = quic_client_poll_event,
    .udp_open_client = silly_quic_udp_open_client,
    .udp_recv_ecn = silly_quic_udp_recv_ecn,
    .udp_send_ecn = silly_quic_udp_send_ecn,
    .udp_close = silly_quic_udp_close,
};
int64_t silly_quic_client_dispatch(void) {
    return (int64_t)(intptr_t)&SILLY_QUIC_CLIENT_OPS;
}
