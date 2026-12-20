#define _POSIX_C_SOURCE 200809L

#include "quic_internal.h"

#include <openssl/err.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

ngtcp2_tstamp silly_quic_timestamp(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ngtcp2_tstamp)ts.tv_sec * NGTCP2_SECONDS + (ngtcp2_tstamp)ts.tv_nsec;
}

void silly_quic_push_event(QuicEngine *eng, int64_t type, int64_t conn_id,
                           int64_t stream_id, uint64_t error_code,
                           const uint8_t *data, size_t len) {
    if (!eng) {
        return;
    }
    if (eng->ev_count >= QUIC_EVENT_RING_CAP) {
        eng->ev_overflow = 1;
        return;
    }
    QuicEvent *ev = &eng->events[eng->ev_tail];
    ev->type = type;
    ev->conn_id = conn_id;
    ev->stream_id = stream_id;
    ev->error_code = error_code;
    if (data && len > 0) {
        size_t copy_len = len > sizeof(ev->data) ? sizeof(ev->data) : len;
        memcpy(ev->data, data, copy_len);
        ev->data_len = (int64_t)copy_len;
    } else {
        ev->data_len = 0;
    }
    eng->ev_tail = (eng->ev_tail + 1) % QUIC_EVENT_RING_CAP;
    eng->ev_count++;
}

static int alpn_select_cb(SSL *ssl, const unsigned char **out,
                          unsigned char *outlen, const unsigned char *in,
                          unsigned int inlen, void *arg) {
    (void)ssl;
    (void)arg;
    static const unsigned char alpn[] = {2, 'h', '3'};
    unsigned char *selected = NULL;
    unsigned char selected_len = 0;
    if (SSL_select_next_proto(&selected, &selected_len, alpn, sizeof(alpn),
                              in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        *out = selected;
        *outlen = selected_len;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

static int handshake_completed_cb(ngtcp2_conn *conn, void *user_data) {
    (void)conn;
    QuicConn *qc = (QuicConn *)user_data;
    if (!qc->handshake_completed) {
        qc->handshake_completed = 1;
        qc->addr_validated = 1;
        if (qc->engine && qc->engine->active_handshakes > 0) {
            qc->engine->active_handshakes--;
        }
        silly_quic_push_event(qc->engine, QUIC_EV_CONN_OPEN, qc->conn_id, -1, 0, NULL, 0);
    }
    return 0;
}

static int recv_crypto_data_cb(ngtcp2_conn *conn,
                               ngtcp2_encryption_level encryption_level,
                               uint64_t offset, const uint8_t *data,
                               size_t datalen, void *user_data) {
    int rv = ngtcp2_crypto_recv_crypto_data_cb(
        conn, encryption_level, offset, data, datalen, user_data);
    if (rv == 0 && encryption_level == NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE) {
        QuicConn *qc = (QuicConn *)user_data;
        if (qc) {
            qc->addr_validated = 1;
        }
    }
    return rv;
}

static int recv_stream_data_cb(ngtcp2_conn *conn, uint32_t flags,
                               int64_t stream_id, uint64_t offset,
                               const uint8_t *data, size_t datalen,
                               void *user_data, void *stream_user_data) {
    (void)conn;
    (void)offset;
    (void)stream_user_data;
    QuicConn *qc = (QuicConn *)user_data;
    size_t off = 0;
    while (off < datalen) {
        if (qc->engine->ev_count >= QUIC_EVENT_RING_CAP) {
            qc->engine->ev_overflow = 1;
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        size_t chunk = datalen - off;
        if (chunk > sizeof(qc->engine->events[0].data)) {
            chunk = sizeof(qc->engine->events[0].data);
        }
        silly_quic_push_event(qc->engine, QUIC_EV_STREAM_DATA, qc->conn_id,
                              stream_id, 0, data + off, chunk);
        off += chunk;
    }
    if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) {
        if (qc->engine->ev_count >= QUIC_EVENT_RING_CAP) {
            qc->engine->ev_overflow = 1;
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        silly_quic_push_event(qc->engine, QUIC_EV_STREAM_FIN, qc->conn_id,
                              stream_id, 0, NULL, 0);
    }
    return 0;
}

static int stream_reset_cb(ngtcp2_conn *conn, int64_t stream_id,
                           uint64_t final_size, uint64_t app_error_code,
                           void *user_data, void *stream_user_data) {
    (void)conn;
    (void)final_size;
    (void)stream_user_data;
    QuicConn *qc = (QuicConn *)user_data;
    silly_quic_push_event(qc->engine, QUIC_EV_STREAM_RESET, qc->conn_id,
                          stream_id, app_error_code, NULL, 0);
    return 0;
}

static int stop_sending_cb(ngtcp2_conn *conn, int64_t stream_id,
                           uint64_t app_error_code, void *user_data,
                           void *stream_user_data) {
    (void)conn;
    (void)stream_user_data;
    QuicConn *qc = (QuicConn *)user_data;
    silly_quic_push_event(qc->engine, QUIC_EV_STOP_SENDING, qc->conn_id,
                          stream_id, app_error_code, NULL, 0);
    return 0;
}

static void rand_cb(uint8_t *dest, size_t destlen,
                    const ngtcp2_rand_ctx *rand_ctx) {
    (void)rand_ctx;
    RAND_bytes(dest, (int)destlen);
}

static int get_new_connection_id_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                                    uint8_t *token, size_t cidlen,
                                    void *user_data) {
    (void)conn;
    (void)user_data;
    if (RAND_bytes(cid->data, (int)cidlen) != 1) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    cid->datalen = cidlen;
    if (RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN) != 1) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

void silly_quic_fill_callbacks(ngtcp2_callbacks *cb) {
    memset(cb, 0, sizeof(*cb));
    cb->recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    cb->recv_crypto_data = recv_crypto_data_cb;
    cb->encrypt = ngtcp2_crypto_encrypt_cb;
    cb->decrypt = ngtcp2_crypto_decrypt_cb;
    cb->hp_mask = ngtcp2_crypto_hp_mask_cb;
    cb->recv_stream_data = recv_stream_data_cb;
    cb->stream_reset = stream_reset_cb;
    cb->stream_stop_sending = stop_sending_cb;
    cb->handshake_completed = handshake_completed_cb;
    cb->rand = rand_cb;
    cb->get_new_connection_id = get_new_connection_id_cb;
    cb->update_key = ngtcp2_crypto_update_key_cb;
    cb->delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cb->delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cb->get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
    cb->version_negotiation = ngtcp2_crypto_version_negotiation_cb;
}

int64_t silly_quic_engine_new(QuicConstBytes cert_path, QuicConstBytes key_path,
                              int64_t max_conns) {
    static int ossl_inited = 0;
    if (!ossl_inited) {
        if (ngtcp2_crypto_ossl_init() != 0) {
            return 0;
        }
        ossl_inited = 1;
    }
    if (!cert_path.data || cert_path.len <= 0 || !key_path.data || key_path.len <= 0) {
        return 0;
    }
    char cert_buf[1024];
    char key_buf[1024];
    if ((size_t)cert_path.len >= sizeof(cert_buf) || (size_t)key_path.len >= sizeof(key_buf)) {
        return 0;
    }
    memcpy(cert_buf, cert_path.data, (size_t)cert_path.len);
    cert_buf[cert_path.len] = '\0';
    memcpy(key_buf, key_path.data, (size_t)key_path.len);
    key_buf[key_path.len] = '\0';

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        return 0;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, NULL);

    if (SSL_CTX_use_certificate_chain_file(ctx, cert_buf) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_buf, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        SSL_CTX_free(ctx);
        return 0;
    }

    QuicEngine *eng = (QuicEngine *)calloc(1, sizeof(QuicEngine));
    if (!eng) {
        SSL_CTX_free(ctx);
        return 0;
    }
    eng->ssl_ctx = ctx;
    eng->max_conns = (max_conns > 0 && max_conns <= QUIC_MAX_CONNS)
                         ? (size_t)max_conns
                         : QUIC_MAX_CONNS;
    eng->next_conn_id = 1;
    eng->initial_max_streams_bidi = 100;
    eng->initial_max_stream_data_bidi_remote = 256 * 1024;
    eng->initial_max_data = 1024 * 1024;
    eng->max_idle_timeout_ns = 30 * NGTCP2_SECONDS;
    eng->ev_overflow = 0;
    return (int64_t)(intptr_t)eng;
}

void silly_quic_engine_free(int64_t handle) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng) {
        return;
    }
    for (size_t i = 0; i < eng->max_conns; i++) {
        silly_quic_conn_cleanup(&eng->conns[i]);
    }
    if (eng->ssl_ctx) {
        SSL_CTX_free(eng->ssl_ctx);
    }
    free(eng);
}

int64_t silly_quic_engine_poll_event(int64_t handle, QuicBytes out_data,
                                     QuicI64Slice out_meta) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng) {
        return 0;
    }
    if (eng->ev_count == 0) {
        if (eng->ev_overflow) {
            eng->ev_overflow = 0;
            if (out_meta.data && out_meta.len >= 4) {
                out_meta.data[0] = -1;
                out_meta.data[1] = -1;
                out_meta.data[2] = 0;
                out_meta.data[3] = 0;
            }
            return QUIC_EV_ERR_OVERFLOW;
        }
        return 0;
    }
    QuicEvent *ev = &eng->events[eng->ev_head];
    int64_t type = ev->type;
    int64_t copy_len = 0;
    if (out_data.data && ev->data_len > 0) {
        copy_len = ev->data_len > out_data.len ? out_data.len : ev->data_len;
        memcpy(out_data.data, ev->data, (size_t)copy_len);
    }
    if (out_meta.data && out_meta.len >= 4) {
        out_meta.data[0] = ev->conn_id;
        out_meta.data[1] = ev->stream_id;
        out_meta.data[2] = copy_len;
        out_meta.data[3] = (int64_t)ev->error_code;
    }
    eng->ev_head = (eng->ev_head + 1) % QUIC_EVENT_RING_CAP;
    eng->ev_count--;
    return type;
}

int64_t silly_quic_engine_conn_count(int64_t handle) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng) {
        return 0;
    }
    int64_t count = 0;
    for (size_t i = 0; i < eng->max_conns; i++) {
        if (eng->conns[i].in_use) {
            count++;
        }
    }
    return count;
}

int64_t silly_quic_engine_handshake_count(int64_t handle) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    return eng ? (int64_t)eng->active_handshakes : 0;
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
    size_t destlen = silly_quic_amp_clamp(qc, (size_t)out_pkt.len);
    if (destlen == 0) {
        return 0;
    }
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi = {0};
    ngtcp2_vec vec = {(uint8_t *)(uintptr_t)data.data,
                      data.data && data.len > 0 ? (size_t)data.len : 0};
    uint32_t flags = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
    ngtcp2_ssize n = ngtcp2_conn_writev_stream(
        qc->conn, &ps.path, &pi, out_pkt.data, destlen, NULL,
        flags, stream_id, &vec, vec.len > 0 ? 1 : 0, silly_quic_timestamp());
    if (n > 0) {
        qc->bytes_sent += (uint64_t)n;
    }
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
