#include "fixture.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <openssl/rand.h>
#include <poll.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

ngtcp2_tstamp now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ngtcp2_tstamp)ts.tv_sec * NGTCP2_SECONDS + (ngtcp2_tstamp)ts.tv_nsec;
}

static void rand_cb(uint8_t *dest, size_t len, const ngtcp2_rand_ctx *ctx) {
    (void)ctx;
    RAND_bytes(dest, (int)len);
}

static int get_new_cid_cb(ngtcp2_conn *c, ngtcp2_cid *cid, uint8_t *tok, size_t len, void *ud) {
    (void)c;
    (void)ud;
    RAND_bytes(cid->data, (int)len);
    cid->datalen = len;
    RAND_bytes(tok, NGTCP2_STATELESS_RESET_TOKENLEN);
    return 0;
}

h3_stream_res_t *find_stream(h3_cli_t *c, int64_t id) {
    for (size_t i = 0; i < c->nstreams; i++) {
        if (c->streams[i].id == id) {
            return &c->streams[i];
        }
    }
    if (c->nstreams >= MAX_STREAMS) {
        return NULL;
    }
    h3_stream_res_t *s = &c->streams[c->nstreams++];
    memset(s, 0, sizeof(*s));
    s->id = id;
    return s;
}

static int recv_stream_data_cb(ngtcp2_conn *nc, uint32_t flags, int64_t sid, uint64_t off,
    const uint8_t *data, size_t len, void *ud, void *sud) {
    (void)nc;
    (void)off;
    (void)sud;
    h3_cli_t *c = ud;
    if (!c->h3) {
        return 0;
    }
    nghttp3_ssize n =
        nghttp3_conn_read_stream(c->h3, sid, data, len, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0);
    if (n < 0) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    ngtcp2_conn_extend_max_stream_offset(c->conn, sid, (uint64_t)n);
    ngtcp2_conn_extend_max_offset(c->conn, (uint64_t)n);
    return 0;
}

static int acked_stream_cb(
    ngtcp2_conn *nc, int64_t sid, uint64_t off, uint64_t len, void *ud, void *sud) {
    (void)nc;
    (void)off;
    (void)sud;
    h3_cli_t *c = ud;
    if (c->h3 && nghttp3_conn_add_ack_offset(c->h3, sid, len) != 0) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static int h3_recv_header_cb(nghttp3_conn *h3, int64_t sid, int32_t tok, nghttp3_rcbuf *name,
    nghttp3_rcbuf *val, uint8_t flags, void *ud, void *sud) {
    (void)h3;
    (void)tok;
    (void)flags;
    (void)sud;
    nghttp3_vec nv = nghttp3_rcbuf_get_buf(name), vv = nghttp3_rcbuf_get_buf(val);
    if (nv.len == 7 && memcmp(nv.base, ":status", 7) == 0) {
        h3_stream_res_t *s = find_stream(ud, sid);
        if (s) {
            s->status = atoi((const char *)vv.base);
        }
    }
    return 0;
}

static int h3_recv_data_cb(
    nghttp3_conn *h3, int64_t sid, const uint8_t *data, size_t len, void *ud, void *sud) {
    (void)h3;
    (void)data;
    (void)sud;
    h3_stream_res_t *s = find_stream(ud, sid);
    if (s) {
        s->body_len += len;
    }
    return 0;
}

static int on_stream_reset(
    ngtcp2_conn *conn, int64_t sid, uint64_t final_size, uint64_t app_err, void *ud, void *sud) {
    (void)conn;
    (void)final_size;
    (void)sud;
    h3_cli_t *c = (h3_cli_t *)ud;
    c->reset_sid = sid;
    c->reset_err = app_err;
    h3_stream_res_t *s = find_stream(ud, sid);
    if (s) {
        s->done = 1;
        s->app_err = app_err;
    }
    return 0;
}

static int on_stream_stop_sending(
    ngtcp2_conn *conn, int64_t sid, uint64_t app_err, void *ud, void *sud) {
    (void)conn;
    (void)sud;
    h3_cli_t *c = (h3_cli_t *)ud;
    c->reset_sid = sid;
    c->reset_err = app_err;
    h3_stream_res_t *s = find_stream(ud, sid);
    if (s) {
        s->done = 1;
        s->app_err = app_err;
    }
    return 0;
}

static int h3_stream_close_cb(nghttp3_conn *h3, int64_t sid, uint64_t err, void *ud, void *sud) {
    (void)h3;
    (void)sud;
    h3_stream_res_t *s = find_stream(ud, sid);
    if (s) {
        s->done = 1;
        s->app_err = err;
    }
    return 0;
}

static int h3_shutdown_cb(nghttp3_conn *h3, int64_t id, void *ud) {
    (void)h3;
    (void)id;
    ((h3_cli_t *)ud)->got_goaway = 1;
    return 0;
}

static nghttp3_ssize post_read_cb(nghttp3_conn *h3, int64_t sid, nghttp3_vec *vec, size_t veccnt,
    uint32_t *pflags, void *ud, void *sud) {
    (void)h3;
    (void)sid;
    (void)sud;
    h3_cli_t *c = ud;
    if (veccnt == 0) {
        return 0;
    }
    size_t rem = c->post_len - c->post_off;
    *pflags = NGHTTP3_DATA_FLAG_EOF;
    if (rem == 0) {
        return 0;
    }
    vec[0].base = (uint8_t *)(c->post_body + c->post_off);
    vec[0].len = rem;
    c->post_off += rem;
    return 1;
}

static ngtcp2_conn *get_conn_cb(ngtcp2_crypto_conn_ref *ref) {
    return ((h3_cli_t *)ref->user_data)->conn;
}

static int init_tls(h3_cli_t *c, const char *host) {
    c->ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!c->ssl_ctx) {
        return -1;
    }
    c->ssl = SSL_new(c->ssl_ctx);
    if (!c->ssl || ngtcp2_crypto_ossl_configure_client_session(c->ssl) != 0) {
        return -1;
    }
    static const uint8_t alpn[] = { 2, 'h', '3' };
    SSL_set_alpn_protos(c->ssl, alpn, sizeof(alpn));
    SSL_set_tlsext_host_name(c->ssl, host);
    SSL_set_connect_state(c->ssl);
    if (ngtcp2_crypto_ossl_ctx_new(&c->ossl, c->ssl) != 0) {
        return -1;
    }
    c->conn_ref.get_conn = get_conn_cb;
    c->conn_ref.user_data = c;
    SSL_set_app_data(c->ssl, &c->conn_ref);
    return 0;
}

int cli_connect(h3_cli_t *c, const char *host, const char *port) {
    memset(c, 0, sizeof(*c));
    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_DGRAM }, *res = NULL;
    if (getaddrinfo(host, port, &hints, &res) != 0) {
        return -1;
    }
    c->fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    memcpy(&c->remote, res->ai_addr, res->ai_addrlen);
    c->remote_len = res->ai_addrlen;
    freeaddrinfo(res);
    if (c->fd < 0 || connect(c->fd, (struct sockaddr *)&c->remote, c->remote_len) < 0) {
        return -1;
    }
    c->local_len = sizeof(c->local);
    getsockname(c->fd, (struct sockaddr *)&c->local, &c->local_len);
    if (init_tls(c, host) != 0) {
        return -1;
    }
    ngtcp2_callbacks cb = {
        .client_initial = ngtcp2_crypto_client_initial_cb,
        .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
        .encrypt = ngtcp2_crypto_encrypt_cb,
        .decrypt = ngtcp2_crypto_decrypt_cb,
        .hp_mask = ngtcp2_crypto_hp_mask_cb,
        .recv_stream_data = recv_stream_data_cb,
        .acked_stream_data_offset = acked_stream_cb,
        .get_new_connection_id = get_new_cid_cb,
        .update_key = ngtcp2_crypto_update_key_cb,
        .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
        .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
        .get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb,
        .recv_retry = ngtcp2_crypto_recv_retry_cb,
        .rand = rand_cb,
        .stream_reset = on_stream_reset,
        .stream_stop_sending = on_stream_stop_sending,
    };
    ngtcp2_settings set;
    ngtcp2_settings_default(&set);
    set.initial_ts = now_ns();
    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_streams_bidi = 16;
    params.initial_max_streams_uni = 16;
    params.initial_max_data = 65536;
    params.initial_max_stream_data_uni = 32768;
    params.initial_max_stream_data_bidi_local = 32768;
    params.initial_max_stream_data_bidi_remote = 32768;
    ngtcp2_cid dcid, scid;
    dcid.datalen = 8;
    RAND_bytes(dcid.data, 8);
    scid.datalen = 8;
    RAND_bytes(scid.data, 8);
    ngtcp2_path path = { { (struct sockaddr *)&c->local, c->local_len },
        { (struct sockaddr *)&c->remote, c->remote_len }, NULL };
    if (ngtcp2_conn_client_new(
            &c->conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1, &cb, &set, &params, NULL, c) != 0) {
        return -1;
    }
    ngtcp2_conn_set_tls_native_handle(c->conn, c->ossl);
    return 0;
}

int setup_h3(h3_cli_t *c) {
    nghttp3_callbacks hcb = {
        .recv_header = h3_recv_header_cb,
        .recv_data = h3_recv_data_cb,
        .stream_close = h3_stream_close_cb,
        .shutdown = h3_shutdown_cb,
    };
    nghttp3_settings hset;
    nghttp3_settings_default(&hset);
    if (nghttp3_conn_client_new(&c->h3, &hcb, &hset, NULL, c) != 0) {
        return -1;
    }
    int64_t ctrl, qenc, qdec;
    if (ngtcp2_conn_open_uni_stream(c->conn, &ctrl, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(c->conn, &qenc, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(c->conn, &qdec, NULL) != 0 ||
        nghttp3_conn_bind_control_stream(c->h3, ctrl) != 0 ||
        nghttp3_conn_bind_qpack_streams(c->h3, qenc, qdec) != 0) {
        return -1;
    }
    return 0;
}

static int flush_write(h3_cli_t *c) {
    uint8_t buf[1452];
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi;
    for (;;) {
        ngtcp2_ssize n = -1;
        if (c->h3) {
            nghttp3_vec vec[8];
            int64_t sid = -1;
            int fin = 0;
            nghttp3_ssize sv = nghttp3_conn_writev_stream(c->h3, &sid, &fin, vec, 8);
            if (sv < 0) {
                return -1;
            }
            if (sid >= 0) {
                uint32_t fl = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
                ngtcp2_ssize datalen = 0;
                n = ngtcp2_conn_writev_stream(c->conn, &ps.path, &pi, buf, sizeof(buf), &datalen,
                    fl, sid, (const ngtcp2_vec *)vec, (size_t)sv, now_ns());
                if (datalen > 0 &&
                    nghttp3_conn_add_write_offset(c->h3, sid, (size_t)datalen) != 0) {
                    return -1;
                }
                if (n == 0 && datalen < 0) {
                    nghttp3_conn_block_stream(c->h3, sid);
                }
            }
        }
        if (n < 0) {
            n = ngtcp2_conn_write_pkt(c->conn, &ps.path, &pi, buf, sizeof(buf), now_ns());
        }
        if (n == NGTCP2_ERR_WRITE_MORE) {
            continue;
        }
        if (n < 0) {
            return (n == NGTCP2_ERR_CLOSING || n == NGTCP2_ERR_DRAINING) ? 0 : -1;
        }
        if (n == 0) {
            break;
        }
        send(c->fd, buf, (size_t)n, 0);
    }
    return 0;
}

int step_io(h3_cli_t *c, int timeout_ms) {
    if (flush_write(c) != 0) {
        return -1;
    }
    struct pollfd pfd = { .fd = c->fd, .events = POLLIN };
    int r = poll(&pfd, 1, timeout_ms);
    if (r < 0) {
        return -1;
    }
    if (r == 0) {
        ngtcp2_conn_handle_expiry(c->conn, now_ns());
        return 0;
    }
    uint8_t buf[4096];
    for (;;) {
        ssize_t n = recv(c->fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            return -1;
        }
        ngtcp2_path path = { { (struct sockaddr *)&c->local, c->local_len },
            { (struct sockaddr *)&c->remote, c->remote_len }, NULL };
        ngtcp2_pkt_info pi = { 0 };
        int rv = ngtcp2_conn_read_pkt(c->conn, &path, &pi, buf, (size_t)n, now_ns());
        if (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING) {
            c->closed = 1;
            c->app_err = ngtcp2_conn_get_ccerr(c->conn)->error_code;
            return 0;
        }
        if (rv != 0) {
            return -1;
        }
    }
    return 0;
}

int wait_handshake(h3_cli_t *c) {
    for (int i = 0; i < 100 && !c->closed; i++) {
        if (ngtcp2_conn_get_handshake_completed(c->conn)) {
            flush_write(c);
            return 0;
        }
        if (step_io(c, 50) != 0) {
            return -1;
        }
    }
    return -1;
}

int send_raw_stream(h3_cli_t *c, int64_t sid, const uint8_t *data, size_t len, int fin) {
    uint8_t buf[1452];
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi;
    ngtcp2_vec v = { .base = (uint8_t *)data, .len = len };
    uint32_t fl = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
    for (int i = 0; i < 40 && !c->closed; i++) {
        ngtcp2_ssize dl = 0;
        ngtcp2_ssize n = ngtcp2_conn_writev_stream(
            c->conn, &ps.path, &pi, buf, sizeof(buf), &dl, fl, sid, &v, 1, now_ns());
        if (dl > 0) {
            v.base += dl;
            v.len -= (size_t)dl;
        }
        if (n == NGTCP2_ERR_WRITE_MORE) {
            continue;
        }
        if (n < 0) {
            return -1;
        }
        if (n > 0) {
            send(c->fd, buf, (size_t)n, 0);
            if (v.len == 0) {
                return 0;
            }
            continue;
        }
        if (step_io(c, 10) != 0) {
            return -1;
        }
    }
    return -1;
}

void cli_free(h3_cli_t *c) {
    if (c->conn && !c->closed && c->fd >= 0) {
        uint8_t buf[1280];
        ngtcp2_path_storage ps;
        ngtcp2_ccerr ccerr;
        ngtcp2_path_storage_zero(&ps);
        ngtcp2_ccerr_default(&ccerr);
        ngtcp2_ssize n = ngtcp2_conn_write_connection_close(
            c->conn, &ps.path, NULL, buf, sizeof(buf), &ccerr, now_ns());
        if (n > 0) {
            send(c->fd, buf, (size_t)n, 0);
        }
    }
    if (c->h3) {
        nghttp3_conn_del(c->h3);
    }
    if (c->conn) {
        ngtcp2_conn_del(c->conn);
    }
    if (c->ossl) {
        ngtcp2_crypto_ossl_ctx_del(c->ossl);
    }
    if (c->ssl) {
        SSL_free(c->ssl);
    }
    if (c->ssl_ctx) {
        SSL_CTX_free(c->ssl_ctx);
    }
    if (c->fd >= 0) {
        close(c->fd);
    }
}

int submit_req(
    h3_cli_t *c, const char *method, const char *path, const char *body, int64_t *out_sid) {
    int64_t sid = -1;
    if (ngtcp2_conn_open_bidi_stream(c->conn, &sid, NULL) != 0) {
        return -1;
    }
    nghttp3_nv nva[] = {
        { (uint8_t *)":method", (uint8_t *)method, 7, strlen(method), NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":scheme", (uint8_t *)"https", 7, 5, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":path", (uint8_t *)path, 5, strlen(path), NGHTTP3_NV_FLAG_NONE },
    };
    nghttp3_data_reader dr = { .read_data = post_read_cb };
    nghttp3_data_reader *pdr = NULL;
    if (body) {
        c->post_body = body;
        c->post_len = strlen(body);
        c->post_off = 0;
        pdr = &dr;
    }
    if (nghttp3_conn_submit_request(c->h3, sid, nva, 4, pdr, NULL) != 0) {
        return -1;
    }
    *out_sid = sid;
    return 0;
}
