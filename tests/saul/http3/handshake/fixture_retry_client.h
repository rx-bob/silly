#ifndef SILLY_FIXTURE_RETRY_CLIENT_H
#define SILLY_FIXTURE_RETRY_CLIENT_H

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    ngtcp2_conn *conn;
    ngtcp2_crypto_conn_ref conn_ref;
    ngtcp2_crypto_ossl_ctx *ossl;
    SSL_CTX *ssl_ctx;
    SSL *ssl;
    nghttp3_conn *h3;
    int fd;
    struct sockaddr_storage local;
    struct sockaddr_storage remote;
    socklen_t local_len;
    socklen_t remote_len;
    int got_retry;
    int status;
    int done;
} RetryClient;

static ngtcp2_tstamp now_ns(void) {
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

static int recv_retry_cb(ngtcp2_conn *nc, const ngtcp2_pkt_hd *hd, void *ud) {
    ((RetryClient *)ud)->got_retry = 1;
    return ngtcp2_crypto_recv_retry_cb(nc, hd, ud);
}

static int recv_stream_cb(ngtcp2_conn *nc, uint32_t flags, int64_t sid, uint64_t off,
                          const uint8_t *data, size_t len, void *ud, void *sud) {
    (void)nc;
    (void)off;
    (void)sud;
    RetryClient *c = ud;
    if (!c->h3) {
        return 0;
    }
    nghttp3_ssize n = nghttp3_conn_read_stream(c->h3, sid, data, len,
                                               (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0);
    if (n < 0) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    ngtcp2_conn_extend_max_stream_offset(c->conn, sid, (uint64_t)n);
    ngtcp2_conn_extend_max_offset(c->conn, (uint64_t)n);
    return 0;
}

static int h3_header_cb(nghttp3_conn *h3, int64_t sid, int32_t tok, nghttp3_rcbuf *name,
                        nghttp3_rcbuf *val, uint8_t flags, void *ud, void *sud) {
    (void)h3;
    (void)sid;
    (void)tok;
    (void)flags;
    (void)sud;
    nghttp3_vec nv = nghttp3_rcbuf_get_buf(name);
    nghttp3_vec vv = nghttp3_rcbuf_get_buf(val);
    if (nv.len == 7 && memcmp(nv.base, ":status", 7) == 0) {
        ((RetryClient *)ud)->status = atoi((const char *)vv.base);
    }
    return 0;
}

static int h3_close_cb(nghttp3_conn *h3, int64_t sid, uint64_t err, void *ud, void *sud) {
    (void)h3;
    (void)sid;
    (void)err;
    (void)sud;
    ((RetryClient *)ud)->done = 1;
    return 0;
}

static ngtcp2_conn *get_conn_cb(ngtcp2_crypto_conn_ref *ref) {
    return ((RetryClient *)ref->user_data)->conn;
}

static int open_udp(const char *host, const char *port, RetryClient *c) {
    struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_DGRAM};
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port, &hints, &res) != 0) {
        return -1;
    }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0 || connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        if (fd >= 0) {
            close(fd);
        }
        freeaddrinfo(res);
        return -1;
    }
    memcpy(&c->remote, res->ai_addr, res->ai_addrlen);
    c->remote_len = res->ai_addrlen;
    c->local_len = sizeof(c->local);
    getsockname(fd, (struct sockaddr *)&c->local, &c->local_len);
    freeaddrinfo(res);
    c->fd = fd;
    return 0;
}

static int cli_init(RetryClient *c, const char *host, const char *port) {
    memset(c, 0, sizeof(*c));
    c->fd = -1;
    if (open_udp(host, port, c) != 0) {
        return -1;
    }
    c->ssl_ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(c->ssl_ctx, SSL_VERIFY_NONE, NULL);
    c->ssl = SSL_new(c->ssl_ctx);
    ngtcp2_crypto_ossl_configure_client_session(c->ssl);
    static const uint8_t alpn[] = {2, 'h', '3'};
    SSL_set_alpn_protos(c->ssl, alpn, sizeof(alpn));
    SSL_set_tlsext_host_name(c->ssl, "localhost");
    SSL_set_connect_state(c->ssl);
    ngtcp2_crypto_ossl_ctx_new(&c->ossl, c->ssl);
    c->conn_ref = (ngtcp2_crypto_conn_ref){get_conn_cb, c};
    SSL_set_app_data(c->ssl, &c->conn_ref);

    ngtcp2_callbacks cb = {
        .client_initial = ngtcp2_crypto_client_initial_cb,
        .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
        .encrypt = ngtcp2_crypto_encrypt_cb,
        .decrypt = ngtcp2_crypto_decrypt_cb,
        .hp_mask = ngtcp2_crypto_hp_mask_cb,
        .recv_stream_data = recv_stream_cb,
        .recv_retry = recv_retry_cb,
        .rand = rand_cb,
        .get_new_connection_id = get_new_cid_cb,
        .update_key = ngtcp2_crypto_update_key_cb,
        .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
        .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
        .get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb,
        .version_negotiation = ngtcp2_crypto_version_negotiation_cb,
    };
    ngtcp2_cid dcid;
    ngtcp2_cid scid;
    RAND_bytes(dcid.data, 8);
    dcid.datalen = 8;
    RAND_bytes(scid.data, 8);
    scid.datalen = 8;
    ngtcp2_settings st;
    ngtcp2_settings_default(&st);
    st.initial_ts = now_ns();
    ngtcp2_transport_params tp;
    ngtcp2_transport_params_default(&tp);
    tp.initial_max_streams_bidi = 8;
    tp.initial_max_streams_uni = 8;
    tp.initial_max_data = 1 << 20;
    tp.initial_max_stream_data_bidi_local = 1 << 18;
    tp.initial_max_stream_data_uni = 1 << 18;
    ngtcp2_path path = {{(struct sockaddr *)&c->local, c->local_len},
                        {(struct sockaddr *)&c->remote, c->remote_len},
                        NULL};
    if (ngtcp2_conn_client_new(&c->conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1, &cb, &st, &tp,
                               NULL, c) != 0) {
        return -1;
    }
    ngtcp2_conn_set_tls_native_handle(c->conn, c->ossl);
    return 0;
}

static void cli_free(RetryClient *c) {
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

static int step_io(RetryClient *c, int timeout_ms, int send_pkts) {
    uint8_t buf[4096];
    ngtcp2_path path = {{(struct sockaddr *)&c->local, c->local_len},
                        {(struct sockaddr *)&c->remote, c->remote_len},
                        NULL};
    if (send_pkts) {
        ngtcp2_path_storage ps;
        ngtcp2_path_storage_zero(&ps);
        for (;;) {
            ngtcp2_pkt_info pi;
            ngtcp2_ssize n = ngtcp2_conn_write_pkt(c->conn, &ps.path, &pi, buf, 1452, now_ns());
            if (n == NGTCP2_ERR_WRITE_MORE) {
                continue;
            }
            if (n <= 0) {
                break;
            }
            send(c->fd, buf, (size_t)n, 0);
        }
    }
    struct pollfd pfd = {.fd = c->fd, .events = POLLIN};
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr == 0) {
        ngtcp2_conn_handle_expiry(c->conn, now_ns());
        return 0;
    }
    if (pr > 0 && (pfd.revents & POLLIN)) {
        for (;;) {
            ssize_t r = recv(c->fd, buf, sizeof(buf), MSG_DONTWAIT);
            if (r <= 0) {
                break;
            }
            ngtcp2_pkt_info pi = {0};
            if (ngtcp2_conn_read_pkt(c->conn, &path, &pi, buf, (size_t)r, now_ns()) != 0) {
                return -1;
            }
        }
    }
    return 0;
}

static void flush_h3_streams(RetryClient *c, ngtcp2_path *path) {
    uint8_t buf[4096];
    for (;;) {
        nghttp3_vec vec[8];
        int64_t wsid = -1;
        int fin = 0;
        nghttp3_ssize n = nghttp3_conn_writev_stream(c->h3, &wsid, &fin, vec, 8);
        if (n <= 0 && wsid < 0) {
            break;
        }
        ngtcp2_ssize datalen = 0;
        uint32_t flags = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : NGTCP2_WRITE_STREAM_FLAG_NONE;
        ngtcp2_ssize w = ngtcp2_conn_writev_stream(c->conn, path, NULL, buf, sizeof(buf), &datalen,
                                                   flags, wsid, (const ngtcp2_vec *)vec,
                                                   (size_t)n, now_ns());
        if (datalen > 0) {
            nghttp3_conn_add_write_offset(c->h3, wsid, (size_t)datalen);
        }
        if (w > 0) {
            send(c->fd, buf, (size_t)w, 0);
        }
        if (w == NGTCP2_ERR_WRITE_MORE) {
            continue;
        }
        if (w <= 0) {
            break;
        }
    }
}

static int do_h3_get(RetryClient *c) {
    nghttp3_callbacks hcb = {.recv_header = h3_header_cb, .stream_close = h3_close_cb};
    nghttp3_settings hst;
    nghttp3_settings_default(&hst);
    if (nghttp3_conn_client_new(&c->h3, &hcb, &hst, nghttp3_mem_default(), c) != 0) {
        return -1;
    }
    int64_t ctrl = -1;
    int64_t qenc = -1;
    int64_t qdec = -1;
    int64_t sid = -1;
    if (ngtcp2_conn_open_uni_stream(c->conn, &ctrl, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(c->conn, &qenc, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(c->conn, &qdec, NULL) != 0 ||
        nghttp3_conn_bind_control_stream(c->h3, ctrl) != 0 ||
        nghttp3_conn_bind_qpack_streams(c->h3, qenc, qdec) != 0 ||
        ngtcp2_conn_open_bidi_stream(c->conn, &sid, NULL) != 0) {
        return -1;
    }
    const nghttp3_nv nva[] = {
        {(uint8_t *)":method", (uint8_t *)"GET", 7, 3, 0},
        {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, 0},
        {(uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, 0},
        {(uint8_t *)":path", (uint8_t *)"/index.html", 5, 11, 0},
    };
    if (nghttp3_conn_submit_request(c->h3, sid, nva, 4, NULL, NULL) != 0) {
        return -1;
    }
    ngtcp2_path path = {{(struct sockaddr *)&c->local, c->local_len},
                        {(struct sockaddr *)&c->remote, c->remote_len},
                        NULL};
    for (int i = 0; i < 60 && !c->done; i++) {
        flush_h3_streams(c, &path);
        if (step_io(c, 50, 1) != 0) {
            break;
        }
    }
    return (c->status == 200) ? 0 : -1;
}

static int run_connect_get(const char *host, const char *port, int expect_retry) {
    RetryClient c;
    if (cli_init(&c, host, port) != 0) {
        return -1;
    }
    for (int i = 0; i < 60 && !ngtcp2_conn_get_handshake_completed(c.conn); i++) {
        if (step_io(&c, 50, 1) != 0) {
            cli_free(&c);
            return -1;
        }
    }
    int ok = ngtcp2_conn_get_handshake_completed(c.conn) &&
             (expect_retry < 0 || c.got_retry == expect_retry) && do_h3_get(&c) == 0;
    cli_free(&c);
    return ok ? 0 : -1;
}

#endif
