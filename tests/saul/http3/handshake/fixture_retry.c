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
    struct sockaddr_storage local, remote;
    socklen_t local_len, remote_len;
    int got_retry;
    int status;
    int done;
} retry_cli_t;

static ngtcp2_tstamp now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ngtcp2_tstamp)ts.tv_sec * NGTCP2_SECONDS + (ngtcp2_tstamp)ts.tv_nsec;
}

static void rand_cb(uint8_t *dest, size_t len, const ngtcp2_rand_ctx *ctx) {
    (void)ctx; RAND_bytes(dest, (int)len);
}
static int get_new_cid_cb(ngtcp2_conn *c, ngtcp2_cid *cid, uint8_t *tok, size_t len, void *ud) {
    (void)c; (void)ud;
    RAND_bytes(cid->data, (int)len); cid->datalen = len;
    RAND_bytes(tok, NGTCP2_STATELESS_RESET_TOKENLEN);
    return 0;
}
static int recv_retry_cb(ngtcp2_conn *nc, const ngtcp2_pkt_hd *hd, void *ud) {
    ((retry_cli_t *)ud)->got_retry = 1;
    return ngtcp2_crypto_recv_retry_cb(nc, hd, ud);
}

static int recv_stream_cb(ngtcp2_conn *nc, uint32_t flags, int64_t sid,
                          uint64_t off, const uint8_t *data, size_t len,
                          void *ud, void *sud) {
    (void)nc; (void)off; (void)sud;
    retry_cli_t *c = ud;
    if (!c->h3) return 0;
    nghttp3_ssize n = nghttp3_conn_read_stream(
        c->h3, sid, data, len, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0);
    if (n < 0) return NGTCP2_ERR_CALLBACK_FAILURE;
    ngtcp2_conn_extend_max_stream_offset(c->conn, sid, (uint64_t)n);
    ngtcp2_conn_extend_max_offset(c->conn, (uint64_t)n);
    return 0;
}

static int h3_header_cb(nghttp3_conn *h3, int64_t sid, int32_t tok, nghttp3_rcbuf *name,
                        nghttp3_rcbuf *val, uint8_t flags, void *ud, void *sud) {
    (void)h3; (void)sid; (void)tok; (void)flags; (void)sud;
    nghttp3_vec nv = nghttp3_rcbuf_get_buf(name), vv = nghttp3_rcbuf_get_buf(val);
    if (nv.len == 7 && memcmp(nv.base, ":status", 7) == 0)
        ((retry_cli_t *)ud)->status = atoi((const char *)vv.base);
    return 0;
}
static int h3_close_cb(nghttp3_conn *h3, int64_t sid, uint64_t err, void *ud, void *sud) {
    (void)h3; (void)sid; (void)err; (void)sud;
    ((retry_cli_t *)ud)->done = 1; return 0;
}
static ngtcp2_conn *get_conn_cb(ngtcp2_crypto_conn_ref *ref) {
    return ((retry_cli_t *)ref->user_data)->conn;
}

static int open_udp(const char *host, const char *port, retry_cli_t *c) {
    struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_DGRAM}, *res = NULL;
    if (getaddrinfo(host, port, &hints, &res) != 0) return -1;
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0 || connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        if (fd >= 0) close(fd);
        freeaddrinfo(res);
        return -1;
    }
    memcpy(&c->remote, res->ai_addr, res->ai_addrlen); c->remote_len = res->ai_addrlen;
    c->local_len = sizeof(c->local);
    getsockname(fd, (struct sockaddr *)&c->local, &c->local_len);
    freeaddrinfo(res); c->fd = fd;
    return 0;
}

static int cli_init(retry_cli_t *c, const char *host, const char *port) {
    memset(c, 0, sizeof(*c));
    c->fd = -1;
    if (open_udp(host, port, c) != 0) return -1;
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
    ngtcp2_cid dcid, scid;
    RAND_bytes(dcid.data, 8); dcid.datalen = 8;
    RAND_bytes(scid.data, 8); scid.datalen = 8;
    ngtcp2_settings st; ngtcp2_settings_default(&st); st.initial_ts = now_ns();
    ngtcp2_transport_params tp; ngtcp2_transport_params_default(&tp);
    tp.initial_max_streams_bidi = 8; tp.initial_max_streams_uni = 8;
    tp.initial_max_data = 1 << 20;
    tp.initial_max_stream_data_bidi_local = 1 << 18;
    tp.initial_max_stream_data_uni = 1 << 18;
    ngtcp2_path path = {{(struct sockaddr *)&c->local, c->local_len},
                        {(struct sockaddr *)&c->remote, c->remote_len}, NULL};
    if (ngtcp2_conn_client_new(&c->conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1,
                               &cb, &st, &tp, NULL, c) != 0) return -1;
    ngtcp2_conn_set_tls_native_handle(c->conn, c->ossl);
    return 0;
}
static void cli_free(retry_cli_t *c) {
    if (c->h3) nghttp3_conn_del(c->h3);
    if (c->conn) ngtcp2_conn_del(c->conn);
    if (c->ossl) ngtcp2_crypto_ossl_ctx_del(c->ossl);
    if (c->ssl) SSL_free(c->ssl);
    if (c->ssl_ctx) SSL_CTX_free(c->ssl_ctx);
    if (c->fd >= 0) close(c->fd);
}

static int step_io(retry_cli_t *c, int timeout_ms, int send_pkts) {
    uint8_t buf[4096];
    ngtcp2_path path = {{(struct sockaddr *)&c->local, c->local_len},
                        {(struct sockaddr *)&c->remote, c->remote_len}, NULL};
    if (send_pkts) {
        ngtcp2_path_storage ps; ngtcp2_path_storage_zero(&ps);
        for (;;) {
            ngtcp2_pkt_info pi;
            ngtcp2_ssize n = ngtcp2_conn_write_pkt(
                c->conn, &ps.path, &pi, buf, 1452, now_ns());
            if (n == NGTCP2_ERR_WRITE_MORE) continue;
            if (n <= 0) break;
            send(c->fd, buf, (size_t)n, 0);
        }
    }
    struct pollfd pfd = {.fd = c->fd, .events = POLLIN};
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr == 0) { ngtcp2_conn_handle_expiry(c->conn, now_ns()); return 0; }
    if (pr > 0 && (pfd.revents & POLLIN)) {
        for (;;) {
            ssize_t r = recv(c->fd, buf, sizeof(buf), MSG_DONTWAIT);
            if (r <= 0) break;
            ngtcp2_pkt_info pi = {0};
            if (ngtcp2_conn_read_pkt(c->conn, &path, &pi, buf, (size_t)r, now_ns()) != 0)
                return -1;
        }
    }
    return 0;
}

static int do_h3_get(retry_cli_t *c) {
    nghttp3_callbacks hcb = {.recv_header = h3_header_cb, .stream_close = h3_close_cb};
    nghttp3_settings hst;
    nghttp3_settings_default(&hst);
    if (nghttp3_conn_client_new(&c->h3, &hcb, &hst, nghttp3_mem_default(), c) != 0)
        return -1;
    int64_t ctrl, qenc, qdec, sid;
    if (ngtcp2_conn_open_uni_stream(c->conn, &ctrl, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(c->conn, &qenc, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(c->conn, &qdec, NULL) != 0 ||
        nghttp3_conn_bind_control_stream(c->h3, ctrl) != 0 ||
        nghttp3_conn_bind_qpack_streams(c->h3, qenc, qdec) != 0 ||
        ngtcp2_conn_open_bidi_stream(c->conn, &sid, NULL) != 0)
        return -1;
    const nghttp3_nv nva[] = {
        {(uint8_t *)":method", (uint8_t *)"GET", 7, 3, 0},
        {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, 0},
        {(uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, 0},
        {(uint8_t *)":path", (uint8_t *)"/index.html", 5, 11, 0},
    };
    if (nghttp3_conn_submit_request(c->h3, sid, nva, 4, NULL, NULL) != 0)
        return -1;
    uint8_t buf[4096];
    ngtcp2_path path = {{(struct sockaddr *)&c->local, c->local_len},
                        {(struct sockaddr *)&c->remote, c->remote_len}, NULL};
    for (int i = 0; i < 60 && !c->done; i++) {
        for (;;) {
            nghttp3_vec vec[8];
            int64_t wsid = -1;
            int fin = 0;
            nghttp3_ssize n = nghttp3_conn_writev_stream(c->h3, &wsid, &fin, vec, 8);
            if (n <= 0 && wsid < 0) break;
            ngtcp2_ssize datalen = 0;
            ngtcp2_ssize w = ngtcp2_conn_writev_stream(
                c->conn, &path, NULL, buf, sizeof(buf), &datalen,
                fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : NGTCP2_WRITE_STREAM_FLAG_NONE,
                wsid, (const ngtcp2_vec *)vec, (size_t)n, now_ns());
            if (datalen > 0) nghttp3_conn_add_write_offset(c->h3, wsid, (size_t)datalen);
            if (w > 0) send(c->fd, buf, (size_t)w, 0);
            if (w == NGTCP2_ERR_WRITE_MORE) continue;
            if (w <= 0) break;
        }
        if (step_io(c, 50, 1) != 0) break;
    }
    return (c->status == 200) ? 0 : -1;
}

static int run_connect_get(const char *host, const char *port, int expect_retry) {
    retry_cli_t c;
    if (cli_init(&c, host, port) != 0) return -1;
    for (int i = 0; i < 60 && !ngtcp2_conn_get_handshake_completed(c.conn); i++) {
        if (step_io(&c, 50, 1) != 0) { cli_free(&c); return -1; }
    }
    int ok = ngtcp2_conn_get_handshake_completed(c.conn) &&
             (expect_retry < 0 || c.got_retry == expect_retry) && do_h3_get(&c) == 0;
    cli_free(&c);
    return ok ? 0 : -1;
}

static ssize_t recv_sum(int fd, int wait_ms, uint8_t *last, size_t last_cap, size_t *last_len) {
    ssize_t total = 0;
    uint8_t buf[2048];
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    while (poll(&pfd, 1, wait_ms) > 0 && (pfd.revents & POLLIN)) {
        ssize_t r = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (r <= 0) break;
        total += r;
        if (last && (size_t)r <= last_cap) {
            memcpy(last, buf, (size_t)r);
            *last_len = (size_t)r;
            break;
        }
        wait_ms = 20;
    }
    return total;
}

static int make_initial_pkt(const char *host, const char *port, uint8_t *out, size_t cap, size_t *out_len) {
    retry_cli_t c;
    if (cli_init(&c, host, port) != 0) return -1;
    ngtcp2_path path = {{(struct sockaddr *)&c.local, c.local_len},
                        {(struct sockaddr *)&c.remote, c.remote_len}, NULL};
    ngtcp2_pkt_info pi;
    ngtcp2_ssize n = ngtcp2_conn_write_pkt(c.conn, &path, &pi, out, cap, now_ns());
    cli_free(&c);
    if (n < 1200) return -1;
    *out_len = (size_t)n;
    return 0;
}
static int mode_tokenless_flood(const char *host, const char *port) {
    uint8_t pkt[1500], resp[1500]; size_t plen = 0, rlen = 0;
    if (make_initial_pkt(host, port, pkt, sizeof(pkt), &plen) != 0) return -1;
    retry_cli_t tmp = {.fd = -1};
    if (open_udp(host, port, &tmp) != 0) return -1;
    for (int i = 0; i < 1000; i++) {
        pkt[6] = (uint8_t)(i & 0xff); pkt[7] = (uint8_t)((i >> 8) & 0xff);
        send(tmp.fd, pkt, plen, 0);
        ssize_t got = recv_sum(tmp.fd, 50, resp, sizeof(resp), &rlen);
        if (got <= 0 || rlen > 1200 || (resp[0] & 0xf0) != 0xf0) {
            close(tmp.fd); return -1;
        }
    }
    close(tmp.fd);
    return run_connect_get(host, port, 1);
}

static int mode_bad_token(const char *host, const char *port, int delay_us) {
    uint8_t pkt[1500], resp[1500], ipkt[1500];
    size_t plen = 0, rlen = 0;
    if (make_initial_pkt(host, port, pkt, sizeof(pkt), &plen) != 0) return -1;
    retry_cli_t s1 = {.fd = -1}, s2 = {.fd = -1};
    if (open_udp(host, port, &s1) != 0 || open_udp(host, port, &s2) != 0) return -1;
    send(s1.fd, pkt, plen, 0);
    if (recv_sum(s1.fd, 150, resp, sizeof(resp), &rlen) <= 0 || rlen < 24) {
        close(s1.fd); close(s2.fd); return -1;
    }
    ngtcp2_pkt_hd hd;
    ngtcp2_ssize hlen = ngtcp2_pkt_decode_hd_long(&hd, resp, rlen);
    if (hlen < 0 || rlen <= (size_t)hlen + 16) {
        close(s1.fd); close(s2.fd); return -1;
    }
    const uint8_t *tok = resp + hlen;
    size_t toklen = rlen - (size_t)hlen - 16;
    memset(ipkt, 0, sizeof(ipkt));
    ipkt[0] = 0xc3; memcpy(ipkt + 1, pkt + 1, 4);
    ipkt[5] = (uint8_t)hd.scid.datalen;
    memcpy(ipkt + 6, hd.scid.data, hd.scid.datalen);
    size_t off = 6 + hd.scid.datalen;
    ipkt[off++] = 0; ipkt[off++] = (uint8_t)toklen;
    memcpy(ipkt + off, tok, toklen);
    int ok = 1;
    if (delay_us > 0) {
        usleep((useconds_t)delay_us);
        send(s1.fd, ipkt, 1200, 0);
        ok = (recv_sum(s1.fd, 120, NULL, 0, NULL) == 0);
    } else {
        ipkt[off] ^= 0xff; send(s1.fd, ipkt, 1200, 0);
        if (recv_sum(s1.fd, 120, NULL, 0, NULL) != 0) ok = 0;
        ipkt[off] ^= 0xff; send(s2.fd, ipkt, 1200, 0);
        if (recv_sum(s2.fd, 120, NULL, 0, NULL) != 0) ok = 0;
        ipkt[6] ^= 0x55; send(s1.fd, ipkt, 1200, 0);
        if (recv_sum(s1.fd, 120, NULL, 0, NULL) != 0) ok = 0;
    }
    close(s1.fd); close(s2.fd);
    return ok ? 0 : -1;
}

static int mode_amp_limit(const char *host, const char *port, ssize_t max_bytes) {
    retry_cli_t c;
    if (cli_init(&c, host, port) != 0) return -1;
    uint8_t buf[2048];
    ngtcp2_path path = {{(struct sockaddr *)&c.local, c.local_len},
                        {(struct sockaddr *)&c.remote, c.remote_len}, NULL};
    ngtcp2_pkt_info pi;
    ngtcp2_ssize n = ngtcp2_conn_write_pkt(c.conn, &path, &pi, buf, sizeof(buf), now_ns());
    if (n <= 0) { cli_free(&c); return -1; }
    send(c.fd, buf, (size_t)n, 0);
    ssize_t total = recv_sum(c.fd, 250, NULL, 0, NULL);
    cli_free(&c);
    return (total > 0 && total <= max_bytes) ? 0 : -1;
}

static int mode_initial_pkt_cap(const char *host, const char *port) {
    uint8_t pkt[1500]; size_t plen = 0;
    if (make_initial_pkt(host, port, pkt, sizeof(pkt), &plen) != 0) return -1;
    retry_cli_t s = {.fd = -1};
    if (open_udp(host, port, &s) != 0) return -1;
    for (int i = 0; i < 10; i++) { send(s.fd, pkt, plen, 0); recv_sum(s.fd, 30, NULL, 0, NULL); }
    close(s.fd);
    return run_connect_get(host, port, 0);
}
static int mode_handshake_timeout(const char *host, const char *port) {
    retry_cli_t c;
    if (cli_init(&c, host, port) != 0) return -1;
    step_io(&c, 50, 1); usleep(800000); cli_free(&c);
    return run_connect_get(host, port, 0);
}

static int mode_slot_budget(const char *host, const char *port) {
    retry_cli_t est, s1, s2, s3;
    if (cli_init(&est, host, port) != 0) return -1;
    for (int i = 0; i < 60 && !ngtcp2_conn_get_handshake_completed(est.conn); i++)
        if (step_io(&est, 50, 1) != 0) { cli_free(&est); return -1; }
    if (cli_init(&s1, host, port) != 0 || cli_init(&s2, host, port) != 0 ||
        cli_init(&s3, host, port) != 0) return -1;
    step_io(&s1, 50, 1); step_io(&s2, 50, 1);
    uint8_t buf[1500];
    ngtcp2_path path = {{(struct sockaddr *)&s3.local, s3.local_len},
                        {(struct sockaddr *)&s3.remote, s3.remote_len}, NULL};
    ngtcp2_pkt_info pi;
    ngtcp2_ssize n = ngtcp2_conn_write_pkt(s3.conn, &path, &pi, buf, sizeof(buf), now_ns());
    if (n <= 0) return -1;
    send(s3.fd, buf, (size_t)n, 0);
    ssize_t got = recv_sum(s3.fd, 150, NULL, 0, NULL);
    int est_ok = (do_h3_get(&est) == 0);
    cli_free(&s1); cli_free(&s2); cli_free(&s3); cli_free(&est);
    return (got == 0 && est_ok) ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *h = argv[1], *p = argv[2], *m = argv[3];
    if (strcmp(m, "retry_handshake") == 0) return run_connect_get(h, p, 1);
    if (strcmp(m, "retry_off_direct") == 0) return run_connect_get(h, p, 0);
    if (strcmp(m, "tokenless_flood") == 0) return mode_tokenless_flood(h, p);
    if (strcmp(m, "bad_token") == 0) return mode_bad_token(h, p, 0);
    if (strcmp(m, "expired_token") == 0) return mode_bad_token(h, p, 1150000);
    if (strcmp(m, "amp_limit_1") == 0) return mode_amp_limit(h, p, 1200);
    if (strcmp(m, "amp_limit_3") == 0) return mode_amp_limit(h, p, 3600);
    if (strcmp(m, "initial_pkt_cap") == 0) return mode_initial_pkt_cap(h, p);
    if (strcmp(m, "handshake_timeout") == 0) return mode_handshake_timeout(h, p);
    if (strcmp(m, "handshake_slot_budget") == 0) return mode_slot_budget(h, p);
    return 2;
}
