#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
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
    int fd;
    struct sockaddr_in peer;
    ngtcp2_conn *conn;
    ngtcp2_crypto_ossl_ctx *ossl;
    SSL_CTX *ssl_ctx;
    SSL *ssl;
    nghttp3_conn *h3;
    ngtcp2_ccerr ccerr;
    const char *sess_out, *method, *path, *then_get;
    int port, early_data, ticket_saved, h3_ready;
    int req1_sent, req1_done, req1_status;
    int req2_sent, req2_done, req2_status;
    int64_t req1_sid, req2_sid;
} app_t;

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
    RAND_bytes(cid->data, (int)len);
    cid->datalen = len;
    RAND_bytes(tok, NGTCP2_STATELESS_RESET_TOKENLEN);
    return 0;
}

static void save_tp(app_t *app) {
    if (!app->sess_out || !app->conn) return;
    char tpath[512];
    snprintf(tpath, sizeof(tpath), "%s.tp", app->sess_out);
    uint8_t tp[512];
    ngtcp2_ssize n = ngtcp2_conn_encode_0rtt_transport_params2(app->conn, tp, sizeof(tp));
    if (n > 0) {
        FILE *f = fopen(tpath, "wb");
        if (f) { fwrite(tp, 1, (size_t)n, f); fclose(f); }
    }
}

static int new_session_cb(SSL *ssl, SSL_SESSION *sess) {
    ngtcp2_crypto_conn_ref *ref = SSL_get_app_data(ssl);
    app_t *app = ref ? ref->user_data : NULL;
    if (!app || !app->sess_out || app->ticket_saved) return 0;
    BIO *bio = BIO_new_file(app->sess_out, "w");
    if (bio) {
        if (PEM_write_bio_SSL_SESSION(bio, sess) == 1) {
            app->ticket_saved = 1;
            save_tp(app);
        }
        BIO_free(bio);
    }
    return 0;
}

static int h3_recv_header(nghttp3_conn *h3, int64_t sid, int32_t token, nghttp3_rcbuf *name,
    nghttp3_rcbuf *value, uint8_t flags, void *ud, void *sud) {
    (void)h3; (void)token; (void)flags; (void)sud;
    app_t *app = ud;
    nghttp3_vec nv = nghttp3_rcbuf_get_buf(name), vv = nghttp3_rcbuf_get_buf(value);
    if (nv.len == 7 && memcmp(nv.base, ":status", 7) == 0 && vv.len > 0 && vv.len < 8) {
        char buf[8];
        memcpy(buf, vv.base, vv.len);
        buf[vv.len] = '\0';
        int st = atoi(buf);
        if (sid == app->req1_sid) app->req1_status = st;
        else if (sid == app->req2_sid) app->req2_status = st;
    }
    return 0;
}

static int h3_end_stream(nghttp3_conn *h3, int64_t sid, void *ud, void *sud) {
    (void)h3; (void)sud;
    app_t *app = ud;
    if (sid == app->req1_sid) app->req1_done = 1;
    else if (sid == app->req2_sid) app->req2_done = 1;
    return 0;
}

static int init_h3(app_t *app) {
    if (app->h3_ready) return 0;
    nghttp3_callbacks cbs = {.recv_header = h3_recv_header, .end_stream = h3_end_stream};
    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    if (nghttp3_conn_client_new(&app->h3, &cbs, &settings, nghttp3_mem_default(), app) != 0) return -1;
    int64_t ctrl, qenc, qdec;
    if (ngtcp2_conn_open_uni_stream(app->conn, &ctrl, NULL) != 0 ||
        nghttp3_conn_bind_control_stream(app->h3, ctrl) != 0 ||
        ngtcp2_conn_open_uni_stream(app->conn, &qenc, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(app->conn, &qdec, NULL) != 0 ||
        nghttp3_conn_bind_qpack_streams(app->h3, qenc, qdec) != 0) {
        return -1;
    }
    app->h3_ready = 1;
    return 0;
}

static int submit_req(app_t *app, const char *method, const char *path, int64_t *sid_out) {
    int64_t sid = -1;
    if (ngtcp2_conn_open_bidi_stream(app->conn, &sid, NULL) != 0) return -1;
    char auth[64];
    snprintf(auth, sizeof(auth), "localhost:%d", app->port);
    nghttp3_nv nva[] = {
        {(uint8_t *)":method", (uint8_t *)method, 7, strlen(method), NGHTTP3_NV_FLAG_NONE},
        {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, NGHTTP3_NV_FLAG_NONE},
        {(uint8_t *)":authority", (uint8_t *)auth, 10, strlen(auth), NGHTTP3_NV_FLAG_NONE},
        {(uint8_t *)":path", (uint8_t *)path, 5, strlen(path), NGHTTP3_NV_FLAG_NONE},
    };
    if (nghttp3_conn_submit_request(app->h3, sid, nva, 4, NULL, NULL) != 0) return -1;
    *sid_out = sid;
    return 0;
}

static int recv_stream_data_cb(ngtcp2_conn *nc, uint32_t flags, int64_t sid, uint64_t off,
    const uint8_t *data, size_t len, void *ud, void *sud) {
    (void)nc; (void)off; (void)sud;
    app_t *app = ud;
    if (!app->h3) return 0;
    nghttp3_ssize n =
        nghttp3_conn_read_stream(app->h3, sid, data, len, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0);
    if (n < 0) return NGTCP2_ERR_CALLBACK_FAILURE;
    ngtcp2_conn_extend_max_stream_offset(app->conn, sid, (uint64_t)n);
    ngtcp2_conn_extend_max_offset(app->conn, (uint64_t)n);
    return 0;
}

static int acked_stream_cb(
    ngtcp2_conn *nc, int64_t sid, uint64_t off, uint64_t len, void *ud, void *sud) {
    (void)nc; (void)off; (void)sud;
    app_t *app = ud;
    return (app->h3 && nghttp3_conn_add_ack_offset(app->h3, sid, len) != 0)
               ? NGTCP2_ERR_CALLBACK_FAILURE : 0;
}

static int handshake_completed_cb(ngtcp2_conn *nc, void *ud) {
    (void)nc;
    app_t *app = ud;
    if (app->early_data && SSL_get_early_data_status(app->ssl) == SSL_EARLY_DATA_REJECTED) {
        ngtcp2_conn_tls_early_data_rejected(app->conn);
        if (app->h3) { nghttp3_conn_del(app->h3); app->h3 = NULL; }
        app->h3_ready = 0;
        app->req1_sent = 0;
        app->req1_sid = -1;
    }
    return init_h3(app) == 0 ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
}

static int extend_max_streams_bidi_cb(ngtcp2_conn *nc, uint64_t max_streams, void *ud) {
    (void)nc; (void)max_streams;
    app_t *app = ud;
    if (app->h3_ready && !app->req1_sent &&
        submit_req(app, app->method, app->path, &app->req1_sid) == 0) {
        app->req1_sent = 1;
    }
    return 0;
}

static ngtcp2_conn *get_conn_cb(ngtcp2_crypto_conn_ref *ref) {
    return ((app_t *)ref->user_data)->conn;
}

static int write_packets(app_t *app) {
    uint8_t buf[1452];
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi;
    ngtcp2_tstamp ts = now_ns();
    for (;;) {
        if (app->h3_ready) {
            nghttp3_vec vec[8];
            int64_t sid = -1;
            int fin = 0;
            nghttp3_ssize sveccnt = nghttp3_conn_writev_stream(app->h3, &sid, &fin, vec, 8);
            if (sveccnt < 0) return -1;
            if (sveccnt > 0 || (sid != -1 && fin)) {
                ngtcp2_ssize ndatalen = 0;
                uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_MORE | (fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0);
                ngtcp2_ssize n = ngtcp2_conn_writev_stream(app->conn, &ps.path, &pi, buf, sizeof(buf),
                    &ndatalen, flags, sid, (const ngtcp2_vec *)vec, (size_t)sveccnt, ts);
                if (n < 0 && n != NGTCP2_ERR_WRITE_MORE) return -1;
                if (ndatalen >= 0) nghttp3_conn_add_write_offset(app->h3, sid, (size_t)ndatalen);
                if (n == NGTCP2_ERR_WRITE_MORE) continue;
                if (n > 0) {
                    sendto(app->fd, buf, (size_t)n, 0, (struct sockaddr *)&app->peer, sizeof(app->peer));
                    continue;
                }
            }
        }
        ngtcp2_ssize n = ngtcp2_conn_write_pkt(app->conn, &ps.path, &pi, buf, sizeof(buf), ts);
        if (n == NGTCP2_ERR_WRITE_MORE) continue;
        if (n < 0) return -1;
        if (n == 0) break;
        sendto(app->fd, buf, (size_t)n, 0, (struct sockaddr *)&app->peer, sizeof(app->peer));
    }
    return 0;
}

static void init_tls_session(app_t *app, const char *sess_in) {
    static const uint8_t alpn[] = {2, 'h', '3'};
    app->ssl_ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(app->ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(app->ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_session_cache_mode(app->ssl_ctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(app->ssl_ctx, new_session_cb);
    app->ssl = SSL_new(app->ssl_ctx);
    ngtcp2_crypto_ossl_configure_client_session(app->ssl);
    SSL_set_connect_state(app->ssl);
    SSL_set_app_data(app->ssl, app);
    SSL_set_tlsext_host_name(app->ssl, "localhost");
    SSL_set_alpn_protos(app->ssl, alpn, sizeof(alpn));
    if (sess_in) {
        BIO *bio = BIO_new_file(sess_in, "r");
        if (bio) {
            SSL_SESSION *sess = PEM_read_bio_SSL_SESSION(bio, NULL, NULL, NULL);
            BIO_free(bio);
            if (sess) {
                SSL_set_session(app->ssl, sess);
                SSL_SESSION_free(sess);
            }
        }
    }
    if (app->early_data) SSL_set_quic_tls_early_data_enabled(app->ssl, 1);
}

static int init_quic_conn(app_t *app, struct sockaddr_in *local, socklen_t *llen,
                          ngtcp2_crypto_conn_ref *ref, const char *sess_in) {
    app->fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (app->fd < 0) return -1;
    memset(local, 0, sizeof(*local));
    local->sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &local->sin_addr);
    if (bind(app->fd, (struct sockaddr *)local, sizeof(*local)) != 0) return -1;
    *llen = sizeof(*local);
    getsockname(app->fd, (struct sockaddr *)local, llen);
    app->peer.sin_family = AF_INET;
    app->peer.sin_port = htons((uint16_t)app->port);
    inet_pton(AF_INET, "127.0.0.1", &app->peer.sin_addr);
    ngtcp2_cid dcid, scid;
    RAND_bytes(dcid.data, 8);
    dcid.datalen = 8;
    RAND_bytes(scid.data, 8);
    scid.datalen = 8;
    ngtcp2_path path = {{(struct sockaddr *)local, *llen}, {(struct sockaddr *)&app->peer, sizeof(app->peer)}, NULL};
    ngtcp2_callbacks cbs = {
        .client_initial = ngtcp2_crypto_client_initial_cb,
        .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
        .encrypt = ngtcp2_crypto_encrypt_cb,
        .decrypt = ngtcp2_crypto_decrypt_cb,
        .hp_mask = ngtcp2_crypto_hp_mask_cb,
        .recv_retry = ngtcp2_crypto_recv_retry_cb,
        .update_key = ngtcp2_crypto_update_key_cb,
        .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
        .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
        .get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb,
        .version_negotiation = ngtcp2_crypto_version_negotiation_cb,
        .rand = rand_cb,
        .get_new_connection_id = get_new_cid_cb,
        .recv_stream_data = recv_stream_data_cb,
        .acked_stream_data_offset = acked_stream_cb,
        .handshake_completed = handshake_completed_cb,
        .extend_max_local_streams_bidi = extend_max_streams_bidi_cb,
    };
    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = now_ns();
    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_streams_bidi = 16;
    params.initial_max_streams_uni = 16;
    params.initial_max_data = 65536;
    params.initial_max_stream_data_uni = 32768;
    params.initial_max_stream_data_bidi_local = 32768;
    params.initial_max_stream_data_bidi_remote = 32768;
    ngtcp2_crypto_ossl_ctx_new(&app->ossl, app->ssl);
    ref->get_conn = get_conn_cb;
    ref->user_data = app;
    ngtcp2_conn_client_new(&app->conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1, &cbs, &settings, &params, NULL, app);
    ngtcp2_conn_set_tls_native_handle(app->conn, app->ossl);
    SSL_set_app_data(app->ssl, ref);
    if (app->early_data) {
        if (sess_in) {
            char tpath[512];
            snprintf(tpath, sizeof(tpath), "%s.tp", sess_in);
            FILE *f = fopen(tpath, "rb");
            if (f) {
                uint8_t tp[512];
                size_t n = fread(tp, 1, sizeof(tp), f);
                fclose(f);
                if (n > 0) ngtcp2_conn_decode_and_set_0rtt_transport_params(app->conn, tp, n);
            }
        }
        init_h3(app);
        if (submit_req(app, app->method, app->path, &app->req1_sid) == 0) app->req1_sent = 1;
    }
    return 0;
}

static void run_event_loop(app_t *app, const struct sockaddr_in *local, socklen_t llen) {
    uint8_t rbuf[4096];
    int wait_ticket = app->sess_out ? 1 : 0;
    int ticket_wait = 0;
    for (int iter = 0; iter < 500; iter++) {
        if (app->h3_ready && !app->req1_sent &&
            submit_req(app, app->method, app->path, &app->req1_sid) == 0) {
            app->req1_sent = 1;
        }
        if (app->req1_done && app->then_get && !app->req2_sent &&
            submit_req(app, "GET", app->then_get, &app->req2_sid) == 0) {
            app->req2_sent = 1;
        }
        write_packets(app);
        int reqs_done = app->req1_done && (!app->then_get || app->req2_done);
        if (reqs_done && (!wait_ticket || app->ticket_saved || ++ticket_wait >= 25)) break;
        struct pollfd pfd = {app->fd, POLLIN, 0};
        if (poll(&pfd, 1, 20) > 0) {
            struct sockaddr_in from;
            socklen_t flen = sizeof(from);
            ssize_t rn = recvfrom(app->fd, rbuf, sizeof(rbuf), 0, (struct sockaddr *)&from, &flen);
            if (rn > 0) {
                ngtcp2_pkt_info pi = {0};
                ngtcp2_path rpath = {{(struct sockaddr *)local, llen}, {(struct sockaddr *)&from, flen}, NULL};
                ngtcp2_conn_read_pkt(app->conn, &rpath, &pi, rbuf, (size_t)rn, now_ns());
            }
        } else {
            ngtcp2_conn_handle_expiry(app->conn, now_ns());
        }
    }
}

int main(int argc, char **argv) {
    app_t app = {.method = "GET", .path = "/index.html", .req1_sid = -1, .req2_sid = -1};
    const char *sess_in = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) app.port = atoi(argv[++i]);
        else if (strcmp(argv[i], "--sess-out") == 0 && i + 1 < argc) app.sess_out = argv[++i];
        else if (strcmp(argv[i], "--sess-in") == 0 && i + 1 < argc) sess_in = argv[++i];
        else if (strcmp(argv[i], "--early-data") == 0) app.early_data = 1;
        else if (strcmp(argv[i], "--method") == 0 && i + 1 < argc) app.method = argv[++i];
        else if (strcmp(argv[i], "--path") == 0 && i + 1 < argc) app.path = argv[++i];
        else if (strcmp(argv[i], "--then-get") == 0 && i + 1 < argc) app.then_get = argv[++i];
    }
    if (app.port <= 0) { fprintf(stderr, "missing --port\n"); return 2; }
    init_tls_session(&app, sess_in);
    struct sockaddr_in local = {0};
    socklen_t llen = 0;
    ngtcp2_crypto_conn_ref ref = {0};
    if (init_quic_conn(&app, &local, &llen, &ref, sess_in) != 0) return 1;
    run_event_loop(&app, &local, llen);
    int ed = SSL_get_early_data_status(app.ssl);
    const char *ed_str = ed == SSL_EARLY_DATA_ACCEPTED ? "accepted"
                       : ed == SSL_EARLY_DATA_REJECTED ? "rejected"
                                                       : "none";
    printf("reused=%d early_data=%s status=%d then_status=%d ticket_saved=%d\n",
        SSL_session_reused(app.ssl), ed_str, app.req1_status, app.req2_status, app.ticket_saved);
    return 0;
}
