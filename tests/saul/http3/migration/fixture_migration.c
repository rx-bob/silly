#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#define MAX_STREAMS 16
typedef struct {
    int64_t id;
    int status;
    size_t body_len;
    int done; } h3_stream_t;
typedef struct {
    int fds[3];
    int active_fd;
    struct sockaddr_storage peer;
    socklen_t peer_len;
    struct sockaddr_storage locals[3];
    socklen_t local_lens[3];
    SSL_CTX *sctx;
    SSL *ssl;
    ngtcp2_crypto_ossl_ctx *ossl;
    ngtcp2_conn *conn;
    nghttp3_conn *h3;
    int hs_done;
    int key_flips;
    int last_key_phase;
    int migrate_at;
    int key_update_at;
    int migrated;
    int key_updates_sent;
    int blackhole_c;
    size_t bytes_c_sent;
    size_t bytes_c_recv;
    h3_stream_t streams[MAX_STREAMS];
    size_t nstreams;
    uint8_t *ticket;
    size_t ticket_len; } h3_cli_t;
static ngtcp2_tstamp now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ngtcp2_tstamp)ts.tv_sec * NGTCP2_SECONDS + (ngtcp2_tstamp)ts.tv_nsec; }
static void rand_cb(uint8_t *dest, size_t len, const ngtcp2_rand_ctx *ctx) {
    (void)ctx;
    RAND_bytes(dest, (int)len); }
static int get_new_cid_cb(ngtcp2_conn *c, ngtcp2_cid *cid, uint8_t *tok, size_t len, void *ud) {
    (void)c;
    (void)ud;
    RAND_bytes(cid->data, (int)len);
    cid->datalen = len;
    RAND_bytes(tok, NGTCP2_STATELESS_RESET_TOKENLEN);
    return 0; }
static ngtcp2_conn *get_conn_cb(ngtcp2_crypto_conn_ref *ref) {
    return ((h3_cli_t *)ref->user_data)->conn; }
static h3_stream_t *find_stream(h3_cli_t *c, int64_t id) {
    for (size_t i = 0; i < c->nstreams; i++) {
        if (c->streams[i].id == id) return &c->streams[i]; }
    if (c->nstreams >= MAX_STREAMS) return NULL;
    h3_stream_t *s = &c->streams[c->nstreams++];
    memset(s, 0, sizeof(*s));
    s->id = id;
    return s; }
static int recv_stream_cb(ngtcp2_conn *nc, uint32_t flags, int64_t sid, uint64_t off,
    const uint8_t *data, size_t len, void *ud, void *sud) {
    (void)nc;
    (void)off;
    (void)sud;
    h3_cli_t *c = ud;
    if (!c->h3) return 0;
    nghttp3_ssize n =
        nghttp3_conn_read_stream(c->h3, sid, data, len, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0);
    if (n < 0) return NGTCP2_ERR_CALLBACK_FAILURE;
    ngtcp2_conn_extend_max_stream_offset(c->conn, sid, (uint64_t)n);
    ngtcp2_conn_extend_max_offset(c->conn, (uint64_t)n);
    return 0; }
static int acked_stream_cb(
    ngtcp2_conn *nc, int64_t sid, uint64_t off, uint64_t len, void *ud, void *sud) {
    (void)nc;
    (void)off;
    (void)sud;
    h3_cli_t *c = ud;
    if (c->h3 && nghttp3_conn_add_ack_offset(c->h3, sid, len) != 0) {
        return NGTCP2_ERR_CALLBACK_FAILURE; }
    return 0; }
static int h3_recv_hdr_cb(nghttp3_conn *h3, int64_t sid, int32_t token, nghttp3_rcbuf *name,
    nghttp3_rcbuf *val, uint8_t flags, void *ud, void *sud) {
    (void)h3;
    (void)flags;
    (void)sud;
    h3_cli_t *c = ud;
    h3_stream_t *s = find_stream(c, sid);
    if (!s) return 0;
    nghttp3_vec v = nghttp3_rcbuf_get_buf(val);
    if (token == NGHTTP3_QPACK_TOKEN__STATUS) {
        char buf[16];
        size_t n = v.len < sizeof(buf) - 1 ? v.len : sizeof(buf) - 1;
        memcpy(buf, v.base, n);
        buf[n] = '\0';
        s->status = atoi(buf); }
    (void)name;
    return 0; }
static int h3_recv_data_cb(
    nghttp3_conn *h3, int64_t sid, const uint8_t *data, size_t len, void *ud, void *sud) {
    (void)h3;
    (void)data;
    (void)sud;
    h3_cli_t *c = ud;
    h3_stream_t *s = find_stream(c, sid);
    if (s) s->body_len += len;
    return 0; }
static int h3_end_stream_cb(nghttp3_conn *h3, int64_t sid, void *ud, void *sud) {
    (void)h3;
    (void)sud;
    h3_cli_t *c = ud;
    h3_stream_t *s = find_stream(c, sid);
    if (s) s->done = 1;
    return 0; }
static int setup_h3(h3_cli_t *c) {
    nghttp3_callbacks cb = {
        .recv_header = h3_recv_hdr_cb,
        .recv_data = h3_recv_data_cb,
        .end_stream = h3_end_stream_cb, };
    nghttp3_settings st;
    nghttp3_settings_default(&st);
    if (nghttp3_conn_client_new(&c->h3, &cb, &st, NULL, c) != 0) return -1;
    int64_t ctrl, qenc, qdec;
    if (ngtcp2_conn_open_uni_stream(c->conn, &ctrl, NULL) != 0) return -1;
    if (nghttp3_conn_bind_control_stream(c->h3, ctrl) != 0) return -1;
    if (ngtcp2_conn_open_uni_stream(c->conn, &qenc, NULL) != 0) return -1;
    if (ngtcp2_conn_open_uni_stream(c->conn, &qdec, NULL) != 0) return -1;
    if (nghttp3_conn_bind_qpack_streams(c->h3, qenc, qdec) != 0) return -1;
    return 0; }
static int hs_completed_cb(ngtcp2_conn *nc, void *ud) {
    (void)nc;
    h3_cli_t *c = ud;
    c->hs_done = 1;
    return setup_h3(c) == 0 ? 0 : NGTCP2_ERR_CALLBACK_FAILURE; }
static int new_session_cb(SSL *ssl, SSL_SESSION *sess) {
    ngtcp2_crypto_conn_ref *ref = SSL_get_app_data(ssl);
    h3_cli_t *c = ref ? ref->user_data : NULL;
    if (!c) return 0;
    int len = i2d_SSL_SESSION(sess, NULL);
    if (len <= 0) return 0;
    free(c->ticket);
    c->ticket = malloc((size_t)len);
    if (!c->ticket) return 0;
    uint8_t *p = c->ticket;
    c->ticket_len = (size_t)i2d_SSL_SESSION(sess, &p);
    return 0; }
static int bind_udp(struct sockaddr_storage *local, socklen_t *llen) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        close(fd);
        return -1; }
    *llen = sizeof(*local);
    if (getsockname(fd, (struct sockaddr *)local, llen) != 0) {
        close(fd);
        return -1; }
    return fd; }
static int flush_tx(h3_cli_t *c) {
    uint8_t buf[1452];
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi;
    for (;;) {
        int64_t sid = -1;
        int fin = 0;
        nghttp3_vec vec[4];
        nghttp3_ssize nvec = 0;
        if (c->h3) {
            nvec = nghttp3_conn_writev_stream(c->h3, &sid, &fin, vec, 4);
            if (nvec < 0) return -1; }
        ngtcp2_ssize n = -1;
        if (c->h3 && sid >= 0) {
            uint32_t flags = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
            ngtcp2_ssize ndat = 0;
            n = ngtcp2_conn_writev_stream(
                c->conn, &ps.path, &pi, buf, sizeof(buf), &ndat, flags, sid,
                (const ngtcp2_vec *)vec, (size_t)nvec, now_ns());
            if (ndat > 0 && nghttp3_conn_add_write_offset(c->h3, sid, (size_t)ndat) != 0) return -1; }
        if (n < 0 && n != NGTCP2_ERR_WRITE_MORE) {
            n = ngtcp2_conn_write_pkt(c->conn, &ps.path, &pi, buf, sizeof(buf), now_ns()); }
        if (n == NGTCP2_ERR_WRITE_MORE) continue;
        if (n < 0) {
            fprintf(stderr, "writev: %s\n", ngtcp2_strerror((int)n));
            return -1; }
        if (n == 0) break;
        int fd = c->fds[c->active_fd];
        for (int i = 0; i < 3; i++) {
            if (c->fds[i] >= 0 && ps.path.local.addrlen == c->local_lens[i] &&
                memcmp(ps.path.local.addr, &c->locals[i], c->local_lens[i]) == 0) {
                fd = c->fds[i];
                break; } }
        sendto(fd, buf, (size_t)n, 0, ps.path.remote.addr, ps.path.remote.addrlen);
        if ((buf[0] & 0x80) == 0) {
            int phase = (buf[0] & 0x04) ? 1 : 0;
            if (phase != c->last_key_phase) {
                c->last_key_phase = phase;
                c->key_flips++; } }
        if (nvec == 0 && !c->h3) continue; }
    return 0; }
static int drain_rx(h3_cli_t *c, int timeout_ms) {
    struct pollfd pfds[3];
    nfds_t nfds = 0;
    int map[3];
    for (int i = 0; i < 3; i++) {
        if (c->fds[i] >= 0 && !(c->blackhole_c && i == 2)) {
            pfds[nfds].fd = c->fds[i];
            pfds[nfds].events = POLLIN;
            map[nfds] = i;
            nfds++; } }
    if (poll(pfds, nfds, timeout_ms) <= 0) {
        ngtcp2_conn_handle_expiry(c->conn, now_ns());
        return 0; }
    uint8_t buf[4096];
    for (nfds_t i = 0; i < nfds; i++) {
        if (!(pfds[i].revents & POLLIN)) continue;
        struct sockaddr_storage src;
        socklen_t slen = sizeof(src);
        ssize_t n = recvfrom(pfds[i].fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &slen);
        if (n <= 0) continue;
        int idx = map[i];
        if (idx == 2) c->bytes_c_recv += (size_t)n;
        ngtcp2_path path;
        path.local.addr = (struct sockaddr *)&c->locals[idx];
        path.local.addrlen = c->local_lens[idx];
        path.remote.addr = (struct sockaddr *)&src;
        path.remote.addrlen = slen;
        ngtcp2_pkt_info pi = {0};
        if (ngtcp2_conn_read_pkt(c->conn, &path, &pi, buf, (size_t)n, now_ns()) != 0) {
            fprintf(stderr, "writev: %s\n", ngtcp2_strerror((int)n));
            return -1; } }
    return 0; }
static int submit_get(h3_cli_t *c, const char *path, int64_t *out_sid) {
    int64_t sid = -1;
    if (ngtcp2_conn_open_bidi_stream(c->conn, &sid, NULL) != 0) return -1;
    nghttp3_nv nva[] = {
        {(uint8_t *)":method", (uint8_t *)"GET", 7, 3, NGHTTP3_NV_FLAG_NONE},
        {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, NGHTTP3_NV_FLAG_NONE},
        {(uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, NGHTTP3_NV_FLAG_NONE},
        {(uint8_t *)":path", (uint8_t *)path, 5, strlen(path), NGHTTP3_NV_FLAG_NONE}, };
    if (nghttp3_conn_submit_request(c->h3, sid, nva, 4, NULL, NULL) != 0) return -1;
    find_stream(c, sid);
    *out_sid = sid;
    return 0; }
static int init_conn(h3_cli_t *c, const char *host, const char *port, const char *alpn) {
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_DGRAM}, *res = NULL;
    if (getaddrinfo(host, port, &hints, &res) != 0) return -1;
    memcpy(&c->peer, res->ai_addr, res->ai_addrlen);
    c->peer_len = res->ai_addrlen;
    freeaddrinfo(res);
    for (int i = 0; i < 3; i++) {
        c->fds[i] = bind_udp(&c->locals[i], &c->local_lens[i]);
        if (c->fds[i] < 0) return -1; }
    c->sctx = SSL_CTX_new(TLS_client_method());
    if (!c->sctx) return -1;
    SSL_CTX_set_session_cache_mode(c->sctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(c->sctx, new_session_cb);
    c->ssl = SSL_new(c->sctx);
    if (!c->ssl || ngtcp2_crypto_ossl_configure_client_session(c->ssl) != 0) return -1;
    static ngtcp2_crypto_conn_ref ref;
    ref.get_conn = get_conn_cb;
    ref.user_data = c;
    SSL_set_app_data(c->ssl, &ref);
    if (c->ticket && c->ticket_len > 0) {
        const uint8_t *p = c->ticket;
        SSL_SESSION *sess = d2i_SSL_SESSION(NULL, &p, (long)c->ticket_len);
        if (sess) {
            SSL_set_session(c->ssl, sess);
            SSL_SESSION_free(sess); } }
    uint8_t alpn_wire[32];
    size_t alen = strlen(alpn);
    alpn_wire[0] = (uint8_t)alen;
    memcpy(alpn_wire + 1, alpn, alen);
    SSL_set_alpn_protos(c->ssl, alpn_wire, (unsigned int)(alen + 1));
    SSL_set_tlsext_host_name(c->ssl, host);
    SSL_set_connect_state(c->ssl);
    ngtcp2_crypto_ossl_ctx_new(&c->ossl, c->ssl);
    ngtcp2_cid dcid, scid;
    RAND_bytes(dcid.data, 16);
    dcid.datalen = 16;
    RAND_bytes(scid.data, 16);
    scid.datalen = 16;
    ngtcp2_callbacks cb = {
        .client_initial = ngtcp2_crypto_client_initial_cb,
        .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
        .recv_retry = ngtcp2_crypto_recv_retry_cb,
        .encrypt = ngtcp2_crypto_encrypt_cb,
        .decrypt = ngtcp2_crypto_decrypt_cb,
        .hp_mask = ngtcp2_crypto_hp_mask_cb,
        .recv_stream_data = recv_stream_cb,
        .acked_stream_data_offset = acked_stream_cb,
        .handshake_completed = hs_completed_cb,
        .get_new_connection_id = get_new_cid_cb,
        .update_key = ngtcp2_crypto_update_key_cb,
        .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
        .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
        .get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb,
        .rand = rand_cb, };
    ngtcp2_settings st;
    ngtcp2_settings_default(&st);
    st.initial_ts = now_ns();
    ngtcp2_transport_params tp;
    ngtcp2_transport_params_default(&tp);
    tp.initial_max_streams_bidi = 16;
    tp.initial_max_streams_uni = 16;
    tp.initial_max_stream_data_bidi_local = 1048576;
    tp.initial_max_stream_data_bidi_remote = 1048576;
    tp.initial_max_stream_data_uni = 32768;
    tp.initial_max_data = 2097152;
    tp.active_connection_id_limit = 8;
    ngtcp2_path path = {
        .local = {(struct sockaddr *)&c->locals[0], c->local_lens[0]},
        .remote = {(struct sockaddr *)&c->peer, c->peer_len}, };
    if (ngtcp2_conn_client_new(&c->conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1, &cb, &st, &tp,
            NULL, c) != 0)
        return -1;
    ngtcp2_conn_set_tls_native_handle(c->conn, c->ossl);
    return 0; }
static void run_loop(h3_cli_t *c, int64_t sid, const char *mode) {
    for (int iter = 0; iter < 400; iter++) {
        if (flush_tx(c) != 0) break;
        if (drain_rx(c, 15) != 0) break;
        h3_stream_t *s = find_stream(c, sid);
        if (s && !c->migrated && c->migrate_at > 0 && s->body_len >= (size_t)c->migrate_at) {
            c->migrated = 1;
            c->active_fd = 1;
            if (strcmp(mode, "migrate") == 0 || strcmp(mode, "combo") == 0) {
                ngtcp2_path np = {
                    .local = {(struct sockaddr *)&c->locals[1], c->local_lens[1]},
                    .remote = {(struct sockaddr *)&c->peer, c->peer_len}, };
                ngtcp2_conn_initiate_immediate_migration(c->conn, &np, now_ns()); } else if (strcmp(mode, "nat_rebind") == 0) {
                c->fds[0] = c->fds[1];
                c->locals[0] = c->locals[1];
                c->local_lens[0] = c->local_lens[1]; } else if (strcmp(mode, "blackhole") == 0) {
                c->blackhole_c = 1;
                c->active_fd = 0;
                uint8_t probe[64] = {0x40};
                sendto(c->fds[2], probe, sizeof(probe), 0, (struct sockaddr *)&c->peer, c->peer_len);
                c->bytes_c_sent += sizeof(probe); } }
        if (s && c->key_update_at > 0 && c->key_updates_sent < 2 &&
            s->body_len >= (size_t)c->key_update_at * (size_t)(c->key_updates_sent + 1)) {
            if (ngtcp2_conn_initiate_key_update(c->conn, now_ns()) == 0) c->key_updates_sent++; }
        if (s && s->done) break; } }
int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *host = argv[1], *port = argv[2], *mode = argv[3];
    const char *path = argc > 4 ? argv[4] : "/blob32k";
    h3_cli_t c;
    memset(&c, 0, sizeof(c));
    c.fds[0] = c.fds[1] = c.fds[2] = -1;
    if (strcmp(mode, "migrate") == 0 || strcmp(mode, "nat_rebind") == 0 ||
        strcmp(mode, "blackhole") == 0 || strcmp(mode, "combo") == 0) {
        c.migrate_at = 4096; }
    if (strcmp(mode, "key_update") == 0 || strcmp(mode, "combo") == 0) {
        c.key_update_at = 8192; }
    if (init_conn(&c, host, port, "h3") != 0) { fprintf(stderr, "init_conn\n"); return 1; }
    for (int i = 0; i < 100 && !c.hs_done; i++) {
        if (flush_tx(&c) != 0) { fprintf(stderr, "hs flush_tx\n"); return 1; }
        if (drain_rx(&c, 20) != 0) { fprintf(stderr, "hs drain_rx\n"); return 1; } }
    if (!c.hs_done) { fprintf(stderr, "hs timeout\n"); return 1; }
    const ngtcp2_transport_params *rtp = ngtcp2_conn_get_remote_transport_params(c.conn);
    int disable_mig = rtp ? (int)rtp->disable_active_migration : -1;
    int64_t sid1 = -1, sid2 = -1;
    if (submit_get(&c, path, &sid1) != 0) return 1;
    run_loop(&c, sid1, mode);
    if (submit_get(&c, "/ok", &sid2) != 0) return 1;
    run_loop(&c, sid2, "none");
    h3_stream_t *s1 = find_stream(&c, sid1), *s2 = find_stream(&c, sid2);
    printf("{\"status1\":%d,\"len1\":%zu,\"status2\":%d,\"len2\":%zu,\"disable_mig\":%d,\"key_flips\":%d,\"c_recv\":%zu,\"c_sent\":%zu}\n",
        s1 ? s1->status : 0, s1 ? s1->body_len : 0, s2 ? s2->status : 0, s2 ? s2->body_len : 0,
        disable_mig, c.key_flips, c.bytes_c_recv, c.bytes_c_sent);
    return (s1 && s1->done && s2 && s2->done) ? 0 : 1; }
