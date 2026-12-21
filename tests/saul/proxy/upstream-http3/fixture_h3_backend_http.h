#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#define MAX_CONNS 64
#define MAX_STREAMS 128
static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

static ngtcp2_tstamp now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ngtcp2_tstamp)ts.tv_sec * 1000000000ULL + (ngtcp2_tstamp)ts.tv_nsec;
}

typedef struct stream_s {
    int in_use, delay_ms, submitted, is_trailers;
    int64_t id;
    char path[256], method[16];
    uint8_t *req_body, *resp_body;
    size_t req_len, req_cap, resp_len, resp_off;
    ngtcp2_tstamp ready_ns;
} stream_t;

typedef struct conn_s {
    int in_use;
    ngtcp2_conn *qconn;
    nghttp3_conn *h3conn;
    SSL *ssl;
    ngtcp2_crypto_conn_ref conn_ref;
    struct sockaddr_storage peer;
    socklen_t peer_len;
    ngtcp2_cid scid, odcid;
    stream_t streams[MAX_STREAMS];
} conn_t;

static struct {
    int fd;
    SSL_CTX *ssl_ctx;
    conn_t conns[MAX_CONNS];
    uint64_t total_conns, total_streams;
    uint64_t ect0_pkts, ect1_pkts, ce_pkts;
} g;

static ngtcp2_conn *get_qconn(ngtcp2_crypto_conn_ref *ref) {
    return ((conn_t *)ref->user_data)->qconn;
}

static void rand_cb(uint8_t *d, size_t l, const ngtcp2_rand_ctx *c) {
    (void)c;
    RAND_bytes(d, (int)l);
}

static int get_new_cid_cb(ngtcp2_conn *c, ngtcp2_cid *cid, uint8_t *t, size_t l, void *ud) {
    (void)c;
    (void)ud;
    RAND_bytes(cid->data, (int)l);
    cid->datalen = l;
    RAND_bytes(t, NGTCP2_STATELESS_RESET_TOKENLEN);
    return 0;
}

static stream_t *find_stream(conn_t *c, int64_t id, int create) {
    stream_t *free_s = NULL;
    for (int i = 0; i < MAX_STREAMS; i++) {
        if (c->streams[i].in_use && c->streams[i].id == id) {
            return &c->streams[i];
        }
        if (!c->streams[i].in_use && !free_s) {
            free_s = &c->streams[i];
        }
    }
    if (!create || !free_s) {
        return NULL;
    }
    memset(free_s, 0, sizeof(*free_s));
    free_s->in_use = 1;
    free_s->id = id;
    g.total_streams++;
    return free_s;
}

static nghttp3_ssize read_data_cb(nghttp3_conn *hc, int64_t sid, nghttp3_vec *vec, size_t veccnt,
    uint32_t *pflags, void *ud, void *sud) {
    (void)hc;
    (void)sid;
    (void)sud;
    stream_t *s = find_stream((conn_t *)ud, sid, 0);
    if (!s || veccnt == 0) {
        *pflags |= NGHTTP3_DATA_FLAG_EOF;
        return 0;
    }
    if (s->resp_off < s->resp_len) {
        vec[0].base = s->resp_body + s->resp_off;
        vec[0].len = s->resp_len - s->resp_off;
        s->resp_off = s->resp_len;
        if (!s->is_trailers) {
            *pflags |= NGHTTP3_DATA_FLAG_EOF;
        }
        return 1;
    }
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    if (s->is_trailers) {
        nghttp3_nv tr[] = { { (uint8_t *)"x-trailer", (uint8_t *)"yes", 9, 3, 0 } };
        nghttp3_conn_submit_trailers(hc, sid, tr, 1);
    }
    return 0;
}

static void submit_response(conn_t *c, stream_t *s) {
    s->submitted = 1;
    if (strcmp(s->path, "/fallback") == 0) {
        nghttp3_conn_close_stream(c->h3conn, s->id, 0x0110);
        return;
    }
    if (strcmp(s->path, "/early") == 0) {
        nghttp3_nv eh[] = {
            { (uint8_t *)":status", (uint8_t *)"103", 7, 3, 0 },
            { (uint8_t *)"link", (uint8_t *)"</style.css>; rel=preload", 4, 25, 0 },
        };
        nghttp3_conn_submit_info(c->h3conn, s->id, eh, 2);
    }
    if (strcmp(s->path, "/goaway") == 0) {
        nghttp3_conn_submit_shutdown_notice(c->h3conn);
        nghttp3_conn_shutdown(c->h3conn);
    }
    char buf[512];
    if (strcmp(s->path, "/stats") == 0) {
        int n = snprintf(buf, sizeof(buf),
            "{\"connections\":%llu,\"streams\":%llu,\"ecn_ect0_packets\":%llu,"
            "\"ecn_ect1_packets\":%llu,\"ecn_ce_packets\":%llu}\n",
            (unsigned long long)g.total_conns, (unsigned long long)g.total_streams,
            (unsigned long long)g.ect0_pkts, (unsigned long long)g.ect1_pkts,
            (unsigned long long)g.ce_pkts);
        s->resp_body = (uint8_t *)malloc((size_t)n);
        memcpy(s->resp_body, buf, (size_t)n);
        s->resp_len = (size_t)n;
    } else if (strcmp(s->path, "/echo") == 0 && s->req_len > 0) {
        s->resp_body = (uint8_t *)malloc(s->req_len);
        memcpy(s->resp_body, s->req_body, s->req_len);
        s->resp_len = s->req_len;
    } else if (strcmp(s->path, "/trailers") == 0) {
        s->is_trailers = 1;
        s->resp_body = (uint8_t *)strdup("trailer-body\n");
        s->resp_len = 13;
    } else {
        const char *msg = strncmp(s->path, "/delay", 6) == 0
                              ? "delayed\n"
                              : (strcmp(s->path, "/goaway") == 0
                                        ? "goaway\n"
                                        : (strcmp(s->path, "/early") == 0 ? "early-ok\n" : "ok\n"));
        s->resp_body = (uint8_t *)strdup(msg);
        s->resp_len = strlen(msg);
    }
    nghttp3_nv hdrs[] = {
        { (uint8_t *)":status", (uint8_t *)"200", 7, 3, 0 },
        { (uint8_t *)"content-type", (uint8_t *)"text/plain", 12, 10, 0 },
    };
    nghttp3_data_reader dr = { read_data_cb };
    nghttp3_conn_submit_response(c->h3conn, s->id, hdrs, 2, &dr);
}

static int h3_recv_header_cb(nghttp3_conn *hc, int64_t sid, int32_t tok, nghttp3_rcbuf *name,
    nghttp3_rcbuf *val, uint8_t flags, void *ud, void *sud) {
    (void)hc;
    (void)tok;
    (void)flags;
    (void)sud;
    stream_t *s = find_stream((conn_t *)ud, sid, 1);
    if (!s) {
        return 0;
    }
    nghttp3_vec nv = nghttp3_rcbuf_get_buf(name);
    nghttp3_vec vv = nghttp3_rcbuf_get_buf(val);
    if (nv.len == 5 && memcmp(nv.base, ":path", 5) == 0) {
        size_t n = vv.len < sizeof(s->path) - 1 ? vv.len : sizeof(s->path) - 1;
        memcpy(s->path, vv.base, n);
        s->path[n] = '\0';
        const char *q = strstr(s->path, "ms=");
        if (q) {
            s->delay_ms = atoi(q + 3);
        }
    } else if (nv.len == 7 && memcmp(nv.base, ":method", 7) == 0) {
        size_t n = vv.len < sizeof(s->method) - 1 ? vv.len : sizeof(s->method) - 1;
        memcpy(s->method, vv.base, n);
        s->method[n] = '\0';
    }
    return 0;
}

static int h3_recv_data_cb(
    nghttp3_conn *hc, int64_t sid, const uint8_t *data, size_t datalen, void *ud, void *sud) {
    (void)hc;
    (void)sud;
    stream_t *s = find_stream((conn_t *)ud, sid, 1);
    if (!s || datalen == 0) {
        return 0;
    }
    if (s->req_len + datalen > s->req_cap) {
        s->req_cap = (s->req_len + datalen) * 2 + 64;
        s->req_body = (uint8_t *)realloc(s->req_body, s->req_cap);
    }
    memcpy(s->req_body + s->req_len, data, datalen);
    s->req_len += datalen;
    return 0;
}

static int h3_end_stream_cb(nghttp3_conn *hc, int64_t sid, void *ud, void *sud) {
    (void)hc;
    (void)sud;
    conn_t *c = (conn_t *)ud;
    stream_t *s = find_stream(c, sid, 1);
    if (!s) {
        return 0;
    }
    if (s->delay_ms > 0) {
        s->ready_ns = now_ns() + (ngtcp2_tstamp)s->delay_ms * 1000000ULL;
    } else {
        submit_response(c, s);
    }
    return 0;
}
