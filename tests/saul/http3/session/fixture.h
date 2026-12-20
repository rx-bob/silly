#ifndef H3_FIXTURE_H
#define H3_FIXTURE_H

#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/ssl.h>
#include <sys/socket.h>

#define MAX_STREAMS 8

typedef struct {
    int64_t id;
    int status;
    size_t body_len;
    int done;
    uint64_t app_err;
} h3_stream_res_t;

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
    int closed;
    uint64_t app_err;
    int got_goaway;
    int64_t reset_sid;
    uint64_t reset_err;
    h3_stream_res_t streams[MAX_STREAMS];
    size_t nstreams;
    const char *post_body;
    size_t post_len, post_off;
} h3_cli_t;

ngtcp2_tstamp now_ns(void);
h3_stream_res_t *find_stream(h3_cli_t *c, int64_t id);
int cli_connect(h3_cli_t *c, const char *host, const char *port);
int setup_h3(h3_cli_t *c);
int step_io(h3_cli_t *c, int timeout_ms);
int wait_handshake(h3_cli_t *c);
int send_raw_stream(h3_cli_t *c, int64_t sid, const uint8_t *data, size_t len, int fin);
void cli_free(h3_cli_t *c);
int submit_req(h3_cli_t *c, const char *method, const char *path,
               const char *body, int64_t *out_sid);

#endif
