#include <limits.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "../../../native/tls_provider.h"
#include "telemetry/tls_telemetry.h"

#define CLIENT_LRU_CAP 16

typedef struct {
    SSL_CTX *ctx;
    char *sni_host;
    bool verify;
    int64_t refs;
    pthread_mutex_t lock;
    SSL_SESSION *sessions[CLIENT_LRU_CAP];
    size_t count;
} silly_client_ctx;

static CRYPTO_ONCE client_slot_once = CRYPTO_ONCE_STATIC_INIT;
static int client_slot_index = -1;

static void init_client_slot(void) { client_slot_index = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, NULL); }
static int client_ctx_slot(void) {
    return CRYPTO_THREAD_run_once(&client_slot_once, init_client_slot) ? client_slot_index : -1;
}

static char *dup_tls_bytes(tls_bytes s) {
    if (!s.data || s.len <= 0 || memchr(s.data, 0, (size_t)s.len)) {
        return NULL;
    }
    char *p = malloc((size_t)s.len + 1);
    if (p) {
        memcpy(p, s.data, (size_t)s.len);
        p[s.len] = 0;
    }
    return p;
}

static int client_new_session_cb(SSL *ssl, SSL_SESSION *sess) {
    int slot = client_ctx_slot();
    silly_client_ctx *c = slot >= 0 ? SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), slot) : NULL;
    if (!c || !sess) {
        return 0;
    }
    pthread_mutex_lock(&c->lock);
    if (c->count == CLIENT_LRU_CAP) {
        SSL_SESSION_free(c->sessions[--c->count]);
    }
    if (c->count > 0) {
        memmove(&c->sessions[1], &c->sessions[0], c->count * sizeof(SSL_SESSION *));
    }
    c->sessions[0] = sess;
    c->count++;
    pthread_mutex_unlock(&c->lock);
    return 1;
}

static int64_t client_outcome(SSL *s, int r) {
    if (r > 0) { return r; }
    int e = SSL_get_error(s, r);
    return e == SSL_ERROR_WANT_READ ? -1 : e == SSL_ERROR_WANT_WRITE ? -2 : e == SSL_ERROR_ZERO_RETURN ? -3 : -4;
}

static int64_t client_create(int64_t context, int32_t fd) {
    silly_client_ctx *c = (silly_client_ctx *)(intptr_t)context;
    SSL *ssl = (c && fd >= 0) ? SSL_new(c->ctx) : NULL;
    if (!ssl) {
        return 0;
    }
    SSL_set_connect_state(ssl);
    SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    if ((c->sni_host && c->sni_host[0] &&
            (SSL_set_tlsext_host_name(ssl, c->sni_host) != 1 ||
                (c->verify && SSL_set1_host(ssl, c->sni_host) != 1))) ||
        SSL_set_fd(ssl, fd) != 1) {
        SSL_free(ssl);
        return 0;
    }
    pthread_mutex_lock(&c->lock);
    if (c->count > 0) {
        SSL_set_session(ssl, c->sessions[0]);
    }
    pthread_mutex_unlock(&c->lock);
    return (int64_t)(intptr_t)ssl;
}

static void client_release(int64_t session) { SSL_free((SSL *)(intptr_t)session); }

static int64_t client_handshake(int64_t session) {
    SSL *s = (SSL *)(intptr_t)session;
    if (!s) { return -4; }
    ERR_clear_error();
    return client_outcome(s, SSL_connect(s));
}

static int64_t client_read(int64_t session, uint8_t *bytes, int64_t len) {
    SSL *s = (SSL *)(intptr_t)session;
    if (!s || !bytes || len <= 0 || len > INT_MAX) { return -4; }
    ERR_clear_error();
    return client_outcome(s, SSL_read(s, bytes, (int)len));
}
static int64_t client_write(int64_t session, const uint8_t *bytes, int64_t len) {
    SSL *s = (SSL *)(intptr_t)session;
    if (!s || !bytes || len <= 0 || len > INT_MAX) { return -4; }
    ERR_clear_error();
    return client_outcome(s, SSL_write(s, bytes, (int)len));
}

static int64_t client_pending(int64_t session) { return session ? SSL_pending((SSL *)(intptr_t)session) : 0; }

static int64_t client_protocol(int64_t session) {
    SSL *s = (SSL *)(intptr_t)session;
    const unsigned char *p = NULL;
    unsigned int n = 0;
    if (s) { SSL_get0_alpn_selected(s, &p, &n); }
    return (n == 8 && memcmp(p, "http/1.1", 8) == 0) ? SILLY_TLS_PROTOCOL_NEGOTIATED
                                                     : SILLY_TLS_PROTOCOL_FALLBACK;
}

static int64_t client_close(int64_t session) {
    SSL *s = (SSL *)(intptr_t)session;
    if (!s) { return -4; }
    ERR_clear_error();
    int r = SSL_shutdown(s);
    return r == 0 ? 1 : client_outcome(s, r);
}

static int64_t client_context_retain(int64_t context) {
    silly_client_ctx *c = (silly_client_ctx *)(intptr_t)context;
    if (!c) { return 0; }
    pthread_mutex_lock(&c->lock);
    c->refs++;
    pthread_mutex_unlock(&c->lock);
    return context;
}

static void client_context_release(int64_t context) {
    silly_client_ctx *c = (silly_client_ctx *)(intptr_t)context;
    if (!c) { return; }
    pthread_mutex_lock(&c->lock);
    int64_t left = --c->refs;
    pthread_mutex_unlock(&c->lock);
    if (left > 0) { return; }
    for (size_t i = 0; i < c->count; ++i) { SSL_SESSION_free(c->sessions[i]); }
    pthread_mutex_destroy(&c->lock);
    SSL_CTX_free(c->ctx);
    free(c->sni_host);
    free(c);
}

int64_t silly_tls_client_context_create(tls_bytes sni_host, tls_bytes ca_file, int64_t verify) {
    int slot = client_ctx_slot();
    silly_client_ctx *c = slot >= 0 ? calloc(1, sizeof *c) : NULL;
    if (!c) { return 0; }
    c->ctx = SSL_CTX_new(TLS_client_method());
    c->verify = verify != 0;
    c->refs = 1;
    pthread_mutex_init(&c->lock, NULL);
    if (!c->ctx || (sni_host.len > 0 && !(c->sni_host = dup_tls_bytes(sni_host)))) {
        client_context_release((int64_t)(intptr_t)c);
        return 0;
    }
    static const unsigned char alpn[] = "\x08http/1.1";
    SSL_CTX_set_min_proto_version(c->ctx, TLS1_2_VERSION);
    SSL_CTX_set_alpn_protos(c->ctx, alpn, sizeof(alpn) - 1);
    SSL_CTX_set_session_cache_mode(c->ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    SSL_CTX_set_ex_data(c->ctx, slot, c);
    SSL_CTX_sess_set_new_cb(c->ctx, client_new_session_cb);
    if (!c->verify) {
        SSL_CTX_set_verify(c->ctx, SSL_VERIFY_NONE, NULL);
        return (int64_t)(intptr_t)c;
    }
    SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER, NULL);
    char *path = ca_file.len > 0 ? dup_tls_bytes(ca_file) : NULL;
    int ok = ca_file.len > 0 ? (path && SSL_CTX_load_verify_locations(c->ctx, path, NULL) == 1)
                             : (SSL_CTX_set_default_verify_paths(c->ctx) == 1);
    free(path);
    if (!ok) {
        client_context_release((int64_t)(intptr_t)c);
        return 0;
    }
    return (int64_t)(intptr_t)c;
}

static int64_t client_telemetry(int64_t session, struct silly_tls_telemetry *out) {
    return silly_tls_fill_telemetry((SSL *)(intptr_t)session, out);
}

int64_t silly_tls_client_dispatch(void) {
    static const struct silly_tls_dispatch table = { client_create, client_release, client_handshake,
        client_read, client_write, client_pending, client_protocol, client_close,
        client_context_retain, client_context_release, NULL, NULL, NULL, NULL, NULL,
        client_telemetry };
    return (int64_t)(intptr_t)&table;
}
