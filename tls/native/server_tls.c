#include <openssl/ssl.h>
#include "session_budget.h"
#include "session_internal.h"
#include <openssl/err.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <errno.h>
#include <sys/socket.h>
#include "../../native/tls_provider.h"

/* Handles are owner-confined native pointers, never descriptors. */
static char *path_copy(tls_bytes s) {
    if (!s.data || s.len <= 0 || (uint64_t)s.len >= SIZE_MAX || memchr(s.data, 0, (size_t)s.len)) return NULL;
    char *p = malloc((size_t)s.len + 1);
    if (p) { memcpy(p, s.data, (size_t)s.len); p[s.len] = 0; }
    return p;
}
static int reject_password(char *buf, int size, int rwflag, void *userdata) {
    (void)buf; (void)size; (void)rwflag; (void)userdata; return 0;
}
static int select_alpn(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                       const unsigned char *in, unsigned int len, void *arg) {
    (void)ssl; (void)arg;
    for (unsigned int i = 0; i < len;) {
        unsigned int n = in[i++];
        if (n > len - i) return SSL_TLSEXT_ERR_ALERT_FATAL;
        if (n == 8 && memcmp(in + i, "http/1.1", 8) == 0) {
            *out = in + i; *outlen = 8; return SSL_TLSEXT_ERR_OK;
        }
        i += n;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}
/* Startup-only policy builder. Later releases extend the same struct with
 * cipher lists, key-exchange groups and an ordering preference. The startup
 * diagnostic layout (tls_policy_error) and the entry points are declared once
 * in native/tls_provider.h. */
typedef struct {
    int64_t minimum;
    int64_t maximum;
} tls_policy;

/* Codes 0-5 stay stable for later policy dimensions; 6 reports a provider
 * initialization failure that the caller cannot repair from its own input. */
#define POLICY_FIELD_NONE 0
#define POLICY_FIELD_CREDENTIAL 1
#define POLICY_FIELD_VERSION 2
#define POLICY_FIELD_INTERNAL 6

/* Codes: 0 omitted, 1 TLS 1.2, 2 TLS 1.3. */
int64_t silly_tls_policy_new(void) {
    return (int64_t)(intptr_t)calloc(1, sizeof(tls_policy));
}
void silly_tls_policy_free(int64_t handle) {
    free((tls_policy *)(intptr_t)handle);
}
void silly_tls_policy_versions(int64_t handle, int64_t minimum, int64_t maximum) {
    tls_policy *policy = (tls_policy *)(intptr_t)handle;
    if (!policy) return;
    policy->minimum = minimum;
    policy->maximum = maximum;
}

/* The linked provider decides its own maximum; TLS 1.3 is the ceiling when
 * the headers expose it, otherwise TLS 1.2 is both floor and ceiling. */
static int64_t provider_maximum(void) {
#if defined(TLS_MAX_VERSION)
    return (int64_t)TLS_MAX_VERSION;
#elif defined(TLS1_3_VERSION)
    return (int64_t)TLS1_3_VERSION;
#else
    return (int64_t)TLS1_2_VERSION;
#endif
}
static int policy_codes_valid(const tls_policy *policy) {
    if (!policy) return 1;
    if (policy->minimum < 0 || policy->minimum > 2 || policy->maximum < 0 || policy->maximum > 2) return 0;
#if defined(TLS1_3_VERSION)
    return 1;
#else
    return policy->minimum != 2 && policy->maximum != 2;
#endif
}
/* An omitted minimum keeps the TLS 1.2 floor. */
static int64_t policy_minimum(const tls_policy *policy) {
#if defined(TLS1_3_VERSION)
    if (policy && policy->minimum == 2) return (int64_t)TLS1_3_VERSION;
#else
    (void)policy;
#endif
    return (int64_t)TLS1_2_VERSION;
}
/* An omitted maximum resolves to the provider maximum. */
static int64_t policy_maximum(const tls_policy *policy) {
    if (policy) {
        if (policy->maximum == 1) return (int64_t)TLS1_2_VERSION;
#if defined(TLS1_3_VERSION)
        if (policy->maximum == 2) return (int64_t)TLS1_3_VERSION;
#endif
    }
    return provider_maximum();
}

/* A zero handle always carries a diagnostic: the policy dimension that failed
 * (version, credential, or internal provider initialization). Messages are
 * deliberately generic and contain no paths or key material. */
int64_t silly_tls_context_create_policy(int64_t handle, tls_bytes chain, tls_bytes key,
    tls_policy_error *error) {
    const tls_policy *policy = (const tls_policy *)(intptr_t)handle;
    int64_t maximum_provider = provider_maximum();
    int64_t minimum = policy_minimum(policy);
    int64_t maximum = policy_maximum(policy);
    int64_t field = POLICY_FIELD_NONE;
    char *c = NULL, *k = NULL;
    SSL_CTX *ctx = NULL;
    if (error) { error->field = POLICY_FIELD_NONE; error->index = -1; }
    /* Reject an unsatisfiable or unsupported range before any context work. */
    if (!policy_codes_valid(policy) || minimum > maximum ||
        minimum > maximum_provider || maximum > maximum_provider) {
        if (error) error->field = POLICY_FIELD_VERSION;
        return 0;
    }
    if (!tls_budget_init()) { field = POLICY_FIELD_INTERNAL; goto fail; }
    c = path_copy(chain); k = path_copy(key);
    if (!c || !k) { field = POLICY_FIELD_CREDENTIAL; goto fail; }
    ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) { field = POLICY_FIELD_INTERNAL; goto fail; }
    SSL_CTX_set_default_passwd_cb(ctx, reject_password);
    if (SSL_CTX_set_min_proto_version(ctx, (int)minimum) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, (int)maximum) != 1) {
        field = POLICY_FIELD_VERSION;
        goto fail;
    }
    if (SSL_CTX_use_certificate_chain_file(ctx, c) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, k, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        field = POLICY_FIELD_CREDENTIAL;
        goto fail;
    }
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_alpn_select_cb(ctx, select_alpn, NULL);
    free(c); free(k); return (int64_t)(intptr_t)ctx;
fail:
    if (error) error->field = field;
    SSL_CTX_free(ctx); free(c); free(k); return 0;
}
/* The two-argument entry point keeps its signature and applies the defaults. */
int64_t silly_tls_context_create(tls_bytes chain, tls_bytes key) {
    tls_policy_error ignored;
    return silly_tls_context_create_policy(0, chain, key, &ignored);
}
void silly_tls_context_free(int64_t handle) { SSL_CTX_free((SSL_CTX *)(intptr_t)handle); }
static int bio_create(BIO *b) { BIO_set_init(b, 1); BIO_set_data(b, NULL); return 1; }
static int bio_destroy(BIO *b) { if (b) BIO_set_init(b, 0); return 1; }
static int bio_read_socket(BIO *b, char *out, int len) {
    BIO_clear_retry_flags(b);
    int r = (int)recv((int)(intptr_t)BIO_get_data(b), out, (size_t)len, 0);
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) BIO_set_retry_read(b);
    return r;
}
static int bio_write_socket(BIO *b, const char *in, int len) {
    BIO_clear_retry_flags(b);
#ifdef MSG_NOSIGNAL
    int r = (int)send((int)(intptr_t)BIO_get_data(b), in, (size_t)len, MSG_NOSIGNAL);
#else
    int r = (int)send((int)(intptr_t)BIO_get_data(b), in, (size_t)len, 0);
#endif
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) BIO_set_retry_write(b);
    return r;
}
static long bio_control(BIO *b, int command, long number, void *ptr) {
    (void)b; (void)number; (void)ptr;
    return command == BIO_CTRL_FLUSH ? 1 : 0;
}
static int64_t create_ssl(int64_t context, int32_t fd) {
    if (!context || fd < 0) return 0;
    SSL *s = SSL_new((SSL_CTX *)(intptr_t)context);
    if (!s) return 0;
#ifdef SO_NOSIGPIPE
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0) { SSL_free(s); return 0; }
#endif
    BIO_METHOD *method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "silly socket");
    if (!method || !BIO_meth_set_create(method, bio_create) || !BIO_meth_set_destroy(method, bio_destroy) ||
        !BIO_meth_set_read(method, bio_read_socket) || !BIO_meth_set_write(method, bio_write_socket) ||
        !BIO_meth_set_ctrl(method, bio_control)) { BIO_meth_free(method); SSL_free(s); return 0; }
    BIO *bio = BIO_new(method);
    if (!bio) { BIO_meth_free(method); SSL_free(s); return 0; }
    BIO_set_data(bio, (void *)(intptr_t)fd);
    SSL_set_bio(s, bio, bio);
    /* Method outlives BIO: freed alongside session below. */
    if (!SSL_set_app_data(s, method)) {
        SSL_free(s);
        BIO_meth_free(method);
        return 0;
    }
    SSL_set_accept_state(s);
    return (int64_t)(intptr_t)s;
}
static void free_ssl(int64_t session) {
    SSL *s = (SSL *)(intptr_t)session;
    if (!s) return;
    BIO_METHOD *method = SSL_get_app_data(s);
    SSL_free(s);
    BIO_meth_free(method);
}

#define TLS_SESSION_LIMIT (1024 * 1024)

int64_t silly_tls_session_create_limited(int64_t context, int32_t fd, size_t limit) {
    if (!context || fd < 0 || limit <= sizeof(tls_session) + sizeof(struct tls_budget)) return 0;
    tls_session *session = calloc(1, sizeof(*session));
    struct tls_budget *budget = tls_take_account(limit - sizeof(*session) - sizeof(struct tls_budget));
    if (!session || !budget) {
        free(session);
        if (budget) tls_return_account(budget);
        return 0;
    }
    session->budget = budget;
    tls_current_budget = budget;
    session->ssl = create_ssl(context, fd);
    if (!session->ssl) {
        tls_current_budget = NULL;
        tls_return_account(budget);
        free(session);
        return 0;
    }
    tls_current_budget = NULL;
    return (int64_t)(intptr_t)session;
}

int64_t silly_tls_session_create(int64_t context, int32_t fd) {
    return silly_tls_session_create_limited(context, fd, TLS_SESSION_LIMIT);
}

void silly_tls_session_free(int64_t h) {
    tls_session *session = (tls_session *)(intptr_t)h;
    if (!session) return;
    tls_current_budget = session->budget;
    free_ssl(session->ssl);
    tls_current_budget = NULL;
    tls_return_account(session->budget);
    free(session);
}

static int64_t session_ssl(int64_t h) {
    tls_session *session = (tls_session *)(intptr_t)h;
    return session ? session->ssl : 0;
}

/* Positive = bytes or operation complete, -1/-2 = want read/write, -3 = close_notify, -4 = fatal. */
static int64_t outcome(SSL *s, int result) {
    if (result > 0) return result;
    switch (SSL_get_error(s, result)) {
        case SSL_ERROR_WANT_READ: return -1;
        case SSL_ERROR_WANT_WRITE: return -2;
        case SSL_ERROR_ZERO_RETURN: return -3;
        default: return -4;
    }
}
static int64_t perform_handshake(int64_t h) { SSL *s = (SSL *)(intptr_t)h; if (!s) return -4; ERR_clear_error(); int r = SSL_accept(s); return outcome(s, r); }
static int64_t perform_read(int64_t h, tls_bytes b) {
    SSL *s = (SSL *)(intptr_t)h; if (!s || !b.data || b.len <= 0 || b.len > INT_MAX) return -4;
    ERR_clear_error(); int r = SSL_read(s, b.data, (int)b.len); return outcome(s, r);
}
static int64_t perform_write(int64_t h, tls_bytes b) {
    SSL *s = (SSL *)(intptr_t)h; if (!s || !b.data || b.len <= 0 || b.len > INT_MAX) return -4;
    ERR_clear_error(); int r = SSL_write(s, b.data, (int)b.len); return outcome(s, r);
}
static int64_t perform_close(int64_t h) {
    SSL *s = (SSL *)(intptr_t)h; if (!s) return -4;
    ERR_clear_error(); int r = SSL_shutdown(s);
    /* Zero means our close_notify was sent; waiting for the peer is not required. */
    if (r == 0) return 1;
    return outcome(s, r);
}
int64_t silly_tls_handshake(int64_t h) {
    if (!h) return -4;
    tls_current_budget = ((tls_session *)(intptr_t)h)->budget;
    int64_t result = perform_handshake(session_ssl(h));
    tls_current_budget = NULL;
    return result;
}
int64_t silly_tls_read(int64_t h, tls_bytes b) {
    if (!h) return -4;
    tls_current_budget = ((tls_session *)(intptr_t)h)->budget;
    int64_t result = perform_read(session_ssl(h), b);
    tls_current_budget = NULL;
    return result;
}
int64_t silly_tls_write(int64_t h, tls_bytes b) {
    if (!h) return -4;
    tls_current_budget = ((tls_session *)(intptr_t)h)->budget;
    int64_t result = perform_write(session_ssl(h), b);
    tls_current_budget = NULL;
    return result;
}
int64_t silly_tls_close(int64_t h) {
    if (!h) return -4;
    tls_current_budget = ((tls_session *)(intptr_t)h)->budget;
    int64_t result = perform_close(session_ssl(h));
    tls_current_budget = NULL;
    return result;
}
int64_t silly_tls_pending(int64_t h) { return h ? SSL_pending((SSL *)(intptr_t)session_ssl(h)) : 0; }
int64_t silly_tls_alpn(int64_t h) {
    if (!h) return -1;
    const unsigned char *p = NULL; unsigned int n = 0;
    SSL_get0_alpn_selected((SSL *)(intptr_t)session_ssl(h), &p, &n);
    return n == 8 && memcmp(p, "http/1.1", 8) == 0 ? 1 : 0;
}

/* Core dispatches through this table without linking OpenSSL itself. */
static int64_t table_read(int64_t h, uint8_t *p, int64_t n) {
    return silly_tls_read(h, (tls_bytes){p, n});
}
static int64_t table_write(int64_t h, const uint8_t *p, int64_t n) {
    return silly_tls_write(h, (tls_bytes){(uint8_t *)p, n});
}
static int64_t table_protocol(int64_t h) { return silly_tls_alpn(h) == 1 ? 2 : 1; }
static int64_t context_retain(int64_t context) {
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)context;
    return ctx && SSL_CTX_up_ref(ctx) == 1 ? context : 0;
}
int64_t silly_tls_dispatch(void) {
    static const struct silly_tls_dispatch table = { silly_tls_session_create, silly_tls_session_free,
        silly_tls_handshake, table_read, table_write, silly_tls_pending, table_protocol,
        silly_tls_close, context_retain, silly_tls_context_free, tls_inventory_fits };
    return (int64_t)(intptr_t)&table;
}
