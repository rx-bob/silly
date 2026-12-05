/* Test-only read-only accessors. This file is linked beside server_tls.c by
 * fixture builds and by the Saul replay, never by the shipped tls package, so
 * fixture symbols and the TLS 1.3 fallbacks stay out of production. */
#include <openssl/ssl.h>
#include <stdint.h>
#include "session_internal.h"
#include "test_accessors.h"

/* Mirrors the provider's version code space: 0 omitted, 1 TLS 1.2, 2 TLS 1.3. */
static int64_t version_code(int version) {
    if (version == TLS1_2_VERSION) return 1;
#if defined(TLS1_3_VERSION)
    if (version == TLS1_3_VERSION) return 2;
#endif
    return 0;
}

/* Mirrors provider_maximum() in server_tls.c, in policy codes. */
int64_t silly_tls_provider_max_version(void) {
#if defined(TLS_MAX_VERSION)
    return version_code(TLS_MAX_VERSION);
#elif defined(TLS1_3_VERSION)
    return 2;
#else
    return 1;
#endif
}

int64_t silly_tls_context_min_version(int64_t handle) {
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)handle;
    return ctx ? version_code(SSL_CTX_get_min_proto_version(ctx)) : 0;
}

int64_t silly_tls_context_max_version(int64_t handle) {
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)handle;
    return ctx ? version_code(SSL_CTX_get_max_proto_version(ctx)) : 0;
}

static SSL *session_ssl(int64_t handle) {
    tls_session *session = (tls_session *)(intptr_t)handle;
    return session ? (SSL *)(intptr_t)session->ssl : NULL;
}

const char *silly_tls_session_version_name(int64_t handle) {
    SSL *ssl = session_ssl(handle);
    return ssl ? SSL_get_version(ssl) : NULL;
}

const char *silly_tls_session_cipher_name(int64_t handle) {
    SSL *ssl = session_ssl(handle);
    const SSL_CIPHER *cipher = ssl ? SSL_get_current_cipher(ssl) : NULL;
    return cipher ? SSL_CIPHER_get_name(cipher) : NULL;
}

const char *silly_tls_session_group_name(int64_t handle) {
    SSL *ssl = session_ssl(handle);
#if defined(SSL_get_negotiated_group)
    if (!ssl) return NULL;
    int group = SSL_get_negotiated_group(ssl);
    return group > 0 ? SSL_group_to_name(ssl, group) : NULL;
#else
    (void)ssl;
    return NULL;
#endif
}
