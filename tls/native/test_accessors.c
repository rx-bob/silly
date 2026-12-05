/* Test-only read-only accessors. This file is linked beside server_tls.c by
 * fixture builds and by the Saul replay, never by the shipped tls package, so
 * fixture symbols and the TLS 1.3 fallbacks stay out of production. */
#include <openssl/ssl.h>
#include <stdint.h>
#include <string.h>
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

/* Generation of a configured cipher, classified as the policy boundary does:
 * the provider's TLS 1.3 suites against every other entry. */
static int64_t cipher_generation(const SSL_CIPHER *cipher) {
    const char *version = cipher ? SSL_CIPHER_get_version(cipher) : NULL;
    return version && strcmp(version, "TLSv1.3") == 0 ? 2 : 1;
}

/* Test-only read-back of the suites a prepared context would negotiate in one
 * generation, in the context's own order. The replay compares this against the
 * requested list so a published context cannot quietly widen it. */
int64_t silly_tls_context_cipher_count(int64_t handle, int64_t generation) {
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)handle;
    STACK_OF(SSL_CIPHER) *stack = ctx ? SSL_CTX_get_ciphers(ctx) : NULL;
    int64_t count = 0;
    for (int i = 0; stack && i < sk_SSL_CIPHER_num(stack); ++i) {
        if (cipher_generation(sk_SSL_CIPHER_value(stack, i)) == generation) count++;
    }
    return count;
}

int64_t silly_tls_context_ciphers_match(int64_t handle, int64_t generation, tls_bytes requested) {
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)handle;
    STACK_OF(SSL_CIPHER) *stack = ctx ? SSL_CTX_get_ciphers(ctx) : NULL;
    int64_t start = 0;
    for (int i = 0; stack && i < sk_SSL_CIPHER_num(stack); ++i) {
        const SSL_CIPHER *cipher = sk_SSL_CIPHER_value(stack, i);
        if (cipher_generation(cipher) != generation) continue;
        const char *name = SSL_CIPHER_get_name(cipher);
        if (!name) continue;
        int64_t end = start;
        while (end < requested.len && requested.data[end] != ':') end++;
        size_t length = strlen(name);
        if (end == start || (int64_t)length != end - start ||
            memcmp(requested.data + start, name, length) != 0) return 0;
        start = end < requested.len ? end + 1 : end;
    }
    return start == requested.len ? 1 : 0;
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

static int stack_has(SSL_CTX *ctx, const char *name) {
    STACK_OF(SSL_CIPHER) *stack = SSL_CTX_get_ciphers(ctx);
    for (int i = 0; stack && i < sk_SSL_CIPHER_num(stack); ++i) {
        const char *each = SSL_CIPHER_get_name(sk_SSL_CIPHER_value(stack, i));
        if (each && strcmp(each, name) == 0) return 1;
    }
    return 0;
}

/* Whether the linked library can configure this exact name for a generation.
 * The fixture asks before asserting an optional suite such as an AEGIS name. */
int64_t silly_tls_suite_supported(const char *name, int64_t generation) {
    if (!name || !*name) return 0;
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return 0;
    int configured = 0;
    if (generation == 2) {
#if defined(TLS1_3_VERSION)
        configured = SSL_CTX_set_ciphersuites(ctx, name) == 1;
#endif
    } else {
        configured = SSL_CTX_set_cipher_list(ctx, name) == 1;
    }
    int supported = configured && stack_has(ctx, name);
    SSL_CTX_free(ctx);
    return supported ? 1 : 0;
}

/* Slice form for the Goose replay, whose slices are not NUL-terminated. The
 * capability tables probe their second suite per generation through this. */
int64_t silly_tls_suite_supported_slice(tls_bytes name, int64_t generation) {
    if (!name.data || name.len <= 0 || name.len >= 128) return 0;
    char buffer[128];
    memcpy(buffer, name.data, (size_t)name.len);
    buffer[name.len] = 0;
    return silly_tls_suite_supported(buffer, generation);
}
