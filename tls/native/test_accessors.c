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

/* The effective cipher selection preference of a prepared context. The policy
 * dimension is one provider option bit, so reading it back proves what the
 * builder applied without asserting anything about negotiation. */
int64_t silly_tls_context_server_preference(int64_t handle) {
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)handle;
    if (!ctx) return 0;
    return (SSL_CTX_get_options(ctx) & (uint64_t)SSL_OP_CIPHER_SERVER_PREFERENCE) != 0 ? 1 : 0;
}

/* The same bit on a fresh server context: the provider's own default, which an
 * omitted preference must leave in place. */
int64_t silly_tls_provider_server_preference(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return 0;
    int64_t bit = (SSL_CTX_get_options(ctx) & (uint64_t)SSL_OP_CIPHER_SERVER_PREFERENCE) != 0 ? 1 : 0;
    SSL_CTX_free(ctx);
    return bit;
}

/* The option word of a prepared context with the preference bit cleared. The
 * replay prepares all three modes and compares these words, so the only
 * difference an explicit preference may make is that one bit. */
int64_t silly_tls_context_options_without_preference(int64_t handle) {
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)handle;
    if (!ctx) return 0;
    return (int64_t)(SSL_CTX_get_options(ctx) & ~(uint64_t)SSL_OP_CIPHER_SERVER_PREFERENCE);
}

/* Position of one exact suite name in the context's applied list, or -1. */
static int cipher_position(SSL_CTX *ctx, const char *name) {
    STACK_OF(SSL_CIPHER) *stack = ctx ? SSL_CTX_get_ciphers(ctx) : NULL;
    for (int i = 0; stack && i < sk_SSL_CIPHER_num(stack); ++i) {
        const SSL_CIPHER *cipher = sk_SSL_CIPHER_value(stack, i);
        const char *entry = cipher ? SSL_CIPHER_get_name(cipher) : NULL;
        if (entry && strcmp(entry, name) == 0) return i;
    }
    return -1;
}

/* The provider's inherited preference order, measured: does the 256-bit suite of
 * each modeled generation precede its 128-bit sibling in a fresh default
 * context's applied list? The ordering model takes this as an input, because the
 * provider decides it and a different build may decide differently. A generation
 * the provider does not apply is ignored; with no modeled pair present the
 * provider cannot be called wide-first. */
int64_t silly_tls_provider_default_wide_first(void) {
    static const char *const widths[2][2] = {
        { "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-AES128-GCM-SHA256" },
        { "TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256" },
    };
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return 0;
    int decided = 0;
    int wide = 1;
    for (int pair = 0; pair < 2; ++pair) {
        int wide_at = cipher_position(ctx, widths[pair][0]);
        int narrow_at = cipher_position(ctx, widths[pair][1]);
        if (wide_at < 0 || narrow_at < 0) continue;
        decided = 1;
        if (narrow_at < wide_at) wide = 0;
    }
    SSL_CTX_free(ctx);
    return decided ? wide : 0;
}

static SSL *session_ssl(int64_t handle) {
    tls_session *session = (tls_session *)(intptr_t)handle;
    return session ? (SSL *)(intptr_t)session->ssl : NULL;
}

const char *silly_tls_session_server_name(int64_t handle) {
    SSL *ssl = session_ssl(handle);
    const char *name = ssl ? SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name) : NULL;
    return name && *name ? name : NULL;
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

/* An entry the builder's fallback also refuses: a leading optional or
 * expression marker, a separator or an embedded NUL is not an exact name. */
static int group_name_malformed(tls_bytes name) {
    switch (name.data[0]) {
        case '?': case '*': case '-': case '+': case '!': case '@': case '=': return 1;
        default: break;
    }
    for (int64_t i = 0; i < name.len; ++i) {
        char byte = name.data[i];
        if (byte == 0 || byte == ' ' || byte == '\t' || byte == '\r' || byte == '\n') return 1;
    }
    return 0;
}

/* Whether the linked library implements this exact group name, resolved the way
 * the policy builder does: ASCII case-insensitively against the provider's
 * implemented names, so a hybrid group is asserted only when it exists. Providers
 * without the implemented-group list answer through a scratch configuration,
 * which is the builder's own fallback. */
int64_t silly_tls_group_supported(tls_bytes name) {
    if (!name.data || name.len <= 0 || name.len >= 128 || group_name_malformed(name)) return 0;
#if defined(SSL_CTRL_GET0_IMPLEMENTED_GROUPS)
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return 0;
    STACK_OF(OPENSSL_CSTRING) *names = sk_OPENSSL_CSTRING_new_null();
    int supported = 0;
    if (names && SSL_CTX_get0_implemented_groups(ctx, 1, names) == 1) {
        for (int i = 0; i < sk_OPENSSL_CSTRING_num(names) && !supported; ++i) {
            const char *each = sk_OPENSSL_CSTRING_value(names, i);
            if (!each || (int64_t)strlen(each) != name.len) continue;
            supported = 1;
            for (int64_t j = 0; j < name.len; ++j) {
                unsigned char a = (unsigned char)each[j], b = name.data[j];
                if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
                if (b >= 'A' && b <= 'Z') b = (unsigned char)(b - 'A' + 'a');
                if (a != b) { supported = 0; break; }
            }
        }
    }
    if (names) sk_OPENSSL_CSTRING_free(names);
    SSL_CTX_free(ctx);
    return supported;
#else
    char text[128];
    memcpy(text, name.data, (size_t)name.len);
    text[name.len] = 0;
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return 0;
    int supported = SSL_CTX_set1_groups_list(ctx, text) == 1;
    SSL_CTX_free(ctx);
    return supported;
#endif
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
