#include <openssl/ssl.h>
#include "telemetry/tls_telemetry.h"
#include "session_budget.h"
#include "session_internal.h"
#include "tickets.h"
#include "ocsp/ocsp.h"
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <errno.h>
#include <sys/socket.h>
#include "../../../native/tls_provider.h"

static char *path_copy(tls_bytes s) {
    if (!s.data || s.len <= 0 || (uint64_t)s.len >= SIZE_MAX || memchr(s.data, 0, (size_t)s.len)) {
        return NULL;
    }
    char *p = malloc((size_t)s.len + 1);
    if (p) {
        memcpy(p, s.data, (size_t)s.len);
        p[s.len] = 0;
    }
    return p;
}

static int load_credentials(SSL_CTX *ctx, tls_bytes chain, tls_bytes key) {
    char *c = path_copy(chain);
    char *k = path_copy(key);
    int ok = c && k && SSL_CTX_use_certificate_chain_file(ctx, c) == 1 &&
             SSL_CTX_use_PrivateKey_file(ctx, k, SSL_FILETYPE_PEM) == 1 &&
             SSL_CTX_check_private_key(ctx) == 1;
    free(c);
    free(k);
    return ok;
}

static int reject_password(char *buf, int size, int rwflag, void *userdata) {
    (void)buf;
    (void)size;
    (void)rwflag;
    (void)userdata;
    return 0;
}

int64_t silly_tls_managed_initialize(void) {
    return tls_budget_init();
}

int64_t silly_tls_managed_trust(tls_bytes file) {
    if (!tls_budget_init()) {
        return 0;
    }
    char *path = path_copy(file);
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    int ok = path && ctx && SSL_CTX_load_verify_locations(ctx, path, NULL) == 1;
    SSL_CTX_free(ctx);
    free(path);
    ERR_clear_error();
    return ok;
}

int64_t silly_tls_managed_identity(tls_bytes chain, tls_bytes key, tls_bytes name) {
    if (!tls_budget_init()) {
        return 0;
    }
    char *dns = path_copy(name);
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    int ok = 0;
    if (ctx && dns) {
        SSL_CTX_set_default_passwd_cb(ctx, reject_password);
        if (load_credentials(ctx, chain, key)) {
            X509 *leaf = SSL_CTX_get0_certificate(ctx);
            const ASN1_TIME *start = X509_get0_notBefore(leaf);
            const ASN1_TIME *end = X509_get0_notAfter(leaf);
            ok = X509_check_ca(leaf) == 0 &&
                 X509_check_purpose(leaf, X509_PURPOSE_SSL_SERVER, 0) == 1 &&
                 X509_cmp_current_time(start) < 0 && X509_cmp_current_time(end) > 0 &&
                 X509_check_host(leaf, dns, (size_t)name.len,
                     X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_WILDCARDS, NULL) == 1;
        }
    }
    SSL_CTX_free(ctx);
    free(dns);
    ERR_clear_error();
    return ok;
}

static X509 *read_leaf(tls_bytes path) {
    char *name = path_copy(path);
    BIO *bio = name ? BIO_new_file(name, "r") : NULL;
    X509 *cert = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
    BIO_free(bio);
    free(name);
    return cert;
}

int64_t silly_tls_managed_compare(tls_bytes previous, tls_bytes candidate) {
    if (!tls_budget_init()) {
        return -2;
    }
    X509 *old = read_leaf(previous);
    X509 *next = read_leaf(candidate);
    int result = -2;
    if (old && next) {
        if (X509_cmp(old, next) == 0) {
            result = 0;
        } else {
            int order = ASN1_TIME_compare(X509_get0_notBefore(next), X509_get0_notBefore(old));
            result = order == -2 ? -2 : order == -1 ? -1 : 1;
        }
    }
    X509_free(old);
    X509_free(next);
    ERR_clear_error();
    return result;
}

static CRYPTO_ONCE h2_mode_once = CRYPTO_ONCE_STATIC_INIT;
static int h2_mode_index = -1;

static void init_h2_mode(void) {
    h2_mode_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
}

static int h2_mode_slot(void) {
    if (!CRYPTO_THREAD_run_once(&h2_mode_once, init_h2_mode)) {
        return -1;
    }
    return h2_mode_index;
}

bool tls_h2_mode_enabled(SSL *ssl) {
    int slot = h2_mode_slot();
    return slot >= 0 && SSL_get_ex_data(ssl, slot) != NULL;
}

static void h2_apply_options(SSL *ssl) {
    if (tls_h2_mode_enabled(ssl)) {
        SSL_set_options(ssl, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    }
}

int tls_select_alpn(SSL *ssl, const unsigned char **out, unsigned char *outlen,
    const unsigned char *in, unsigned int len, void *arg) {
    (void)arg;
    bool enabled = tls_h2_mode_enabled(ssl);
    const unsigned char *http1 = NULL;
    const unsigned char *http2 = NULL;
    for (unsigned int i = 0; i < len;) {
        unsigned int n = in[i++];
        if (n == 0 || n > len - i) {
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        if (n == 2 && enabled && memcmp(in + i, "h2", 2) == 0) {
            http2 = in + i;
        } else if (n == 8 && memcmp(in + i, "http/1.1", 8) == 0) {
            http1 = in + i;
        }
        i += n;
    }
    if (http2) {
        *out = http2;
        *outlen = 2;
    } else if (http1) {
        *out = http1;
        *outlen = 8;
    } else {
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    return SSL_TLSEXT_ERR_OK;
}

typedef struct {
    int64_t minimum;
    int64_t maximum;
    char *ciphers12;
    int64_t ciphers12_length;
    int64_t ciphers12_supplied;
    char *ciphers13;
    int64_t ciphers13_length;
    int64_t ciphers13_supplied;
    char *groups;
    int64_t groups_length;
    int64_t groups_supplied;
    int64_t preference;
    int64_t internal;
    int64_t client_auth_mode;
    char *client_ca_file;
    int64_t client_ca_file_length;
    X509_STORE *client_ca_store;
    int64_t tickets_enabled;
    int64_t ticket_lifetime;
    int64_t ticket_maximum;
} tls_policy;

static int tls_context_auth_set(SSL_CTX *ctx, const tls_policy *source);
static int64_t tls_session_auth_token(SSL *ssl);

static X509_STORE *load_client_ca_store(const char *ca_file) {
    if (!ca_file) {
        return NULL;
    }
    X509_STORE *store = X509_STORE_new();
    BIO *bio = BIO_new_file(ca_file, "r");
    if (!store || !bio) {
        BIO_free(bio);
        X509_STORE_free(store);
        return NULL;
    }
    int ca_count = 0;
    X509 *certificate = NULL;
    while ((certificate = PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
        if (X509_check_ca(certificate) <= 0) {
            X509_free(certificate);
            continue;
        }
        int added = X509_STORE_add_cert(store, certificate);
        X509_free(certificate);
        if (added == 1) {
            ca_count++;
            continue;
        }
        unsigned long last_error = ERR_peek_last_error();
        if (ERR_GET_LIB(last_error) != ERR_LIB_X509 ||
            ERR_GET_REASON(last_error) != X509_R_CERT_ALREADY_IN_HASH_TABLE) {
            goto fail;
        }
        ERR_clear_error();
    }
    ERR_clear_error();
    BIO_free(bio);
    if (ca_count == 0 || X509_STORE_set_purpose(store, X509_PURPOSE_SSL_CLIENT) != 1 ||
        X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN) != 1) {
        X509_STORE_free(store);
        return NULL;
    }
    return store;

fail:
    BIO_free(bio);
    X509_STORE_free(store);
    ERR_clear_error();
    return NULL;
}

static int disable_resumption(SSL_CTX *ctx) {
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    uint64_t options = SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    return (options & SSL_OP_NO_TICKET) != 0 && SSL_CTX_set_num_tickets(ctx, 0) == 1;
}

static int configure_client_auth(SSL_CTX *ctx, tls_policy *policy) {
    int64_t mode = SILLY_TLS_CLIENT_AUTH_INHERIT;
    if (policy) {
        mode = policy->client_auth_mode;
    }
    if (mode == SILLY_TLS_CLIENT_AUTH_INHERIT || mode == SILLY_TLS_CLIENT_AUTH_DISABLED) {
        return 1;
    }
    if (mode != SILLY_TLS_CLIENT_AUTH_REQUIRE || !policy->client_ca_file ||
        policy->client_ca_file_length <= 0) {
        return 0;
    }
    if (!policy->client_ca_store) {
        policy->client_ca_store = load_client_ca_store(policy->client_ca_file);
    }
    if (!policy->client_ca_store ||
        SSL_CTX_set1_verify_cert_store(ctx, policy->client_ca_store) != 1) {
        return 0;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    return disable_resumption(ctx);
}

#define POLICY_FIELD_NONE 0
#define POLICY_FIELD_CREDENTIAL 1
#define POLICY_FIELD_VERSION 2
#define POLICY_FIELD_CIPHERS 3
#define POLICY_FIELD_GROUPS 4
#define POLICY_FIELD_PREFERENCE 5
#define POLICY_FIELD_INTERNAL 6

#define GROUP_RESOLVE_INTERNAL (-2)

int64_t silly_tls_policy_new(void) {
    tls_policy *policy = calloc(1, sizeof(tls_policy));
    if (policy) {
        policy->tickets_enabled = 1;
        policy->ticket_lifetime = 3600;
        policy->ticket_maximum = 4;
    }
    return (int64_t)(intptr_t)policy;
}

void silly_tls_policy_free(int64_t handle) {
    tls_policy *policy = (tls_policy *)(intptr_t)handle;
    if (!policy) {
        return;
    }
    free(policy->ciphers12);
    free(policy->ciphers13);
    free(policy->groups);
    free(policy->client_ca_file);
    X509_STORE_free(policy->client_ca_store);
    free(policy);
}

void silly_tls_policy_tickets(int64_t handle, int64_t enabled, int64_t lifetime, int64_t maximum) {
    tls_policy *policy = (tls_policy *)(intptr_t)handle;
    if (policy) {
        policy->tickets_enabled = enabled;
        policy->ticket_lifetime = lifetime;
        policy->ticket_maximum = maximum;
    }
}

static int ticket_policy_digest(const tls_policy *policy, unsigned char *digest) {
    int64_t values[] = {
        policy ? policy->minimum : 0,
        policy ? policy->maximum : 0,
        policy ? policy->ciphers12_supplied : 0,
        policy ? policy->ciphers13_supplied : 0,
        policy ? policy->groups_supplied : 0,
        policy ? policy->preference : 0,
        policy ? policy->ciphers12_length : 0,
        policy ? policy->ciphers13_length : 0,
        policy ? policy->groups_length : 0,
        policy ? policy->ticket_lifetime : 3600,
        policy ? policy->ticket_maximum : 4,
        policy ? policy->client_auth_mode : SILLY_TLS_CLIENT_AUTH_INHERIT,
    };
    EVP_MD_CTX *hash = EVP_MD_CTX_new();
    unsigned int length = 0;
    int ok = hash && EVP_DigestInit_ex(hash, EVP_sha256(), NULL) == 1 &&
             EVP_DigestUpdate(hash, values, sizeof(values)) == 1;
    if (ok && policy) {
        ok = (!policy->ciphers12_length || EVP_DigestUpdate(hash, policy->ciphers12,
                                               (size_t)policy->ciphers12_length) == 1) &&
             (!policy->ciphers13_length || EVP_DigestUpdate(hash, policy->ciphers13,
                                               (size_t)policy->ciphers13_length) == 1) &&
             (!policy->groups_length ||
                 EVP_DigestUpdate(hash, policy->groups, (size_t)policy->groups_length) == 1);
    }
    ok = ok && EVP_DigestFinal_ex(hash, digest, &length) == 1 && length == 32;
    EVP_MD_CTX_free(hash);
    return ok;
}

static int configure_tickets(
    SSL_CTX *ctx, const tls_policy *policy, int raw_public_key, int allow_tickets) {
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    if (SSL_CTX_set_max_early_data(ctx, 0) != 1) {
        return 0;
    }
    if (!allow_tickets || raw_public_key ||
        (policy && (!policy->tickets_enabled ||
                       policy->client_auth_mode == SILLY_TLS_CLIENT_AUTH_REQUIRE))) {
        return disable_resumption(ctx);
    }
    int64_t lifetime = policy ? policy->ticket_lifetime : 3600;
    int64_t maximum = policy ? policy->ticket_maximum : 4;
    if (lifetime < 1 || lifetime > 604800 || maximum < 0 || maximum > 16) {
        return 0;
    }
    if (SSL_CTX_clear_options(ctx, SSL_OP_NO_TICKET) & SSL_OP_NO_TICKET) {
        return 0;
    }
    SSL_CTX_set_timeout(ctx, (long)lifetime);
    if (SSL_CTX_get_timeout(ctx) != lifetime) {
        return 0;
    }
    if (SSL_CTX_set_num_tickets(ctx, maximum > 2 ? 2 : (size_t)maximum) != 1) {
        return 0;
    }
    unsigned char policy_digest[32];
    if (!ticket_policy_digest(policy, policy_digest) || !tls_ticket_owner_attach(ctx, lifetime) ||
        !tls_ticket_bind_admin_scope(ctx, (tls_bytes){ policy_digest, sizeof(policy_digest) }) ||
        !tls_ticket_configure_wire(ctx, maximum)) {
        return 0;
    }
    SSL_CTX_set_client_hello_cb(ctx, tls_ticket_set_scope, NULL);
    return 1;
}

void silly_tls_policy_versions(int64_t handle, int64_t minimum, int64_t maximum) {
    tls_policy *policy = (tls_policy *)(intptr_t)handle;
    if (!policy) {
        return;
    }
    policy->minimum = minimum;
    policy->maximum = maximum;
}

static int list_copy(tls_bytes source, char **copy, int64_t *length) {
    *copy = NULL;
    *length = 0;
    if (!source.data || source.len <= 0 || (uint64_t)source.len >= INT_MAX ||
        memchr(source.data, 0, (size_t)source.len)) {
        return 0;
    }
    char *owned = malloc((size_t)source.len + 1);
    if (!owned) {
        return -1;
    }
    memcpy(owned, source.data, (size_t)source.len);
    owned[source.len] = 0;
    *copy = owned;
    *length = source.len;
    return 1;
}

void silly_tls_policy_ciphers(int64_t handle, tls_bytes ciphers12, int64_t supplied12,
    tls_bytes ciphers13, int64_t supplied13) {
    tls_policy *policy = (tls_policy *)(intptr_t)handle;
    if (!policy) {
        return;
    }
    free(policy->ciphers12);
    free(policy->ciphers13);
    policy->ciphers12 = NULL;
    policy->ciphers13 = NULL;
    policy->ciphers12_length = 0;
    policy->ciphers13_length = 0;
    policy->ciphers12_supplied = supplied12 != 0;
    policy->ciphers13_supplied = supplied13 != 0;
    if (policy->ciphers12_supplied &&
        list_copy(ciphers12, &policy->ciphers12, &policy->ciphers12_length) < 0) {
        policy->internal = 1;
    }
    if (policy->ciphers13_supplied &&
        list_copy(ciphers13, &policy->ciphers13, &policy->ciphers13_length) < 0) {
        policy->internal = 1;
    }
}

void silly_tls_policy_groups(int64_t handle, tls_bytes groups, int64_t supplied) {
    tls_policy *policy = (tls_policy *)(intptr_t)handle;
    if (!policy) {
        return;
    }
    free(policy->groups);
    policy->groups = NULL;
    policy->groups_length = 0;
    policy->groups_supplied = supplied != 0;

    if (policy->groups_supplied && list_copy(groups, &policy->groups, &policy->groups_length) < 0) {
        policy->groups = NULL;
        policy->groups_length = 0;
    }
}

void silly_tls_policy_preference(int64_t handle, int64_t preference) {
    tls_policy *policy = (tls_policy *)(intptr_t)handle;
    if (!policy) {
        return;
    }
    policy->preference = preference;
}

void silly_tls_policy_client_auth(int64_t handle, int64_t mode, tls_bytes ca_file) {
    tls_policy *policy = (tls_policy *)(intptr_t)handle;
    if (!policy) {
        return;
    }
    char *new_ca_file = NULL;
    if (mode == SILLY_TLS_CLIENT_AUTH_REQUIRE) {
        new_ca_file = path_copy(ca_file);
    }
    int same_path = new_ca_file && policy->client_ca_file &&
                    ca_file.len == policy->client_ca_file_length &&
                    memcmp(new_ca_file, policy->client_ca_file, (size_t)ca_file.len) == 0;
    if (!same_path) {
        X509_STORE_free(policy->client_ca_store);
        policy->client_ca_store = NULL;
    }
    free(policy->client_ca_file);
    policy->client_ca_file = new_ca_file;
    policy->client_ca_file_length = 0;
    if (new_ca_file) {
        policy->client_ca_file_length = ca_file.len;
    }
    policy->client_auth_mode = mode;
}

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
    if (!policy) {
        return 1;
    }
    if (policy->minimum < 0 || policy->minimum > 2 || policy->maximum < 0 || policy->maximum > 2) {
        return 0;
    }
#if defined(TLS1_3_VERSION)
    return 1;
#else
    return policy->minimum != 2 && policy->maximum != 2;
#endif
}

static int64_t policy_minimum(const tls_policy *policy) {
#if defined(TLS1_3_VERSION)
    if (policy && policy->minimum == 2) {
        return (int64_t)TLS1_3_VERSION;
    }
#else
    (void)policy;
#endif
    return (int64_t)TLS1_2_VERSION;
}

static int64_t policy_maximum(const tls_policy *policy) {
    if (policy) {
        if (policy->maximum == 1) {
            return (int64_t)TLS1_2_VERSION;
        }
#if defined(TLS1_3_VERSION)
        if (policy->maximum == 2) {
            return (int64_t)TLS1_3_VERSION;
        }
#endif
    }
    return provider_maximum();
}

static int64_t minimum_code(const tls_policy *policy) {
    if (policy && policy->minimum == 2) {
        return 2;
    }
    return 1;
}

static int64_t maximum_code(const tls_policy *policy) {
    if (policy && policy->maximum == 1) {
        return 1;
    }
#if defined(TLS1_3_VERSION)
    if (provider_maximum() >= (int64_t)TLS1_3_VERSION) {
        return 2;
    }
#endif
    return 1;
}

static int policy_preference_valid(const tls_policy *policy) {
    return !policy || (policy->preference >= 0 && policy->preference <= 2);
}

static int policy_groups_valid(const tls_policy *policy) {
    if (!policy || !policy->groups_supplied) {
        return 1;
    }
    return policy->groups && policy->groups_length > 0;
}

static int policy_lists_valid(const tls_policy *policy) {
    if (!policy) {
        return 1;
    }
    if (policy->ciphers12_supplied) {
        if (!policy->ciphers12 || policy->ciphers12_length <= 0) {
            return 0;
        }
        if (minimum_code(policy) > 1) {
            return 0;
        }
    }
    if (policy->ciphers13_supplied) {
        if (!policy->ciphers13 || policy->ciphers13_length <= 0) {
            return 0;
        }
        if (maximum_code(policy) < 2) {
            return 0;
        }
    }
    return 1;
}

static int64_t missing_cipher(SSL_CTX *ctx, const char *list, int64_t length, int generation) {
    STACK_OF(SSL_CIPHER) *available = SSL_CTX_get_ciphers(ctx);
    if (!available) {
        return 0;
    }
    int64_t index = 0;
    int64_t start = 0;
    while (start <= length) {
        int64_t end = start;
        while (end < length && list[end] != ':') {
            end++;
        }
        int found = 0;
        for (int i = 0; i < sk_SSL_CIPHER_num(available) && !found; ++i) {
            const SSL_CIPHER *cipher = sk_SSL_CIPHER_value(available, i);
            const char *name = SSL_CIPHER_get_name(cipher);
            const char *version = SSL_CIPHER_get_version(cipher);
            if (!name || !version || strlen(name) != (size_t)(end - start) ||
                memcmp(name, list + start, (size_t)(end - start)) != 0) {
                continue;
            }
            found = (generation == 2) == (strcmp(version, "TLSv1.3") == 0);
        }
        if (!found) {
            return index;
        }
        if (end >= length) {
            break;
        }
        index++;
        start = end + 1;
    }
    return -1;
}

#if defined(SSL_CTRL_GET0_IMPLEMENTED_GROUPS)

static int group_name_equal(const char *name, const char *entry, int64_t length) {
    if (!name || (int64_t)strlen(name) != length) {
        return 0;
    }
    for (int64_t i = 0; i < length; ++i) {
        unsigned char a = (unsigned char)name[i];
        unsigned char b = (unsigned char)entry[i];
        if (a >= 'A' && a <= 'Z') {
            a = (unsigned char)(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = (unsigned char)(b - 'A' + 'a');
        }
        if (a != b) {
            return 0;
        }
    }
    return 1;
}

static int64_t missing_group(SSL_CTX *ctx, const char *list, int64_t length) {

    SSL_CTX *probe = SSL_CTX_new(TLS_server_method());
    STACK_OF(OPENSSL_CSTRING) *names = sk_OPENSSL_CSTRING_new_null();
    int64_t missing = -1;
    int64_t index = 0;
    int64_t start = 0;
    (void)ctx;
    if (!probe || !names) {
        if (probe) {
            SSL_CTX_free(probe);
        }
        if (names) {
            sk_OPENSSL_CSTRING_free(names);
        }
        return GROUP_RESOLVE_INTERNAL;
    }
    if (SSL_CTX_get0_implemented_groups(probe, 1, names) != 1) {
        missing = GROUP_RESOLVE_INTERNAL;
        goto done;
    }
    while (start <= length) {
        int64_t end = start;
        int found = 0;
        while (end < length && list[end] != ':') {
            end++;
        }
        for (int i = 0; i < sk_OPENSSL_CSTRING_num(names) && !found; ++i) {
            found = group_name_equal(sk_OPENSSL_CSTRING_value(names, i), list + start, end - start);
        }
        if (!found) {
            missing = index;
            goto done;
        }
        if (end >= length) {
            break;
        }
        index++;
        start = end + 1;
    }
done:
    sk_OPENSSL_CSTRING_free(names);
    SSL_CTX_free(probe);
    return missing;
}
#else

static int group_entry_malformed(const char *entry, int64_t length) {
    if (!entry || length <= 0) {
        return 1;
    }
    switch (entry[0]) {
    case '?':
    case '*':
    case '-':
    case '+':
    case '!':
    case '@':
    case '=':
        return 1;
    default:
        break;
    }
    for (int64_t i = 0; i < length; ++i) {
        char byte = entry[i];
        if (byte == 0 || byte == ' ' || byte == '\t' || byte == '\r' || byte == '\n') {
            return 1;
        }
    }
    return 0;
}

static int64_t missing_group(SSL_CTX *ctx, const char *list, int64_t length) {
    SSL_CTX *probe = SSL_CTX_new(TLS_server_method());
    int64_t missing = -1, index = 0, start = 0;
    (void)ctx;
    if (!probe) {
        return GROUP_RESOLVE_INTERNAL;
    }
    while (start <= length) {
        int64_t end = start;
        char name[128];
        int found = 0;
        while (end < length && list[end] != ':') {
            end++;
        }
        if (group_entry_malformed(list + start, end - start) ||
            end - start >= (int64_t)sizeof(name)) {
            missing = index;
            break;
        }
        memcpy(name, list + start, (size_t)(end - start));
        name[end - start] = 0;
        found = SSL_CTX_set1_groups_list(probe, name) == 1;
        if (!found) {
            missing = index;
            break;
        }
        if (end >= length) {
            break;
        }
        index++;
        start = end + 1;
    }
    SSL_CTX_free(probe);
    return missing;
}
#endif

static int64_t tls_context_create_credential(int64_t handle, tls_bytes chain, tls_bytes key,
    int raw_public_key, int allow_tickets, tls_policy_error *error) {
    tls_policy *policy = (tls_policy *)(intptr_t)handle;
    int64_t maximum_provider = provider_maximum();
    int64_t minimum = policy_minimum(policy);
    int64_t maximum = policy_maximum(policy);
    int64_t field = POLICY_FIELD_NONE;
    SSL_CTX *ctx = NULL;
    if (error) {
        error->field = POLICY_FIELD_NONE;
        error->index = -1;
    }

    if (!policy_codes_valid(policy) || minimum > maximum || minimum > maximum_provider ||
        maximum > maximum_provider) {
        if (error) {
            error->field = POLICY_FIELD_VERSION;
        }
        return 0;
    }

    if (policy && policy->internal) {
        field = POLICY_FIELD_INTERNAL;
        goto fail;
    }
    if (policy && (policy->client_auth_mode < SILLY_TLS_CLIENT_AUTH_INHERIT ||
                      policy->client_auth_mode > SILLY_TLS_CLIENT_AUTH_REQUIRE ||
                      (policy->client_auth_mode == SILLY_TLS_CLIENT_AUTH_REQUIRE &&
                          (!policy->client_ca_file || policy->client_ca_file_length <= 0)))) {
        field = SILLY_TLS_FIELD_CLIENT_CA;
        goto fail;
    }
    if (raw_public_key && !silly_tls_rpk_supported()) {
        field = SILLY_TLS_FIELD_UNSUPPORTED;
        goto fail;
    }
    if (!policy_lists_valid(policy)) {
        field = POLICY_FIELD_CIPHERS;
        goto fail;
    }
    if (!policy_groups_valid(policy)) {
        field = POLICY_FIELD_GROUPS;
        goto fail;
    }
    if (!tls_budget_init()) {
        field = POLICY_FIELD_INTERNAL;
        goto fail;
    }
    ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        field = POLICY_FIELD_INTERNAL;
        goto fail;
    }
    SSL_CTX_set_default_passwd_cb(ctx, reject_password);
    if (!configure_client_auth(ctx, policy)) {
        field = SILLY_TLS_FIELD_CLIENT_CA;
        goto fail;
    }
    if (!tls_context_auth_set(ctx, policy)) {
        field = POLICY_FIELD_INTERNAL;
        goto fail;
    }
    if (SSL_CTX_set_min_proto_version(ctx, (int)minimum) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, (int)maximum) != 1) {
        field = POLICY_FIELD_VERSION;
        goto fail;
    }

    if (policy && policy->ciphers12_supplied &&
        SSL_CTX_set_cipher_list(ctx, policy->ciphers12) != 1) {
        field = POLICY_FIELD_CIPHERS;
        goto fail;
    }
#if defined(TLS1_3_VERSION)
    if (policy && policy->ciphers13_supplied &&
        SSL_CTX_set_ciphersuites(ctx, policy->ciphers13) != 1) {
        field = POLICY_FIELD_CIPHERS;
        goto fail;
    }
#endif
    if (policy && policy->ciphers12_supplied) {
        int64_t missing = missing_cipher(ctx, policy->ciphers12, policy->ciphers12_length, 1);
        if (missing >= 0) {
            field = POLICY_FIELD_CIPHERS;
            if (error) {
                error->index = missing;
            }
            goto fail;
        }
    }
#if defined(TLS1_3_VERSION)
    if (policy && policy->ciphers13_supplied) {
        int64_t missing = missing_cipher(ctx, policy->ciphers13, policy->ciphers13_length, 2);
        if (missing >= 0) {
            field = POLICY_FIELD_CIPHERS;
            if (error) {
                error->index = missing;
            }
            goto fail;
        }
    }
#endif

    if (policy && policy->groups_supplied) {
        int applied = SSL_CTX_set1_groups_list(ctx, policy->groups) == 1;
        int64_t group_missing = missing_group(ctx, policy->groups, policy->groups_length);
        if (group_missing == GROUP_RESOLVE_INTERNAL) {
            field = POLICY_FIELD_INTERNAL;
            goto fail;
        }
        if (group_missing >= 0) {
            field = POLICY_FIELD_GROUPS;
            if (error) {
                error->index = group_missing;
            }
            goto fail;
        }
        if (!applied) {
            field = POLICY_FIELD_GROUPS;
            goto fail;
        }
    }

    if (!policy_preference_valid(policy)) {
        field = POLICY_FIELD_PREFERENCE;
        goto fail;
    }
    if (policy && policy->preference == 2) {
        SSL_CTX_set_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
    } else if (policy && policy->preference == 1) {
        SSL_CTX_clear_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
    }

    if (raw_public_key) {
#if OPENSSL_VERSION_NUMBER >= 0x30200000L && !defined(LIBRESSL_VERSION_NUMBER) &&                  \
    !defined(OPENSSL_NO_RPK)
        char *k = path_copy(key);
        if (!k) {
            field = POLICY_FIELD_CREDENTIAL;
            goto fail;
        }
        BIO *bio = BIO_new_file(k, "r");
        free(k);
        EVP_PKEY *pkey = NULL;
        if (bio) {
            pkey = PEM_read_bio_PrivateKey(bio, NULL, reject_password, NULL);
        }
        if (bio) {
            BIO_free(bio);
        }
        const unsigned char rpk_type = TLSEXT_cert_type_rpk;
        if (!pkey || SSL_CTX_use_PrivateKey(ctx, pkey) != 1 ||
            SSL_CTX_set1_server_cert_type(ctx, &rpk_type, sizeof(rpk_type)) != 1) {
            EVP_PKEY_free(pkey);
            field = POLICY_FIELD_CREDENTIAL;
            goto fail;
        }
        EVP_PKEY_free(pkey);
#else
        field = SILLY_TLS_FIELD_UNSUPPORTED;
        goto fail;
#endif
    } else if (!load_credentials(ctx, chain, key)) {
        field = POLICY_FIELD_CREDENTIAL;
        goto fail;
    }
    if (!configure_tickets(ctx, policy, raw_public_key, allow_tickets)) {
        field = SILLY_TLS_FIELD_TICKETS;
        goto fail;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_alpn_select_cb(ctx, tls_select_alpn, NULL);
    return (int64_t)(intptr_t)ctx;
fail:
    if (error) {
        error->field = field;
    }
    SSL_CTX_free(ctx);
    return 0;
}

int64_t silly_tls_context_create_policy(
    int64_t handle, tls_bytes chain, tls_bytes key, tls_policy_error *error) {
    return tls_context_create_credential(handle, chain, key, 0, 1, error);
}

int64_t silly_tls_rpk_supported(void) {
#if OPENSSL_VERSION_NUMBER >= 0x30200000L && !defined(LIBRESSL_VERSION_NUMBER) &&                  \
    !defined(OPENSSL_NO_RPK)
    return 1;
#else
    return 0;
#endif
}

int64_t silly_tls_context_create_rpk(int64_t handle, tls_bytes key, tls_policy_error *error) {
    return tls_context_create_credential(handle, (tls_bytes){ NULL, 0 }, key, 1, 0, error);
}

int64_t silly_tls_context_create(tls_bytes chain, tls_bytes key) {
    tls_policy_error ignored;
    return silly_tls_context_create_policy(0, chain, key, &ignored);
}

void silly_tls_context_free(int64_t handle) {
    SSL_CTX_free((SSL_CTX *)(intptr_t)handle);
}

typedef struct {
    int64_t certificate;
    int64_t length;
    char name[254];
} tls_name_binding;

#define SILLY_TLS_SCOPES_MAX 32
#define SILLY_TLS_SCOPE_MAX 255
#define SILLY_TLS_CA_STORES_MAX (SILLY_TLS_SCOPES_MAX + 1)

typedef struct {
    int64_t mode;
    char *ca_file;
    int64_t ca_file_length;
    int64_t token;
} tls_auth_policy;

typedef struct {
    int64_t listener_id;
    int64_t length;
    char scope[SILLY_TLS_SCOPE_MAX];
    tls_auth_policy policy;
    int64_t token;
} tls_scope_policy;

typedef struct {
    char *path;
    int64_t path_length;
    X509_STORE *store;
} tls_map_ca_store;

typedef struct {
    int64_t family_mask;
    int64_t members;
    int64_t requires_alternate;
    int64_t failed;
    int64_t failure_field;
    int64_t failure_member;
} tls_identity_set;

typedef struct {
    int64_t refs;
    int64_t sealed;
    int64_t count;
    int64_t bindings;
    int64_t fallback;
    int64_t listener_id;
    int64_t scopes;
    int64_t next_auth_token;
    int64_t auth_enabled;
    int64_t has_fallback_policy;
    int64_t tickets_enabled;
    int64_t ticket_lifetime;
    int64_t ticket_maximum;
    int has_rpk;
    tls_ocsp_store *ocsp_store;
    X509 *ocsp_leaves[SILLY_TLS_CERTIFICATES_MAX][SILLY_TLS_CREDENTIAL_MEMBERS_MAX];
    X509 *ocsp_issuers[SILLY_TLS_CERTIFICATES_MAX][SILLY_TLS_CREDENTIAL_MEMBERS_MAX];
    unsigned char ticket_policy_scope[32];
    tls_auth_policy fallback_policy;
    tls_scope_policy scope_policies[SILLY_TLS_SCOPES_MAX];
    int64_t ca_stores;
    tls_map_ca_store ca_store_cache[SILLY_TLS_CA_STORES_MAX];
    SSL_CTX *contexts[SILLY_TLS_CERTIFICATES_MAX];
    tls_identity_set identity_sets[SILLY_TLS_CERTIFICATES_MAX];
    tls_name_binding table[SILLY_TLS_BINDINGS_MAX];
} tls_cert_map;

static void map_ticket_profile(tls_cert_map *map, const tls_policy *policy, int eligible) {
    unsigned char digest[32];
    int64_t enabled = policy ? policy->tickets_enabled : 1;
    int64_t lifetime = policy ? policy->ticket_lifetime : 3600;
    int64_t maximum = policy ? policy->ticket_maximum : 4;
    if (!eligible || !enabled ||
        (policy && policy->client_auth_mode == SILLY_TLS_CLIENT_AUTH_REQUIRE) ||
        !ticket_policy_digest(policy, digest)) {
        map->tickets_enabled = 0;
        return;
    }
    if (!map->count) {
        map->tickets_enabled = 1;
        map->ticket_lifetime = lifetime;
        map->ticket_maximum = maximum;
        memcpy(map->ticket_policy_scope, digest, sizeof(digest));
    } else if (lifetime != map->ticket_lifetime || maximum != map->ticket_maximum ||
               CRYPTO_memcmp(map->ticket_policy_scope, digest, sizeof(digest)) != 0) {
        map->tickets_enabled = 0;
    }
}

static int tls_map_auth_copy(tls_auth_policy *target, const tls_policy *source) {
    if (!target || !source || source->client_auth_mode < SILLY_TLS_CLIENT_AUTH_INHERIT ||
        source->client_auth_mode > SILLY_TLS_CLIENT_AUTH_REQUIRE) {
        return 0;
    }
    tls_auth_policy copy = { source->client_auth_mode, NULL, 0, 0 };
    if (source->client_auth_mode == SILLY_TLS_CLIENT_AUTH_REQUIRE) {
        if (!source->client_ca_file || source->client_ca_file_length <= 0) {
            return 0;
        }
        copy.ca_file = malloc((size_t)source->client_ca_file_length + 1);
        if (!copy.ca_file) {
            return 0;
        }
        memcpy(copy.ca_file, source->client_ca_file, (size_t)source->client_ca_file_length);
        copy.ca_file[source->client_ca_file_length] = 0;
        copy.ca_file_length = source->client_ca_file_length;
    }
    free(target->ca_file);
    *target = copy;
    return 1;
}

static void tls_map_auth_clear(tls_auth_policy *policy) {
    if (!policy) {
        return;
    }
    free(policy->ca_file);
    memset(policy, 0, sizeof(*policy));
}

static void tls_context_auth_free(
    void *parent, void *item, CRYPTO_EX_DATA *ad, int index, long argl, void *argp) {
    (void)parent;
    (void)ad;
    (void)index;
    (void)argl;
    (void)argp;
    tls_auth_policy *policy = (tls_auth_policy *)item;
    if (policy) {
        tls_map_auth_clear(policy);
        free(policy);
    }
}

static CRYPTO_ONCE tls_context_auth_once = CRYPTO_ONCE_STATIC_INIT;
static int tls_context_auth_index = -1;

static void tls_context_auth_init(void) {
    tls_context_auth_index = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, tls_context_auth_free);
}

static int tls_context_auth_slot(void) {
    if (CRYPTO_THREAD_run_once(&tls_context_auth_once, tls_context_auth_init) != 1) {
        return -1;
    }
    return tls_context_auth_index;
}

static tls_auth_policy *tls_context_auth_get(SSL_CTX *ctx) {
    if (!ctx) {
        return NULL;
    }
    int slot = tls_context_auth_slot();
    if (slot < 0) {
        return NULL;
    }
    return SSL_CTX_get_ex_data(ctx, slot);
}

static int tls_context_auth_set(SSL_CTX *ctx, const tls_policy *source) {
    tls_auth_policy *auth = calloc(1, sizeof(*auth));
    if (!auth) {
        return 0;
    }
    if (source && !tls_map_auth_copy(auth, source)) {
        free(auth);
        return 0;
    }
    int slot = tls_context_auth_slot();
    if (slot < 0 || SSL_CTX_set_ex_data(ctx, slot, auth) != 1) {
        tls_map_auth_clear(auth);
        free(auth);
        return 0;
    }
    return 1;
}

static int tls_map_auth_equal(const tls_auth_policy *left, const tls_auth_policy *right) {
    if (!left || !right || left->mode != right->mode) {
        return 0;
    }
    if (left->mode != SILLY_TLS_CLIENT_AUTH_REQUIRE) {
        return 1;
    }
    return left->ca_file && right->ca_file && left->ca_file_length == right->ca_file_length &&
           memcmp(left->ca_file, right->ca_file, (size_t)left->ca_file_length) == 0;
}

static int tls_map_prepare_ca_store(tls_cert_map *map, tls_policy *policy) {
    if (!map || !policy || policy->client_auth_mode != SILLY_TLS_CLIENT_AUTH_REQUIRE) {
        return 1;
    }
    if (!policy->client_ca_file || policy->client_ca_file_length <= 0) {
        return 0;
    }
    tls_map_ca_store *entry = NULL;
    for (int64_t i = 0; i < map->ca_stores; ++i) {
        tls_map_ca_store *candidate = &map->ca_store_cache[i];
        if (candidate->path_length == policy->client_ca_file_length &&
            memcmp(candidate->path, policy->client_ca_file,
                (size_t)policy->client_ca_file_length) == 0) {
            entry = candidate;
            break;
        }
    }
    if (!entry) {
        if (map->ca_stores >= SILLY_TLS_CA_STORES_MAX) {
            return 0;
        }
        X509_STORE *store = load_client_ca_store(policy->client_ca_file);
        if (!store) {
            return 0;
        }
        char *path = malloc((size_t)policy->client_ca_file_length + 1);
        if (!path) {
            X509_STORE_free(store);
            return 0;
        }
        memcpy(path, policy->client_ca_file, (size_t)policy->client_ca_file_length);
        path[policy->client_ca_file_length] = 0;
        entry = &map->ca_store_cache[map->ca_stores++];
        entry->path = path;
        entry->path_length = policy->client_ca_file_length;
        entry->store = store;
    }
    if (policy->client_ca_store != entry->store) {
        if (X509_STORE_up_ref(entry->store) != 1) {
            return 0;
        }
        X509_STORE_free(policy->client_ca_store);
        policy->client_ca_store = entry->store;
    }
    return 1;
}

static void tls_map_clear_ca_stores(tls_cert_map *map) {
    if (!map) {
        return;
    }
    for (int64_t i = 0; i < map->ca_stores; ++i) {
        free(map->ca_store_cache[i].path);
        X509_STORE_free(map->ca_store_cache[i].store);
    }
}

#define TLS_FAMILY_RSA 1
#define TLS_FAMILY_EC 2

static int tls_context_family(SSL_CTX *ctx) {
    X509 *leaf = NULL;
    if (ctx) {
        leaf = SSL_CTX_get0_certificate(ctx);
    }
    EVP_PKEY *key = NULL;
    if (leaf) {
        key = X509_get_pubkey(leaf);
    }
    if (!key) {
        return 0;
    }
    int key_type = EVP_PKEY_base_id(key);
    int family = 0;
    if (key_type == EVP_PKEY_RSA || key_type == EVP_PKEY_RSA_PSS) {
        family = TLS_FAMILY_RSA;
    } else if (key_type == EVP_PKEY_EC) {
        family = TLS_FAMILY_EC;
    }
    EVP_PKEY_free(key);
    return family;
}

static void tls_identity_set_fail(tls_identity_set *set, int64_t field, int64_t member) {
    if (!set || set->failed) {
        return;
    }
    set->failed = 1;
    set->failure_field = field;
    set->failure_member = member;
}

static void tls_map_free_storage(tls_cert_map *map) {
    tls_map_auth_clear(&map->fallback_policy);
    for (int64_t i = 0; i < map->scopes; ++i) {
        tls_map_auth_clear(&map->scope_policies[i].policy);
    }
    tls_map_clear_ca_stores(map);
    tls_ocsp_store_free(map->ocsp_store);
    for (int64_t i = 0; i < SILLY_TLS_CERTIFICATES_MAX; ++i) {
        for (int64_t j = 0; j < SILLY_TLS_CREDENTIAL_MEMBERS_MAX; ++j) {
            X509_free(map->ocsp_leaves[i][j]);
            X509_free(map->ocsp_issuers[i][j]);
        }
    }
    free(map);
}

static void tls_map_detach(
    void *parent, void *item, CRYPTO_EX_DATA *ad, int index, long argl, void *argp) {
    (void)ad;
    (void)index;
    (void)argl;
    (void)argp;
    tls_cert_map *map = (tls_cert_map *)item;
    if (!map || --map->refs > 0) {
        return;
    }
    for (int64_t i = 0; i < map->count; ++i) {
        if ((void *)map->contexts[i] != parent) {
            SSL_CTX_free(map->contexts[i]);
        }
    }
    tls_map_free_storage(map);
}

static CRYPTO_ONCE tls_map_once = CRYPTO_ONCE_STATIC_INIT;
static int tls_map_index = -1;

static void tls_map_init(void) {
    tls_map_index = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, tls_map_detach);
}

static int tls_map_slot(void) {
    if (CRYPTO_THREAD_run_once(&tls_map_once, tls_map_init) != 1) {
        return -1;
    }
    return tls_map_index;
}

static CRYPTO_ONCE tls_ssl_map_once = CRYPTO_ONCE_STATIC_INIT;
static int tls_ssl_map_index = -1;

static void tls_ssl_map_init(void) {
    tls_ssl_map_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
}

static int tls_ssl_map_slot(void) {
    if (CRYPTO_THREAD_run_once(&tls_ssl_map_once, tls_ssl_map_init) != 1) {
        return -1;
    }
    return tls_ssl_map_index;
}

static CRYPTO_ONCE tls_ssl_selected_policy_once = CRYPTO_ONCE_STATIC_INIT;
static int tls_ssl_selected_policy_index = -1;

static void tls_ssl_selected_policy_init(void) {
    tls_ssl_selected_policy_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
}

static int tls_ssl_selected_policy_slot(void) {
    if (CRYPTO_THREAD_run_once(&tls_ssl_selected_policy_once, tls_ssl_selected_policy_init) != 1) {
        return -1;
    }
    return tls_ssl_selected_policy_index;
}

static tls_cert_map *tls_map_of(int64_t context) {
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)context;
    int index = -1;
    if (ctx) {
        index = tls_map_slot();
    }
    if (index < 0) {
        return NULL;
    }
    return (tls_cert_map *)SSL_CTX_get_ex_data(ctx, index);
}

static CRYPTO_ONCE tls_ocsp_context_once = CRYPTO_ONCE_STATIC_INIT;
static int tls_ocsp_context_index = -1;
static void tls_ocsp_context_free(void *parent, void *item, CRYPTO_EX_DATA *ad, int index, long argl, void *argp) {
    (void)parent; (void)ad; (void)index; (void)argl; (void)argp;
    tls_ocsp_store_free((tls_ocsp_store *)item);
}
static void tls_ocsp_context_init(void) {
    tls_ocsp_context_index = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, tls_ocsp_context_free);
}

static int64_t tls_ocsp_prepare_map(tls_cert_map *map, tls_i64s flags) {
    if (flags.len != map->count) {
        return -1;
    }
    if (map->ocsp_store) {
        return tls_ocsp_store_count(map->ocsp_store);
    }
    int any = 0;
    for (int64_t i = 0; i < flags.len; ++i) {
        if (flags.data[i] < 0 || flags.data[i] > 2) {
            return -1;
        }
        if (flags.data[i] > 0) {
            any = 1;
        }
    }
    if (!any) {
        return 0;
    }
    tls_ocsp_store *store = tls_ocsp_store_new();
    if (!store) {
        return -1;
    }
    int enabled[SILLY_TLS_CERTIFICATES_MAX] = { 0 };
    int64_t members = 0;
    for (int64_t i = 0; i < map->count; ++i) {
        if (flags.data[i] == 0) {
            continue;
        }
        for (int64_t j = 0; j < SILLY_TLS_CREDENTIAL_MEMBERS_MAX; ++j) {
            X509 *leaf = map->ocsp_leaves[i][j];
            X509 *issuer = map->ocsp_issuers[i][j];
            if (!leaf || !issuer) {
                continue;
            }
            int64_t added = tls_ocsp_store_add_cert(store, leaf, issuer, flags.data[i] == 2, i);
            if (added < 0) {
                tls_ocsp_store_free(store);
                return -1;
            }
            if (added > 0) {
                enabled[i] = 1;
                members += added;
            }
        }
    }
    if (members == 0) {
        tls_ocsp_store_free(store);
        return 0;
    }
    for (int64_t i = 0; i < map->count; ++i) {
        if (enabled[i]) {
            SSL_CTX_set_tlsext_status_cb(map->contexts[i], tls_ocsp_status_callback);
            SSL_CTX_set_tlsext_status_arg(map->contexts[i], store);
        }
    }
    map->ocsp_store = store;
    return members;
}

int64_t silly_tls_ocsp_context_prepare_policies(int64_t context, tls_i64s flags) {
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)context;
    if (!ctx || !flags.data) {
        return -1;
    }
    tls_cert_map *map = tls_map_of(context);
    if (map) {
        return tls_ocsp_prepare_map(map, flags);
    }
    if (flags.len != 1 || flags.data[0] < 0 || flags.data[0] > 2) {
        return -1;
    }
    if (flags.data[0] == 0) {
        return 0;
    }
    if (!CRYPTO_THREAD_run_once(&tls_ocsp_context_once, tls_ocsp_context_init) ||
        tls_ocsp_context_index < 0) {
        return -1;
    }
    tls_ocsp_store *existing = SSL_CTX_get_ex_data(ctx, tls_ocsp_context_index);
    if (existing) {
        return tls_ocsp_store_count(existing);
    }
    tls_ocsp_store *store = NULL;
    SSL_CTX *contexts[1] = { ctx };
    int64_t count = tls_ocsp_store_prepare(&store, contexts, 1, flags.data[0] == 2);
    if (count <= 0) {
        return count;
    }
    if (SSL_CTX_set_ex_data(ctx, tls_ocsp_context_index, store) != 1) {
        SSL_CTX_set_tlsext_status_cb(ctx, NULL);
        SSL_CTX_set_tlsext_status_arg(ctx, NULL);
        tls_ocsp_store_free(store);
        return -1;
    }
    return count;
}

int64_t silly_tls_ocsp_context_prepare(int64_t context, int64_t custom) {
    int64_t flags[SILLY_TLS_CERTIFICATES_MAX] = { 0 };
    tls_cert_map *map = tls_map_of(context);
    int64_t count = map ? map->count : 1;
    for (int64_t i = 0; i < count; ++i) {
        flags[i] = custom ? 2 : 1;
    }
    return silly_tls_ocsp_context_prepare_policies(context, (tls_i64s){ flags, count });
}

int64_t silly_tls_ocsp_context_member(int64_t context, int64_t index) {
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)context;
    if (!ctx || index < 0) return 0;
    tls_cert_map *map = tls_map_of(context);
    tls_ocsp_store *store = map ? map->ocsp_store : NULL;
    if (!store && CRYPTO_THREAD_run_once(&tls_ocsp_context_once, tls_ocsp_context_init) && tls_ocsp_context_index >= 0)
        store = SSL_CTX_get_ex_data(ctx, tls_ocsp_context_index);
    return tls_ocsp_store_member(store, index);
}

static void tls_map_release(tls_cert_map *map) {
    if (!map || --map->refs > 0) {
        return;
    }
    for (int64_t i = 0; i < map->count; ++i) {
        SSL_CTX_free(map->contexts[i]);
    }
    tls_map_free_storage(map);
}

void silly_tls_map_free(int64_t handle) {
    tls_map_release((tls_cert_map *)(intptr_t)handle);
}

int64_t silly_tls_map_new(void) {
    if (!tls_budget_init()) {
        return 0;
    }

    tls_cert_map *map = calloc(1, sizeof(*map));
    if (!map) {
        return 0;
    }
    map->refs = 1;
    map->fallback = -1;
    map->listener_id = -1;
    map->next_auth_token = 1;
    return (int64_t)(intptr_t)map;
}

static void tls_map_error_init(tls_map_error *error) {
    if (error) {
        error->field = POLICY_FIELD_NONE;
        error->index = -1;
        error->detail = -1;
    }
}

static int tls_map_error_fail(tls_map_error *error, int64_t field) {
    if (error) {
        error->field = field;
    }
    return 0;
}

static int tls_map_auth_copy_fail(tls_map_error *error, const tls_policy *policy) {
    if (policy->client_auth_mode == SILLY_TLS_CLIENT_AUTH_REQUIRE) {
        return tls_map_error_fail(error, SILLY_TLS_FIELD_CLIENT_CA);
    }
    return tls_map_error_fail(error, POLICY_FIELD_INTERNAL);
}

int64_t silly_tls_map_set_fallback(
    int64_t handle, int64_t listener_id, int64_t builder, tls_map_error *error) {
    tls_cert_map *map = (tls_cert_map *)(intptr_t)handle;
    tls_policy *policy = (tls_policy *)(intptr_t)builder;
    tls_map_error_init(error);
    if (!map || !policy || map->sealed || listener_id < 0 ||
        (map->listener_id >= 0 && map->listener_id != listener_id)) {
        return tls_map_error_fail(error, SILLY_TLS_FIELD_CLIENT_CA);
    }
    if (!tls_map_prepare_ca_store(map, policy)) {
        return tls_map_error_fail(error, SILLY_TLS_FIELD_CLIENT_CA);
    }
    tls_auth_policy candidate = { 0 };
    if (!tls_map_auth_copy(&candidate, policy)) {
        return tls_map_auth_copy_fail(error, policy);
    }
    if (map->has_fallback_policy && !tls_map_auth_equal(&map->fallback_policy, &candidate)) {
        tls_map_auth_clear(&candidate);
        return tls_map_error_fail(error, SILLY_TLS_FIELD_DUPLICATE);
    }
    map->listener_id = listener_id;
    if (!map->has_fallback_policy) {
        map->fallback_policy = candidate;
        map->has_fallback_policy = 1;
    } else {
        tls_map_auth_clear(&candidate);
    }
    if (map->fallback_policy.mode == SILLY_TLS_CLIENT_AUTH_REQUIRE) {
        map->auth_enabled = 1;
    }
    return 1;
}

static int tls_map_scope_matches(const tls_auth_policy *existing, const tls_policy *source,
    tls_map_error *error, int64_t index) {
    tls_auth_policy candidate = { 0 };
    if (!tls_map_auth_copy(&candidate, source)) {
        return tls_map_error_fail(error, SILLY_TLS_FIELD_CLIENT_CA);
    }
    int equal = tls_map_auth_equal(existing, &candidate);
    tls_map_auth_clear(&candidate);
    if (!equal && error) {
        error->field = SILLY_TLS_FIELD_DUPLICATE;
        error->index = index;
    }
    return equal;
}

int64_t silly_tls_map_scope(
    int64_t handle, int64_t listener_id, tls_bytes scope, int64_t builder, tls_map_error *error) {
    tls_cert_map *map = (tls_cert_map *)(intptr_t)handle;
    tls_policy *policy = (tls_policy *)(intptr_t)builder;
    tls_map_error_init(error);
    if (!map || !policy || map->sealed || listener_id < 0 || !scope.data || scope.len <= 0 ||
        scope.len >= SILLY_TLS_SCOPE_MAX || memchr(scope.data, 0, (size_t)scope.len) ||
        (map->listener_id >= 0 && map->listener_id != listener_id)) {
        return tls_map_error_fail(error, SILLY_TLS_FIELD_CLIENT_CA);
    }
    if (!tls_map_prepare_ca_store(map, policy)) {
        return tls_map_error_fail(error, SILLY_TLS_FIELD_CLIENT_CA);
    }
    for (int64_t i = 0; i < map->scopes; ++i) {
        tls_scope_policy *existing = &map->scope_policies[i];
        if (existing->listener_id == listener_id && existing->length == scope.len &&
            memcmp(existing->scope, scope.data, (size_t)scope.len) == 0) {
            return tls_map_scope_matches(&existing->policy, policy, error, i);
        }
    }
    if (map->scopes >= SILLY_TLS_SCOPES_MAX) {
        return tls_map_error_fail(error, SILLY_TLS_FIELD_LIMIT);
    }
    tls_scope_policy *entry = &map->scope_policies[map->scopes];
    entry->listener_id = listener_id;
    entry->length = scope.len;
    memcpy(entry->scope, scope.data, (size_t)scope.len);
    if (!tls_map_auth_copy(&entry->policy, policy)) {
        memset(entry, 0, sizeof(*entry));
        return tls_map_auth_copy_fail(error, policy);
    }
    map->listener_id = listener_id;
    if (entry->policy.mode == SILLY_TLS_CLIENT_AUTH_REQUIRE) {
        map->auth_enabled = 1;
    }
    map->scopes++;
    return 1;
}

int64_t silly_tls_normalize_name(tls_bytes input, tls_bytes output) {
    if (!input.data || !output.data || input.len <= 0 || input.len > 254) {
        return -1;
    }
    int64_t length = input.len;
    if (input.data[length - 1] == '.') {
        length--;
    }
    if (length <= 0 || length > 253 || output.len < length) {
        return -1;
    }
    int64_t label = 0;
    int64_t label_non_digit = 0;
    for (int64_t i = 0; i < length; ++i) {
        unsigned char byte = input.data[i];
        if (byte >= 'A' && byte <= 'Z') {
            byte = (unsigned char)(byte - 'A' + 'a');
        }
        if (byte == '.') {

            if (label == 0 || label > 63 || output.data[i - 1] == '-') {
                return -1;
            }
            label = 0;
            label_non_digit = 0;
        } else {
            if (byte != '-' && (byte < 'a' || byte > 'z') && (byte < '0' || byte > '9')) {
                return -1;
            }
            if (label == 0 && byte == '-') {
                return -1;
            }
            if (byte < '0' || byte > '9') {
                label_non_digit = 1;
            }
            label++;
        }
        output.data[i] = byte;
    }
    if (label == 0 || label > 63 || !label_non_digit || output.data[length - 1] == '-') {
        return -1;
    }
    return length;
}

static int64_t tls_map_find(const tls_cert_map *map, const char *name, int64_t length) {
    for (int64_t i = 0; i < map->bindings; ++i) {
        const tls_name_binding *binding = &map->table[i];
        if (binding->length == length && memcmp(binding->name, name, (size_t)length) == 0) {
            return i;
        }
    }
    return -1;
}

static int64_t tls_map_choose(const tls_cert_map *map, const uint8_t *name, size_t name_length) {
    int64_t chosen = map->fallback;
    if (name && name_length > 0 && name_length <= 254) {
        char normalized[254];
        int64_t length =
            silly_tls_normalize_name((tls_bytes){ (uint8_t *)name, (int64_t)name_length },
                (tls_bytes){ (uint8_t *)normalized, sizeof(normalized) });
        if (length >= 0) {
            int64_t found = tls_map_find(map, normalized, length);
            if (found >= 0) {
                chosen = map->table[found].certificate;
            }
        }
    }
    return chosen;
}

static int tls_switch_client_auth(SSL *ssl, SSL_CTX *target) {
    tls_auth_policy *auth = tls_context_auth_get(target);
    if (!auth) {
        return 0;
    }
    if (auth->mode == SILLY_TLS_CLIENT_AUTH_REQUIRE) {
        X509_STORE *verify_store = NULL;
        if (SSL_CTX_get0_verify_cert_store(target, &verify_store) != 1 || !verify_store ||
            SSL_set1_verify_cert_store(ssl, verify_store) != 1 ||
            SSL_set1_param(ssl, SSL_CTX_get0_param(target)) != 1) {
            return 0;
        }
    }
    SSL_set_verify(ssl, SSL_CTX_get_verify_mode(target), SSL_CTX_get_verify_callback(target));
    SSL_set_verify_depth(ssl, SSL_CTX_get_verify_depth(target));
    return 1;
}

static int tls_map_apply_choice(SSL *ssl, const tls_cert_map *map, const uint8_t *name,
    size_t name_length, int *alert, int set_live_cert_type) {
    int64_t chosen = tls_map_choose(map, name, name_length);
    if (chosen < 0 || chosen >= map->count) {
        if (alert) {
            *alert = SSL_AD_UNRECOGNIZED_NAME;
        }
        return 0;
    }
    SSL_CTX *target = map->contexts[chosen];
    const int context_changed = target != SSL_get_SSL_CTX(ssl);
    if (context_changed && !SSL_set_SSL_CTX(ssl, target)) {
        if (alert) {
            *alert = SSL_AD_INTERNAL_ERROR;
        }
        return 0;
    }
    h2_apply_options(ssl);
    if (context_changed && !tls_switch_client_auth(ssl, target)) {
        if (alert) {
            *alert = SSL_AD_INTERNAL_ERROR;
        }
        return 0;
    }
    if (set_live_cert_type) {
#if OPENSSL_VERSION_NUMBER >= 0x30200000L && !defined(LIBRESSL_VERSION_NUMBER) &&                  \
    !defined(OPENSSL_NO_RPK)
        unsigned char type;
        if (SSL_CTX_get0_certificate(target)) {
            type = TLSEXT_cert_type_x509;
        } else {
            type = TLSEXT_cert_type_rpk;
        }
        if (SSL_set1_server_cert_type(ssl, &type, sizeof(type)) != 1) {
            if (alert) {
                *alert = SSL_AD_INTERNAL_ERROR;
            }
            return 0;
        }
#else
        if (!SSL_CTX_get0_certificate(target)) {
            if (alert) {
                *alert = SSL_AD_INTERNAL_ERROR;
            }
            return 0;
        }
#endif
    }
    int selected_slot = tls_ssl_selected_policy_slot();
    tls_auth_policy *auth = tls_context_auth_get(target);
    if (selected_slot < 0 || !auth ||
        SSL_set_ex_data(ssl, selected_slot, (void *)(intptr_t)(auth->token + 1)) != 1) {
        if (alert) {
            *alert = SSL_AD_INTERNAL_ERROR;
        }
        return 0;
    }
    return 1;
}

static int apply_hello_choice(
    SSL *ssl, const tls_cert_map *map, const uint8_t *name, size_t length, int *alert) {
    if (!tls_map_apply_choice(ssl, map, name, length, alert, map->has_rpk)) {
        return SSL_CLIENT_HELLO_ERROR;
    }
    if (!map->tickets_enabled) {
        return SSL_CLIENT_HELLO_SUCCESS;
    }
    intptr_t selection = 3;
    if (name) {
        selection = 2;
        if (length && length <= 254) {
            char normalized[254];
            int64_t size = silly_tls_normalize_name((tls_bytes){ (uint8_t *)name, (int64_t)length },
                (tls_bytes){ (uint8_t *)normalized, sizeof(normalized) });
            if (size >= 0 && tls_map_find(map, normalized, size) >= 0) {
                selection = 1;
            }
        }
    }
    return tls_ticket_set_scope(ssl, alert, (void *)selection);
}

static int select_sni_client_hello(SSL *ssl, int *alert, void *arg) {
    const tls_cert_map *map = arg;
    if (!map) {
        if (alert) {
            *alert = SSL_AD_INTERNAL_ERROR;
        }
        return SSL_CLIENT_HELLO_ERROR;
    }
    const unsigned char *hostname = NULL;
    size_t length = 0;
    if (tls_ticket_client_hello_hostname(ssl, &hostname, &length) < 0) {
        if (alert) {
            *alert = SSL_AD_DECODE_ERROR;
        }
        return SSL_CLIENT_HELLO_ERROR;
    }
    return apply_hello_choice(ssl, map, hostname, length, alert);
}

static int select_sni(SSL *ssl, int *al, void *arg) {
    const tls_cert_map *map = (const tls_cert_map *)arg;
    if (!map) {
        if (al) {
            *al = SSL_AD_INTERNAL_ERROR;
        }
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    if (map->tickets_enabled) {
        int slot = tls_ssl_selected_policy_slot();
        if (slot >= 0 && SSL_get_ex_data(ssl, slot)) {
            return SSL_TLSEXT_ERR_OK;
        }
        if (al) {
            *al = SSL_AD_INTERNAL_ERROR;
        }
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    const char *name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    size_t name_length = 0;
    if (name) {
        name_length = strlen(name);
    }
    if (!tls_map_apply_choice(ssl, map, (const uint8_t *)name, name_length, al, 0)) {
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    return SSL_TLSEXT_ERR_OK;
}

int64_t silly_tls_map_bind(
    int64_t handle, int64_t certificate, tls_bytes name, tls_map_error *error) {
    tls_cert_map *map = (tls_cert_map *)(intptr_t)handle;
    if (error) {
        error->field = POLICY_FIELD_NONE;
        error->index = -1;
        error->detail = -1;
    }
    if (!map) {
        return 0;
    }
    if (map->sealed || map->bindings == SILLY_TLS_BINDINGS_MAX) {
        if (error) {
            error->field = SILLY_TLS_FIELD_LIMIT;
            error->index = map->bindings;
        }
        return 0;
    }
    if (certificate < 0 || certificate >= SILLY_TLS_CERTIFICATES_MAX) {
        if (error) {
            error->field = SILLY_TLS_FIELD_LIMIT;
        }
        return 0;
    }
    tls_name_binding *binding = &map->table[map->bindings];
    tls_bytes normalized = { (uint8_t *)binding->name, sizeof(binding->name) };
    int64_t length = silly_tls_normalize_name(name, normalized);
    if (length < 0) {
        if (error) {
            error->field = SILLY_TLS_FIELD_NAME;
        }
        return 0;
    }
    int64_t existing = tls_map_find(map, binding->name, length);
    if (existing >= 0) {
        if (error) {
            error->field = SILLY_TLS_FIELD_DUPLICATE;
            error->detail = existing;
        }
        return 0;
    }
    binding->certificate = certificate;
    binding->length = length;
    map->bindings++;
    return 1;
}

static int tls_ocsp_capture_member(tls_cert_map *map, int64_t certificate, int64_t member, SSL_CTX *ctx) {
    if (!map || !ctx || certificate < 0 || certificate >= SILLY_TLS_CERTIFICATES_MAX ||
        member < 0 || member >= SILLY_TLS_CREDENTIAL_MEMBERS_MAX) return 0;
    X509 *leaf = SSL_CTX_get0_certificate(ctx);
    STACK_OF(X509) *chain = NULL;
    X509 *issuer = NULL;
    if (leaf && SSL_CTX_get0_chain_certs(ctx, &chain) == 1 && chain && sk_X509_num(chain) > 0)
        issuer = sk_X509_value(chain, 0);
    if (leaf && X509_up_ref(leaf) != 1) return 0;
    if (issuer && X509_up_ref(issuer) != 1) { X509_free(leaf); return 0; }
    map->ocsp_leaves[certificate][member] = leaf;
    map->ocsp_issuers[certificate][member] = issuer;
    return leaf != NULL;
}

static int64_t tls_map_add_credential(int64_t handle, int64_t policy, tls_bytes chain,
    tls_bytes key, tls_map_error *error, int identity_member) {
    tls_cert_map *map = (tls_cert_map *)(intptr_t)handle;
    if (error) {
        error->field = POLICY_FIELD_NONE;
        error->index = -1;
        error->detail = -1;
    }
    if (!map || map->sealed || map->count >= SILLY_TLS_CERTIFICATES_MAX) {
        if (error) {
            error->field = SILLY_TLS_FIELD_LIMIT;
            error->index = -1;
            if (map) {
                error->index = map->count;
            }
        }
        return 0;
    }
    if (!tls_map_prepare_ca_store(map, (tls_policy *)(intptr_t)policy)) {
        if (error) {
            error->field = SILLY_TLS_FIELD_CLIENT_CA;
            error->index = map->count;
        }
        return 0;
    }
    tls_policy_error prepared = { POLICY_FIELD_NONE, -1 };
    int64_t context = tls_context_create_credential(policy, chain, key, 0, 0, &prepared);
    if (!context) {
        if (error) {
            error->field = prepared.field;
            error->index = map->count;
            error->detail = -1;
            if (identity_member) {
                error->detail = 0;
            }
        }
        return 0;
    }
    if (identity_member) {
        int family = tls_context_family((SSL_CTX *)(intptr_t)context);
        if (!family) {
            SSL_CTX_free((SSL_CTX *)(intptr_t)context);
            if (error) {
                error->field = POLICY_FIELD_CREDENTIAL;
                error->index = map->count;
                error->detail = 0;
            }
            return 0;
        }
        map->identity_sets[map->count].family_mask = family;
        map->identity_sets[map->count].members = 1;
        map->identity_sets[map->count].requires_alternate = 1;
    }
    int64_t certificate_index = map->count;
    if (!tls_ocsp_capture_member(map, certificate_index, 0, (SSL_CTX *)(intptr_t)context)) {
        SSL_CTX_free((SSL_CTX *)(intptr_t)context);
        if (error) { error->field = POLICY_FIELD_INTERNAL; error->index = certificate_index; }
        return 0;
    }
    map_ticket_profile(map, (tls_policy *)(intptr_t)policy, !identity_member);
    map->contexts[map->count++] = (SSL_CTX *)(intptr_t)context;
    return map->count;
}

int64_t silly_tls_map_add(
    int64_t handle, int64_t policy, tls_bytes chain, tls_bytes key, tls_map_error *error) {
    return tls_map_add_credential(handle, policy, chain, key, error, 0);
}

int64_t silly_tls_map_add_member(
    int64_t handle, int64_t policy, tls_bytes chain, tls_bytes key, tls_map_error *error) {
    return tls_map_add_credential(handle, policy, chain, key, error, 1);
}

int64_t silly_tls_map_add_alternate(int64_t handle, int64_t policy, int64_t certificate,
    tls_bytes chain, tls_bytes key, tls_map_error *error) {
    tls_cert_map *map = (tls_cert_map *)(intptr_t)handle;
    if (error) {
        error->field = POLICY_FIELD_NONE;
        error->index = -1;
        error->detail = -1;
    }
    if (!map || map->sealed || certificate < 0 || certificate >= map->count) {
        if (error) {
            error->field = SILLY_TLS_FIELD_LIMIT;
            error->index = certificate;
            error->detail = 1;
        }
        return 0;
    }
    if (!tls_map_prepare_ca_store(map, (tls_policy *)(intptr_t)policy)) {
        if (error) {
            error->field = SILLY_TLS_FIELD_CLIENT_CA;
            error->index = map->count;
        }
        return 0;
    }
    tls_identity_set *set = &map->identity_sets[certificate];
    if (set->failed) {
        if (error) {
            error->field = set->failure_field;
            error->index = certificate;
            error->detail = set->failure_member;
        }
        return 0;
    }
    if (set->members == 0 || set->members >= SILLY_TLS_CREDENTIAL_MEMBERS_MAX) {
        int64_t member = set->members;
        if (set->members == 0) {
            member = 1;
        }
        tls_identity_set_fail(set, SILLY_TLS_FIELD_LIMIT, member);
        if (error) {
            error->field = SILLY_TLS_FIELD_LIMIT;
            error->index = certificate;
            error->detail = member;
        }
        return 0;
    }
    (void)policy;
    if (!tls_budget_init()) {
        tls_identity_set_fail(set, POLICY_FIELD_INTERNAL, set->members);
        if (error) {
            error->field = POLICY_FIELD_INTERNAL;
            error->index = certificate;
            error->detail = set->members;
        }
        return 0;
    }
    SSL_CTX *temporary = SSL_CTX_new(TLS_server_method());
    if (!temporary) {
        tls_identity_set_fail(set, POLICY_FIELD_INTERNAL, set->members);
        if (error) {
            error->field = POLICY_FIELD_INTERNAL;
            error->index = certificate;
            error->detail = set->members;
        }
        return 0;
    }
    SSL_CTX_set_default_passwd_cb(temporary, reject_password);
    if (!load_credentials(temporary, chain, key)) {
        SSL_CTX_free(temporary);
        tls_identity_set_fail(set, POLICY_FIELD_CREDENTIAL, set->members);
        if (error) {
            error->field = POLICY_FIELD_CREDENTIAL;
            error->index = certificate;
            error->detail = set->members;
        }
        return 0;
    }
    int family = tls_context_family(temporary);
    if (!family) {
        SSL_CTX_free(temporary);
        tls_identity_set_fail(set, POLICY_FIELD_CREDENTIAL, set->members);
        if (error) {
            error->field = POLICY_FIELD_CREDENTIAL;
            error->index = certificate;
            error->detail = set->members;
        }
        return 0;
    }
    if (set->family_mask & family) {
        SSL_CTX_free(temporary);
        tls_identity_set_fail(set, SILLY_TLS_FIELD_LIMIT, set->members);
        if (error) {
            error->field = SILLY_TLS_FIELD_LIMIT;
            error->index = certificate;
            error->detail = set->members;
        }
        return 0;
    }
    X509 *leaf = SSL_CTX_get0_certificate(temporary);
    EVP_PKEY *private_key = SSL_CTX_get0_privatekey(temporary);
    STACK_OF(X509) *chain_certs = NULL;
    if (!leaf || !private_key || SSL_CTX_get0_chain_certs(temporary, &chain_certs) != 1 ||
        SSL_CTX_use_cert_and_key(map->contexts[certificate], leaf, private_key, chain_certs, 1) !=
            1 ||
        SSL_CTX_check_private_key(map->contexts[certificate]) != 1) {
        SSL_CTX_free(temporary);
        tls_identity_set_fail(set, POLICY_FIELD_CREDENTIAL, set->members);
        if (error) {
            error->field = POLICY_FIELD_CREDENTIAL;
            error->index = certificate;
            error->detail = set->members;
        }
        return 0;
    }
    if (!tls_ocsp_capture_member(map, certificate, set->members, temporary)) {
        SSL_CTX_free(temporary);
        tls_identity_set_fail(set, POLICY_FIELD_INTERNAL, set->members);
        if (error) { error->field = POLICY_FIELD_INTERNAL; error->index = certificate; error->detail = set->members; }
        return 0;
    }
    set->family_mask |= family;
    set->members++;
    SSL_CTX_free(temporary);
    return set->members;
}

int64_t silly_tls_map_add_rpk(int64_t handle, int64_t policy, tls_bytes key, tls_map_error *error) {
    tls_cert_map *map = (tls_cert_map *)(intptr_t)handle;
    if (error) {
        error->field = POLICY_FIELD_NONE;
        error->index = -1;
        error->detail = -1;
    }
    if (!map || map->sealed || map->count >= SILLY_TLS_CERTIFICATES_MAX) {
        if (error) {
            error->field = SILLY_TLS_FIELD_LIMIT;
        }
        return 0;
    }
    if (!tls_map_prepare_ca_store(map, (tls_policy *)(intptr_t)policy)) {
        if (error) {
            error->field = SILLY_TLS_FIELD_CLIENT_CA;
            error->index = map->count;
        }
        return 0;
    }
    tls_policy_error prepared = { POLICY_FIELD_NONE, -1 };
    int64_t context = silly_tls_context_create_rpk(policy, key, &prepared);
    if (!context) {
        if (error) {
            error->field = prepared.field;
            error->index = map->count;
        }
        return 0;
    }
    map->tickets_enabled = 0;
    map->has_rpk = 1;
    map->contexts[map->count++] = (SSL_CTX *)(intptr_t)context;
    return map->count;
}

static int64_t tls_map_token_for_policy(tls_cert_map *map, tls_auth_policy *policy) {
    if (!map || !policy || policy->mode != SILLY_TLS_CLIENT_AUTH_REQUIRE) {
        return 0;
    }
    if (map->has_fallback_policy && map->fallback_policy.mode == SILLY_TLS_CLIENT_AUTH_REQUIRE) {
        if (tls_map_auth_equal(policy, &map->fallback_policy)) {
            if (map->fallback_policy.token == 0) {
                map->fallback_policy.token = map->next_auth_token++;
            }
            return map->fallback_policy.token;
        }
    }
    for (int64_t i = 0; i < map->scopes; ++i) {
        tls_scope_policy *entry = &map->scope_policies[i];
        if (entry->policy.mode == SILLY_TLS_CLIENT_AUTH_REQUIRE &&
            tls_map_auth_equal(policy, &entry->policy)) {
            if (entry->token == 0) {
                entry->token = map->next_auth_token++;
                entry->policy.token = entry->token;
            }
            return entry->token;
        }
    }
    return -1;
}

static int tls_map_assign_context_tokens(tls_cert_map *map, tls_map_error *error) {
    for (int64_t i = 0; i < map->count; ++i) {
        SSL_CTX *ctx = map->contexts[i];
        tls_auth_policy *auth = tls_context_auth_get(ctx);
        if (!auth) {
            if (error) {
                error->field = POLICY_FIELD_INTERNAL;
                error->index = i;
            }
            return 0;
        }
        if (auth->mode != SILLY_TLS_CLIENT_AUTH_REQUIRE) {
            continue;
        }
        auth->token = tls_map_token_for_policy(map, auth);
        if (auth->token <= 0) {
            if (error) {
                error->field = SILLY_TLS_FIELD_CLIENT_CA;
                error->index = i;
            }
            return 0;
        }
    }
    return 1;
}

static int tls_map_assign_tokens(tls_cert_map *map, tls_map_error *error) {
    if (!map || !map->auth_enabled) {
        return 1;
    }
    if (!map->has_fallback_policy) {
        if (error) {
            error->field = SILLY_TLS_FIELD_CLIENT_CA;
        }
        return 0;
    }
    if (map->fallback_policy.mode == SILLY_TLS_CLIENT_AUTH_REQUIRE) {
        map->fallback_policy.token = tls_map_token_for_policy(map, &map->fallback_policy);
    }
    for (int64_t i = 0; i < map->scopes; ++i) {
        tls_scope_policy *entry = &map->scope_policies[i];
        if (entry->policy.mode == SILLY_TLS_CLIENT_AUTH_REQUIRE) {
            entry->token = tls_map_token_for_policy(map, &entry->policy);
            entry->policy.token = entry->token;
        }
    }
    return tls_map_assign_context_tokens(map, error);
}

int64_t silly_tls_map_seal(int64_t handle, int64_t default_certificate, tls_map_error *error) {
    tls_cert_map *map = (tls_cert_map *)(intptr_t)handle;
    if (error) {
        error->field = POLICY_FIELD_NONE;
        error->index = -1;
        error->detail = -1;
    }
    if (!map) {
        return 0;
    }
    if (map->sealed || map->count <= 0 || map->bindings <= 0) {
        if (error) {
            error->field = SILLY_TLS_FIELD_LIMIT;
        }
        return 0;
    }
    for (int64_t i = 0; i < map->count; ++i) {
        const tls_identity_set *set = &map->identity_sets[i];
        if (set->failed) {
            if (error) {
                error->field = set->failure_field;
                error->index = i;
                error->detail = set->failure_member;
            }
            return 0;
        }
        if (set->requires_alternate && set->members < SILLY_TLS_CREDENTIAL_MEMBERS_MAX) {
            if (error) {
                error->field = SILLY_TLS_FIELD_LIMIT;
                error->index = i;
                error->detail = 1;
            }
            return 0;
        }
    }
    for (int64_t b = 0; b < map->bindings; ++b) {
        if (map->table[b].certificate < 0 || map->table[b].certificate >= map->count) {
            if (error) {
                error->field = SILLY_TLS_FIELD_LIMIT;
                error->index = map->table[b].certificate;
            }
            return 0;
        }
    }
    for (int64_t i = 0; i < map->count; ++i) {
        int bound = 0;
        for (int64_t b = 0; b < map->bindings && !bound; ++b) {
            bound = map->table[b].certificate == i;
        }
        if (!bound) {
            if (error) {
                error->field = SILLY_TLS_FIELD_LIMIT;
                error->index = i;
            }
            return 0;
        }
    }
    if (default_certificate < -1 || default_certificate >= map->count) {
        if (error) {
            error->field = SILLY_TLS_FIELD_LIMIT;
            error->index = default_certificate;
        }
        return 0;
    }
    if (!tls_map_assign_tokens(map, error)) {
        return 0;
    }
    if (map->auth_enabled || map->has_rpk) {
        map->tickets_enabled = 0;
    }
    for (int64_t i = 0; i < map->count; ++i) {
        if (SSL_CTX_get_verify_mode(map->contexts[i]) & SSL_VERIFY_PEER) {
            map->tickets_enabled = 0;
        }
    }
    tls_policy ticket_profile = { 0 };
    ticket_profile.tickets_enabled = map->tickets_enabled;
    ticket_profile.ticket_lifetime = map->ticket_lifetime;
    ticket_profile.ticket_maximum = map->ticket_maximum;
    for (int64_t i = 0; i < map->count; ++i) {
        if (!configure_tickets(map->contexts[i], &ticket_profile, 0, map->tickets_enabled)) {
            if (error) {
                error->field = SILLY_TLS_FIELD_TICKETS;
                error->index = i;
            }
            return 0;
        }
    }
    map->fallback = default_certificate;
    int64_t published_index = map->fallback;
    if (published_index < 0) {
        published_index = 0;
    }
    SSL_CTX *published = map->contexts[published_index];
    if (map->tickets_enabled) {
        for (int64_t i = 0; i < map->count; ++i) {
            if (!tls_ticket_owner_share(map->contexts[i], published) ||
                !tls_ticket_bind_admin_scope(map->contexts[i],
                    (tls_bytes){ map->ticket_policy_scope, sizeof(map->ticket_policy_scope) })) {
                if (error) {
                    error->field = SILLY_TLS_FIELD_TICKETS;
                    error->index = i;
                }
                return 0;
            }
        }
    }
    int slot = tls_map_slot();
    if (slot < 0 || SSL_CTX_set_ex_data(published, slot, map) != 1) {
        map->fallback = -1;
        if (error) {
            error->field = POLICY_FIELD_INTERNAL;
        }
        return 0;
    }
    for (int64_t i = 0; i < map->count; ++i) {
        SSL_CTX *ctx = map->contexts[i];
        if (map->has_rpk || map->tickets_enabled) {
            SSL_CTX_set_client_hello_cb(ctx, select_sni_client_hello, map);
        }
        if (SSL_CTX_set_tlsext_servername_callback(ctx, select_sni) != 1 ||
            SSL_CTX_set_tlsext_servername_arg(ctx, map) != 1) {
            SSL_CTX_set_ex_data(published, slot, NULL);
            map->fallback = -1;
            if (error) {
                error->field = POLICY_FIELD_INTERNAL;
            }
            return 0;
        }
    }

    map->sealed = 1;
    map->refs++;
    return (int64_t)(intptr_t)published;
}

int64_t silly_tls_ticket_attach_shared(int64_t context, int32_t fd, tls_bytes scope) {
    SSL_CTX *published = (SSL_CTX *)(intptr_t)context;
    tls_cert_map *map = tls_map_of(context);
    if (!tls_ticket_attach_shared_context(published, fd, scope)) {
        return 0;
    }
    if (map) {
        for (int64_t i = 0; i < map->count; ++i) {
            SSL_CTX *target = map->contexts[i];
            if (target != published && !tls_ticket_bind_admin_scope(target, scope)) {
                return 0;
            }
        }
    }
    return 1;
}

int64_t silly_tls_map_certificate_count(int64_t context) {
    tls_cert_map *map = tls_map_of(context);
    if (!map) {
        return -1;
    }
    return map->count;
}

int64_t silly_tls_map_binding_count(int64_t context) {
    tls_cert_map *map = tls_map_of(context);
    if (!map) {
        return -1;
    }
    return map->bindings;
}

int64_t silly_tls_map_client_ca_store_count(int64_t context) {
    tls_cert_map *map = tls_map_of(context);
    if (!map) {
        return -1;
    }
    return map->ca_stores;
}

int64_t silly_tls_map_client_ca_store_shared(int64_t context, int64_t certificate) {
    tls_cert_map *map = tls_map_of(context);
    if (!map || certificate < 0 || certificate >= map->count) {
        return 0;
    }
    SSL_CTX *ctx = map->contexts[certificate];
    tls_auth_policy *auth = tls_context_auth_get(ctx);
    if (!auth || auth->mode != SILLY_TLS_CLIENT_AUTH_REQUIRE) {
        return 0;
    }
    X509_STORE *verify_store = NULL;
    if (SSL_CTX_get0_verify_cert_store(ctx, &verify_store) != 1 || !verify_store) {
        return 0;
    }
    for (int64_t i = 0; i < map->ca_stores; ++i) {
        const tls_map_ca_store *entry = &map->ca_store_cache[i];
        if (entry->path_length == auth->ca_file_length &&
            memcmp(entry->path, auth->ca_file, (size_t)entry->path_length) == 0) {
            return verify_store == entry->store;
        }
    }
    return 0;
}

int64_t silly_tls_map_default(int64_t context) {
    tls_cert_map *map = tls_map_of(context);
    if (!map) {
        return -2;
    }
    return map->fallback;
}

int64_t silly_tls_map_lookup(int64_t context, tls_bytes name) {
    tls_cert_map *map = tls_map_of(context);
    if (!map) {
        return -2;
    }
    if (!name.data || name.len == 0) {
        return map->fallback;
    }
    char normalized[254];
    int64_t length =
        silly_tls_normalize_name(name, (tls_bytes){ (uint8_t *)normalized, sizeof(normalized) });
    if (length < 0) {
        return -3;
    }
    int64_t found = tls_map_find(map, normalized, length);
    if (found >= 0) {
        return map->table[found].certificate;
    }
    return map->fallback;
}

static int bio_create(BIO *b) {
    BIO_set_init(b, 1);
    BIO_set_data(b, NULL);
    return 1;
}

static int bio_destroy(BIO *b) {
    if (b) {
        BIO_set_init(b, 0);
    }
    return 1;
}

static int bio_read_socket(BIO *b, char *out, int len) {
    BIO_clear_retry_flags(b);
    int r = (int)recv((int)(intptr_t)BIO_get_data(b), out, (size_t)len, 0);
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        BIO_set_retry_read(b);
    }
    return r;
}

static int bio_write_socket(BIO *b, const char *in, int len) {
    BIO_clear_retry_flags(b);
#ifdef MSG_NOSIGNAL
    int r = (int)send((int)(intptr_t)BIO_get_data(b), in, (size_t)len, MSG_NOSIGNAL);
#else
    int r = (int)send((int)(intptr_t)BIO_get_data(b), in, (size_t)len, 0);
#endif
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        BIO_set_retry_write(b);
    }
    return r;
}

static long bio_control(BIO *b, int command, long number, void *ptr) {
    (void)number;
    if (command == BIO_C_GET_FD) {
        int fd = (int)(intptr_t)BIO_get_data(b);
        if (ptr) {
            *(int *)ptr = fd;
        }
        return fd;
    }
    if (command == BIO_CTRL_FLUSH) {
        return 1;
    }
    return 0;
}

typedef struct {
    uint8_t *buf;
    size_t offset;
    size_t len;
    int32_t fd;
} tls_prefix_bio;

static int bio_destroy_prefix(BIO *b) {
    if (b) {
        tls_prefix_bio *state = (tls_prefix_bio *)BIO_get_data(b);
        if (state) {
            free(state->buf);
            free(state);
            BIO_set_data(b, NULL);
        }
        BIO_set_init(b, 0);
    }
    return 1;
}

static int bio_read_prefix(BIO *b, char *out, int len) {
    BIO_clear_retry_flags(b);
    tls_prefix_bio *state = (tls_prefix_bio *)BIO_get_data(b);
    if (!state || len <= 0) {
        return -1;
    }
    if (state->offset < state->len) {
        size_t avail = state->len - state->offset;
        size_t take = (size_t)len < avail ? (size_t)len : avail;
        memcpy(out, state->buf + state->offset, take);
        state->offset += take;
        if (state->offset == state->len) {
            free(state->buf);
            state->buf = NULL;
        }
        return (int)take;
    }
    int r = (int)recv(state->fd, out, (size_t)len, 0);
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        BIO_set_retry_read(b);
    }
    return r;
}

static int bio_write_prefix(BIO *b, const char *in, int len) {
    BIO_clear_retry_flags(b);
    tls_prefix_bio *state = (tls_prefix_bio *)BIO_get_data(b);
    if (!state) {
        return -1;
    }
#ifdef MSG_NOSIGNAL
    int r = (int)send(state->fd, in, (size_t)len, MSG_NOSIGNAL);
#else
    int r = (int)send(state->fd, in, (size_t)len, 0);
#endif
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        BIO_set_retry_write(b);
    }
    return r;
}

static long bio_control_prefix(BIO *b, int command, long number, void *ptr) {
    (void)number;
    tls_prefix_bio *state = (tls_prefix_bio *)BIO_get_data(b);
    if (command == BIO_C_GET_FD) {
        int fd = state ? state->fd : -1;
        if (ptr) {
            *(int *)ptr = fd;
        }
        return fd;
    }
    if (command == BIO_CTRL_FLUSH) {
        return 1;
    }
    return 0;
}

static int64_t create_ssl_mode(
    int64_t context, int32_t fd, bool http2, const uint8_t *prefix, int64_t prefix_len) {
    if (!context || fd < 0) {
        return 0;
    }
    SSL *s = SSL_new((SSL_CTX *)(intptr_t)context);
    if (!s) {
        return 0;
    }
    tls_cert_map *map = tls_map_of(context);
    int map_slot = tls_ssl_map_slot();
    if (map_slot < 0 || SSL_set_ex_data(s, map_slot, map) != 1) {
        SSL_free(s);
        return 0;
    }
    if (http2) {
        int slot = h2_mode_slot();
        if (slot < 0 || SSL_set_ex_data(s, slot, (void *)(intptr_t)1) != 1) {
            SSL_free(s);
            return 0;
        }
        h2_apply_options(s);
    }
#ifdef SO_NOSIGPIPE
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0) {
        SSL_free(s);
        return 0;
    }
#endif
    bool has_prefix = prefix && prefix_len > 0;
    BIO_METHOD *method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, has_prefix ? "silly prefix socket" : "silly socket");
    if (!method || !BIO_meth_set_create(method, bio_create) ||
        !BIO_meth_set_destroy(method, has_prefix ? bio_destroy_prefix : bio_destroy) ||
        !BIO_meth_set_read(method, has_prefix ? bio_read_prefix : bio_read_socket) ||
        !BIO_meth_set_write(method, has_prefix ? bio_write_prefix : bio_write_socket) ||
        !BIO_meth_set_ctrl(method, has_prefix ? bio_control_prefix : bio_control)) {
        BIO_meth_free(method);
        SSL_free(s);
        return 0;
    }
    BIO *bio = BIO_new(method);
    if (!bio) {
        BIO_meth_free(method);
        SSL_free(s);
        return 0;
    }
    if (has_prefix) {
        tls_prefix_bio *state = calloc(1, sizeof(*state));
        uint8_t *copy = state ? malloc((size_t)prefix_len) : NULL;
        if (!state || !copy) {
            free(copy);
            free(state);
            BIO_free(bio);
            BIO_meth_free(method);
            SSL_free(s);
            return 0;
        }
        memcpy(copy, prefix, (size_t)prefix_len);
        state->fd = fd;
        state->len = (size_t)prefix_len;
        state->buf = copy;
        BIO_set_data(bio, state);
    } else {
        BIO_set_data(bio, (void *)(intptr_t)fd);
    }
    SSL_set_bio(s, bio, bio);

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
    if (!s) {
        return;
    }
    BIO_METHOD *method = SSL_get_app_data(s);
    SSL_free(s);
    BIO_meth_free(method);
}

#define TLS_SESSION_LIMIT ((size_t)1024 * 1024)

static int64_t session_create_mode(
    int64_t context, int32_t fd, size_t limit, bool http2, const uint8_t *prefix, int64_t prefix_len) {
    if (!context || fd < 0 || h2_mode_slot() < 0 ||
        limit <= sizeof(tls_session) + sizeof(struct tls_budget)) {
        return 0;
    }
    tls_session *session = calloc(1, sizeof(*session));
    struct tls_budget *budget =
        tls_take_account(limit - sizeof(*session) - sizeof(struct tls_budget));
    if (!session || !budget) {
        free(session);
        if (budget) {
            tls_return_account(budget);
        }
        return 0;
    }
    session->budget = budget;
    tls_current_budget = budget;
    session->ssl = create_ssl_mode(context, fd, http2, prefix, prefix_len);
    if (!session->ssl) {
        tls_current_budget = NULL;
        tls_return_account(budget);
        free(session);
        return 0;
    }
    tls_current_budget = NULL;
    return (int64_t)(intptr_t)session;
}

int64_t silly_tls_session_create_limited(int64_t context, int32_t fd, size_t limit) {
    return session_create_mode(context, fd, limit, false, NULL, 0);
}

static int64_t session_create_http2(int64_t context, int32_t fd) {
    return session_create_mode(context, fd, TLS_SESSION_LIMIT, true, NULL, 0);
}

static int64_t session_create_buffered(
    int64_t context, int32_t fd, const uint8_t *prefix, int64_t prefix_len) {
    return session_create_mode(context, fd, TLS_SESSION_LIMIT, false, prefix, prefix_len);
}

static int64_t session_create_buffered_http2(
    int64_t context, int32_t fd, const uint8_t *prefix, int64_t prefix_len) {
    return session_create_mode(context, fd, TLS_SESSION_LIMIT, true, prefix, prefix_len);
}

int64_t silly_tls_session_create(int64_t context, int32_t fd) {
    return silly_tls_session_create_limited(context, fd, TLS_SESSION_LIMIT);
}

void silly_tls_session_free(int64_t h) {
    tls_session *session = (tls_session *)(intptr_t)h;
    if (!session) {
        return;
    }
    tls_current_budget = session->budget;
    free_ssl(session->ssl);
    tls_current_budget = NULL;
    tls_return_account(session->budget);
    free(session);
}

static int64_t session_ssl(int64_t h) {
    tls_session *session = (tls_session *)(intptr_t)h;
    if (!session) {
        return 0;
    }
    return session->ssl;
}

static int64_t outcome(SSL *s, int result) {
    if (result > 0) {
        return result;
    }
    switch (SSL_get_error(s, result)) {
    case SSL_ERROR_WANT_READ:
        return -1;
    case SSL_ERROR_WANT_WRITE:
        return -2;
    case SSL_ERROR_ZERO_RETURN:
        return -3;
    default:
        return -4;
    }
}

static int64_t perform_handshake(int64_t h) {
    SSL *s = (SSL *)(intptr_t)h;
    if (!s) {
        return -4;
    }
    ERR_clear_error();
    int r = SSL_accept(s);
    return outcome(s, r);
}

static int64_t perform_read(int64_t h, tls_bytes b) {
    SSL *s = (SSL *)(intptr_t)h;
    if (!s || !b.data || b.len <= 0 || b.len > INT_MAX) {
        return -4;
    }
    ERR_clear_error();
    int r = SSL_read(s, b.data, (int)b.len);
    return outcome(s, r);
}

static int64_t perform_write(int64_t h, tls_bytes b) {
    SSL *s = (SSL *)(intptr_t)h;
    if (!s || !b.data || b.len <= 0 || b.len > INT_MAX) {
        return -4;
    }
    ERR_clear_error();
    int r = SSL_write(s, b.data, (int)b.len);
    return outcome(s, r);
}

static int64_t perform_close(int64_t h) {
    SSL *s = (SSL *)(intptr_t)h;
    if (!s) {
        return -4;
    }
    ERR_clear_error();
    int r = SSL_shutdown(s);

    if (r == 0) {
        return 1;
    }
    return outcome(s, r);
}

int64_t silly_tls_alpn(int64_t h) {
    if (!h) {
        return -1;
    }
    const unsigned char *p = NULL;
    unsigned int n = 0;
    SSL_get0_alpn_selected((SSL *)(intptr_t)session_ssl(h), &p, &n);
    if (n == 2 && memcmp(p, "h2", 2) == 0) {
        return 2;
    }
    if (n == 8 && memcmp(p, "http/1.1", 8) == 0) {
        return 1;
    }
    return 0;
}

static bool h2_tls_policy_allowed(SSL *ssl) {
    int version = SSL_version(ssl);
    if (version < TLS1_2_VERSION || SSL_get_current_compression(ssl) != NULL) {
        return false;
    }
    if (version != TLS1_2_VERSION) {
        return true;
    }
    const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
    if (!cipher || !SSL_CIPHER_is_aead(cipher)) {
        return false;
    }
    int key_exchange = SSL_CIPHER_get_kx_nid(cipher);
    return key_exchange == NID_kx_ecdhe || key_exchange == NID_kx_dhe;
}

int64_t silly_tls_handshake(int64_t h) {
    if (!h) {
        return -4;
    }
    tls_current_budget = ((tls_session *)(intptr_t)h)->budget;
    int64_t result = perform_handshake(session_ssl(h));
    if (result > 0) {
        SSL *ssl = (SSL *)(intptr_t)session_ssl(h);
        if (silly_tls_alpn(h) == 2 && !h2_tls_policy_allowed(ssl)) {
            result = -4;
        }
        ((tls_session *)(intptr_t)h)->verified_auth_token = tls_session_auth_token(ssl);
    }
    tls_current_budget = NULL;
    return result;
}

int64_t silly_tls_read(int64_t h, tls_bytes b) {
    if (!h) {
        return -4;
    }
    tls_current_budget = ((tls_session *)(intptr_t)h)->budget;
    int64_t result = perform_read(session_ssl(h), b);
    tls_current_budget = NULL;
    return result;
}

int64_t silly_tls_write(int64_t h, tls_bytes b) {
    if (!h) {
        return -4;
    }
    tls_current_budget = ((tls_session *)(intptr_t)h)->budget;
    int64_t result = perform_write(session_ssl(h), b);
    tls_current_budget = NULL;
    return result;
}

int64_t silly_tls_close(int64_t h) {
    if (!h) {
        return -4;
    }
    tls_current_budget = ((tls_session *)(intptr_t)h)->budget;
    int64_t result = perform_close(session_ssl(h));
    tls_current_budget = NULL;
    return result;
}

int64_t silly_tls_pending(int64_t h) {
    if (!h) {
        return 0;
    }
    return SSL_pending((SSL *)(intptr_t)session_ssl(h));
}

static SSL *tls_session_ssl(int64_t handle) {
    tls_session *session = (tls_session *)(intptr_t)handle;
    if (!session) {
        return NULL;
    }
    return (SSL *)(intptr_t)session->ssl;
}

static tls_cert_map *tls_session_map(SSL *ssl) {
    int slot = tls_ssl_map_slot();
    if (!ssl || slot < 0) {
        return NULL;
    }
    return SSL_get_ex_data(ssl, slot);
}

static tls_auth_policy *tls_ssl_auth_policy(SSL *ssl) {
    if (!ssl) {
        return NULL;
    }
    return tls_context_auth_get(SSL_get_SSL_CTX(ssl));
}

static int64_t tls_session_auth_token(SSL *ssl) {
    tls_auth_policy *auth = tls_ssl_auth_policy(ssl);
    if (!ssl || !auth || auth->mode != SILLY_TLS_CLIENT_AUTH_REQUIRE || auth->token <= 0 ||
        SSL_get_verify_result(ssl) != X509_V_OK) {
        return 0;
    }
    X509 *peer = SSL_get1_peer_certificate(ssl);
    if (!peer) {
        return 0;
    }
    X509_free(peer);
    return auth->token;
}

int64_t silly_tls_session_client_policy(int64_t handle) {
    tls_session *session = (tls_session *)(intptr_t)handle;
    if (!session) {
        return 0;
    }
    return session->verified_auth_token;
}

int64_t silly_tls_session_selected_client_policy(int64_t handle) {
    SSL *ssl = tls_session_ssl(handle);
    int slot = tls_ssl_selected_policy_slot();
    if (!ssl || slot < 0) {
        return -1;
    }
    void *encoded = SSL_get_ex_data(ssl, slot);
    if (!encoded) {
        return -1;
    }
    return (int64_t)(intptr_t)encoded - 1;
}

int64_t silly_tls_session_scope_guard(
    int64_t handle, int64_t listener_id, const uint8_t *scope, int64_t len) {
    SSL *ssl = tls_session_ssl(handle);
    tls_cert_map *map = tls_session_map(ssl);
    if (!ssl || !map || !map->auth_enabled) {
        return 1;
    }
    if (listener_id != map->listener_id || len < 0 || len >= SILLY_TLS_SCOPE_MAX ||
        (len > 0 && (!scope || memchr(scope, 0, (size_t)len)))) {
        return 0;
    }
    if (len == 0) {
        scope = NULL;
    }
    const tls_auth_policy *expected = NULL;
    for (int64_t i = 0; i < map->scopes; ++i) {
        const tls_scope_policy *entry = &map->scope_policies[i];
        if (entry->listener_id != listener_id || entry->length != len ||
            (len > 0 && memcmp(entry->scope, scope, (size_t)len) != 0)) {
            continue;
        }
        expected = &entry->policy;
        break;
    }
    if (!expected && map->has_fallback_policy) {
        expected = &map->fallback_policy;
    }
    if (!expected || expected->mode != SILLY_TLS_CLIENT_AUTH_REQUIRE) {
        return 1;
    }
    return expected->token > 0 && silly_tls_session_client_policy(handle) == expected->token;
}

static int64_t table_read(int64_t h, uint8_t *p, int64_t n) {
    return silly_tls_read(h, (tls_bytes){ p, n });
}

static int64_t table_write(int64_t h, const uint8_t *p, int64_t n) {
    return silly_tls_write(h, (tls_bytes){ (uint8_t *)p, n });
}

static int64_t table_protocol(int64_t h) {
    int64_t protocol = SILLY_TLS_PROTOCOL_FALLBACK;
    int64_t selected = silly_tls_alpn(h);
    if (selected == 1) {
        protocol = SILLY_TLS_PROTOCOL_NEGOTIATED;
    } else if (selected == 2) {
        protocol = SILLY_TLS_PROTOCOL_HTTP2;
    }
    tls_cert_map *map = tls_session_map(tls_session_ssl(h));
    if (map && map->auth_enabled) {
        protocol |= SILLY_TLS_PROTOCOL_SCOPE_GUARD;
    }
    return protocol;
}

static int64_t context_retain(int64_t context) {
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)context;
    if (!ctx || SSL_CTX_up_ref(ctx) != 1) {
        return 0;
    }
    return context;
}

static int64_t table_telemetry(int64_t h, struct silly_tls_telemetry *out) {
    return silly_tls_fill_telemetry(tls_session_ssl(h), out);
}

int64_t silly_tls_dispatch(void) {
    static const struct silly_tls_dispatch table = { silly_tls_session_create,
        silly_tls_session_free, silly_tls_handshake, table_read, table_write, silly_tls_pending,
        table_protocol, silly_tls_close, context_retain, silly_tls_context_free, tls_inventory_fits,
        silly_tls_session_scope_guard, tls_ticket_rotation_state, tls_ticket_rotate,
        session_create_buffered, table_telemetry };
    return (int64_t)(intptr_t)&table;
}

int64_t silly_tls_dispatch_http2(void) {
    static const struct silly_tls_dispatch table = { session_create_http2, silly_tls_session_free,
        silly_tls_handshake, table_read, table_write, silly_tls_pending, table_protocol,
        silly_tls_close, context_retain, silly_tls_context_free, tls_inventory_fits,
        silly_tls_session_scope_guard, tls_ticket_rotation_state, tls_ticket_rotate,
        session_create_buffered_http2, table_telemetry };
    return (int64_t)(intptr_t)&table;
}
