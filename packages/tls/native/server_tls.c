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

static int select_alpn(SSL *ssl, const unsigned char **out, unsigned char *outlen,
    const unsigned char *in, unsigned int len, void *arg) {
    (void)ssl;
    (void)arg;
    for (unsigned int i = 0; i < len;) {
        unsigned int n = in[i++];
        if (n > len - i) {
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        if (n == 8 && memcmp(in + i, "http/1.1", 8) == 0) {
            *out = in + i;
            *outlen = 8;
            return SSL_TLSEXT_ERR_OK;
        }
        i += n;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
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
} tls_policy;

#define POLICY_FIELD_NONE 0
#define POLICY_FIELD_CREDENTIAL 1
#define POLICY_FIELD_VERSION 2
#define POLICY_FIELD_CIPHERS 3
#define POLICY_FIELD_GROUPS 4
#define POLICY_FIELD_PREFERENCE 5
#define POLICY_FIELD_INTERNAL 6

#define GROUP_RESOLVE_INTERNAL (-2)

int64_t silly_tls_policy_new(void) {
    return (int64_t)(intptr_t)calloc(1, sizeof(tls_policy));
}

void silly_tls_policy_free(int64_t handle) {
    tls_policy *policy = (tls_policy *)(intptr_t)handle;
    if (!policy) {
        return;
    }
    free(policy->ciphers12);
    free(policy->ciphers13);
    free(policy->groups);
    free(policy);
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

static int64_t tls_context_create_credential(
    int64_t handle, tls_bytes chain, tls_bytes key, int raw_public_key, tls_policy_error *error) {
    const tls_policy *policy = (const tls_policy *)(intptr_t)handle;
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
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_alpn_select_cb(ctx, select_alpn, NULL);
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
    return tls_context_create_credential(handle, chain, key, 0, error);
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
    return tls_context_create_credential(handle, (tls_bytes){ NULL, 0 }, key, 1, error);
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
    SSL_CTX *contexts[SILLY_TLS_CERTIFICATES_MAX];
    tls_identity_set identity_sets[SILLY_TLS_CERTIFICATES_MAX];
    tls_name_binding table[SILLY_TLS_BINDINGS_MAX];
} tls_cert_map;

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
    free(map);
}

static int tls_map_slot(int create) {
    static int index = -1;
    if (index < 0 && create) {
        index = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, tls_map_detach);
    }
    return index;
}

static tls_cert_map *tls_map_of(int64_t context) {
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)context;
    int index = -1;
    if (ctx) {
        index = tls_map_slot(0);
    }
    if (index < 0) {
        return NULL;
    }
    return (tls_cert_map *)SSL_CTX_get_ex_data(ctx, index);
}

static void tls_map_release(tls_cert_map *map) {
    if (!map || --map->refs > 0) {
        return;
    }
    for (int64_t i = 0; i < map->count; ++i) {
        SSL_CTX_free(map->contexts[i]);
    }
    free(map);
}

void silly_tls_map_free(int64_t handle) {
    tls_map_release((tls_cert_map *)(intptr_t)handle);
}

int64_t silly_tls_map_new(void) {

    tls_cert_map *map = calloc(1, sizeof(*map));
    if (!map) {
        return 0;
    }
    map->refs = 1;
    map->fallback = -1;
    return (int64_t)(intptr_t)map;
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
    return 1;
}

#if OPENSSL_VERSION_NUMBER >= 0x30200000L && !defined(LIBRESSL_VERSION_NUMBER) &&                  \
    !defined(OPENSSL_NO_RPK)
static int select_sni_client_hello(SSL *ssl, int *alert, void *arg) {
    const tls_cert_map *map = (const tls_cert_map *)arg;
    if (!map) {
        if (alert) {
            *alert = SSL_AD_INTERNAL_ERROR;
        }
        return SSL_CLIENT_HELLO_ERROR;
    }
    const unsigned char *extension = NULL;
    size_t extension_length = 0;
    int present =
        SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_server_name, &extension, &extension_length);
    if (!present) {
        if (tls_map_apply_choice(ssl, map, NULL, 0, alert, 1)) {
            return SSL_CLIENT_HELLO_SUCCESS;
        }
        return SSL_CLIENT_HELLO_ERROR;
    }
    if (!extension || extension_length < 2) {
        goto malformed;
    }
    size_t list_length = ((size_t)extension[0] << 8) | extension[1];
    if (list_length == 0 || list_length != extension_length - 2) {
        goto malformed;
    }
    const unsigned char *hostname = NULL;
    size_t hostname_length = 0;
    size_t cursor = 2;
    while (cursor < extension_length) {
        if (extension_length - cursor < 3) {
            goto malformed;
        }
        unsigned char name_type = extension[cursor++];
        size_t name_length = ((size_t)extension[cursor] << 8) | extension[cursor + 1];
        cursor += 2;
        if (name_length == 0 || name_length > extension_length - cursor) {
            goto malformed;
        }
        if (name_type == TLSEXT_NAMETYPE_host_name) {
            if (hostname) {
                goto malformed;
            }
            hostname = extension + cursor;
            hostname_length = name_length;
        }
        cursor += name_length;
    }
    if (tls_map_apply_choice(ssl, map, hostname, hostname_length, alert, 1)) {
        return SSL_CLIENT_HELLO_SUCCESS;
    }
    return SSL_CLIENT_HELLO_ERROR;

malformed:
    if (alert) {
        *alert = SSL_AD_DECODE_ERROR;
    }
    return SSL_CLIENT_HELLO_ERROR;
}
#endif

static int select_sni(SSL *ssl, int *al, void *arg) {
    const tls_cert_map *map = (const tls_cert_map *)arg;
    if (!map) {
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
    tls_policy_error prepared = { POLICY_FIELD_NONE, -1 };
    int64_t context = silly_tls_context_create_policy(policy, chain, key, &prepared);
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
    tls_policy_error prepared = { POLICY_FIELD_NONE, -1 };
    int64_t context = silly_tls_context_create_rpk(policy, key, &prepared);
    if (!context) {
        if (error) {
            error->field = prepared.field;
            error->index = map->count;
        }
        return 0;
    }
    map->contexts[map->count++] = (SSL_CTX *)(intptr_t)context;
    return map->count;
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
    map->fallback = default_certificate;
    int64_t published_index = map->fallback;
    if (published_index < 0) {
        published_index = 0;
    }
    SSL_CTX *published = map->contexts[published_index];
    int slot = tls_map_slot(1);
    if (slot < 0 || SSL_CTX_set_ex_data(published, slot, map) != 1) {
        map->fallback = -1;
        if (error) {
            error->field = POLICY_FIELD_INTERNAL;
        }
        return 0;
    }
#if OPENSSL_VERSION_NUMBER >= 0x30200000L && !defined(LIBRESSL_VERSION_NUMBER) &&                  \
    !defined(OPENSSL_NO_RPK)
    int has_rpk = 0;
    for (int64_t i = 0; i < map->count; ++i) {
        SSL_CTX *ctx = map->contexts[i];
        if (!SSL_CTX_get0_certificate(ctx)) {
            has_rpk = 1;
        }
    }
#endif
    for (int64_t i = 0; i < map->count; ++i) {
        SSL_CTX *ctx = map->contexts[i];
#if OPENSSL_VERSION_NUMBER >= 0x30200000L && !defined(LIBRESSL_VERSION_NUMBER) &&                  \
    !defined(OPENSSL_NO_RPK)
        if (has_rpk) {
            SSL_CTX_set_client_hello_cb(ctx, select_sni_client_hello, map);
        }
#endif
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
    (void)b;
    (void)number;
    (void)ptr;
    if (command == BIO_CTRL_FLUSH) {
        return 1;
    }
    return 0;
}

static int64_t create_ssl(int64_t context, int32_t fd) {
    if (!context || fd < 0) {
        return 0;
    }
    SSL *s = SSL_new((SSL_CTX *)(intptr_t)context);
    if (!s) {
        return 0;
    }
#ifdef SO_NOSIGPIPE
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0) {
        SSL_free(s);
        return 0;
    }
#endif
    BIO_METHOD *method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "silly socket");
    if (!method || !BIO_meth_set_create(method, bio_create) ||
        !BIO_meth_set_destroy(method, bio_destroy) || !BIO_meth_set_read(method, bio_read_socket) ||
        !BIO_meth_set_write(method, bio_write_socket) || !BIO_meth_set_ctrl(method, bio_control)) {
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
    BIO_set_data(bio, (void *)(intptr_t)fd);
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

#define TLS_SESSION_LIMIT (1024 * 1024)

int64_t silly_tls_session_create_limited(int64_t context, int32_t fd, size_t limit) {
    if (!context || fd < 0 || limit <= sizeof(tls_session) + sizeof(struct tls_budget)) {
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

int64_t silly_tls_handshake(int64_t h) {
    if (!h) {
        return -4;
    }
    tls_current_budget = ((tls_session *)(intptr_t)h)->budget;
    int64_t result = perform_handshake(session_ssl(h));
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

int64_t silly_tls_alpn(int64_t h) {
    if (!h) {
        return -1;
    }
    const unsigned char *p = NULL;
    unsigned int n = 0;
    SSL_get0_alpn_selected((SSL *)(intptr_t)session_ssl(h), &p, &n);
    if (n == 8 && memcmp(p, "http/1.1", 8) == 0) {
        return 1;
    }
    return 0;
}

static int64_t table_read(int64_t h, uint8_t *p, int64_t n) {
    return silly_tls_read(h, (tls_bytes){ p, n });
}

static int64_t table_write(int64_t h, const uint8_t *p, int64_t n) {
    return silly_tls_write(h, (tls_bytes){ (uint8_t *)p, n });
}

static int64_t table_protocol(int64_t h) {
    if (silly_tls_alpn(h) == 1) {
        return 2;
    }
    return 1;
}

static int64_t context_retain(int64_t context) {
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)context;
    if (!ctx || SSL_CTX_up_ref(ctx) != 1) {
        return 0;
    }
    return context;
}

int64_t silly_tls_dispatch(void) {
    static const struct silly_tls_dispatch table = { silly_tls_session_create,
        silly_tls_session_free, silly_tls_handshake, table_read, table_write, silly_tls_pending,
        table_protocol, silly_tls_close, context_retain, silly_tls_context_free,
        tls_inventory_fits };
    return (int64_t)(intptr_t)&table;
}
