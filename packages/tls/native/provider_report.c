#include <openssl/ssl.h>
#include <openssl/err.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "provider_report.h"

int64_t silly_tls_linked_version(tls_bytes output) {
    const char *version = OpenSSL_version(OPENSSL_VERSION);
    size_t length = strlen(version);
    if (output.len < 0 || length > (uint64_t)output.len) {
        return -1;
    }
    memcpy(output.data, version, length);
    return (int64_t)length;
}

typedef struct {
    char **names;
    size_t count;
    size_t capacity;
} group_report;

static int report_group(group_report *report, const char *name) {
    for (size_t i = 0; i < report->count; ++i) {
        if (strcmp(report->names[i], name) == 0) {
            return 1;
        }
    }
    if (report->count == report->capacity) {
        size_t capacity = report->capacity ? report->capacity * 2 : 16;
        if (capacity > 4096) {
            return 0;
        }
        char **next = realloc(report->names, capacity * sizeof(*next));
        if (!next) {
            return 0;
        }
        report->names = next;
        report->capacity = capacity;
    }
    size_t length = strlen(name) + 1;
    char *copy = malloc(length);
    if (!copy) {
        return 0;
    }
    memcpy(copy, name, length);
    report->names[report->count++] = copy;
    return 1;
}

static int compare_report_groups(const void *left, const void *right) {
    return strcmp(*(char *const *)left, *(char *const *)right);
}

#if defined(SSL_CTRL_GET0_IMPLEMENTED_GROUPS)

static int enumerate_report_groups(SSL_CTX *probe, group_report *report) {
    STACK_OF(OPENSSL_CSTRING) *names = sk_OPENSSL_CSTRING_new_null();
    if (!names) {
        return 0;
    }
    int ok = SSL_CTX_get0_implemented_groups(probe, 0, names) == 1;
    for (int i = 0; ok && i < sk_OPENSSL_CSTRING_num(names); ++i) {
        ok = report_group(report, sk_OPENSSL_CSTRING_value(names, i));
    }
    sk_OPENSSL_CSTRING_free(names);
    return ok;
}

int32_t silly_tls_key_exchanges_scope(void) {
    return 1;
}

#elif OPENSSL_VERSION_NUMBER >= 0x30000000L

#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

typedef struct {
    SSL_CTX *probe;
    group_report *report;
    unsigned int ids[4096];
    size_t count;
    int failed;
} provider_report;

static int provider_group(const OSSL_PARAM params[], void *argument) {
    provider_report *state = argument;
    const OSSL_PARAM *name_param = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME);
    const OSSL_PARAM *id_param = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_ID);
    const char *name = NULL;
    unsigned int id = 0;
    if (!name_param || !id_param || !OSSL_PARAM_get_utf8_string_ptr(name_param, &name) ||
        !OSSL_PARAM_get_uint(id_param, &id)) {
        state->failed = 1;
        return 0;
    }
    for (size_t i = 0; i < state->count; ++i) {
        if (state->ids[i] == id) {
            return 1;
        }
    }
    if (SSL_CTX_set1_groups_list(state->probe, name) != 1) {
        ERR_clear_error();
        return 1;
    }
    if (state->count >= sizeof(state->ids) / sizeof(state->ids[0]) ||
        !report_group(state->report, name)) {
        state->failed = 1;
        return 0;
    }
    state->ids[state->count++] = id;
    return 1;
}

static int report_provider(OSSL_PROVIDER *provider, void *argument) {
    provider_report *state = argument;
    ERR_clear_error();
    if (OSSL_PROVIDER_get_capabilities(provider, "TLS-GROUP", provider_group, state) != 1 &&
        ERR_peek_error() != 0) {
        state->failed = 1;
    }
    return !state->failed;
}

static int enumerate_report_groups(SSL_CTX *probe, group_report *report) {
    provider_report state = { .probe = probe, .report = report };
    return OSSL_PROVIDER_do_all(NULL, report_provider, &state) == 1 && !state.failed;
}

int32_t silly_tls_key_exchanges_scope(void) {
    return 2;
}

#else

static int enumerate_report_groups(SSL_CTX *probe, group_report *report) {
    const char *names[] = { "P-256", "P-384", "P-521", "X25519", "X448", "ffdhe2048", "ffdhe3072",
        "ffdhe4096", "ffdhe6144", "ffdhe8192" };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        if (SSL_CTX_set1_groups_list(probe, names[i]) == 1) {
            if (!report_group(report, names[i])) {
                return 0;
            }
        } else {
            ERR_clear_error();
        }
    }
    return 1;
}

int32_t silly_tls_key_exchanges_scope(void) {
    return 3;
}

#endif

int64_t silly_tls_key_exchanges(tls_bytes output) {
    SSL_CTX *probe = SSL_CTX_new(TLS_server_method());
    if (!probe) {
        return -1;
    }
    group_report report = { 0 };
    int ok = enumerate_report_groups(probe, &report);
    SSL_CTX_free(probe);
    int64_t used = 0;
    if (ok && report.count > 0 && output.len >= 0) {
        qsort(report.names, report.count, sizeof(*report.names), compare_report_groups);
        for (size_t i = 0; i < report.count; ++i) {
            size_t length = strlen(report.names[i]);
            if (length >= (uint64_t)(output.len - used)) {
                ok = 0;
                break;
            }
            memcpy(output.data + used, report.names[i], length);
            used += (int64_t)length;
            output.data[used++] = '\n';
        }
    } else {
        ok = 0;
    }
    for (size_t i = 0; i < report.count; ++i) {
        free(report.names[i]);
    }
    free(report.names);
    return ok ? used : -1;
}
