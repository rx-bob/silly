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

enum { GROUP_INITIAL_CAPACITY = 16, GROUP_MAX_CAPACITY = 4096 };

typedef struct {
    char *name;
} GroupName;

typedef struct {
    GroupName *names;
    size_t count;
    size_t capacity;
} GroupReport;

static int report_group(GroupReport *report, const char *name) {
    size_t position = 0;
    for (; position < report->count; ++position) {
        int order = strcmp(report->names[position].name, name);
        if (order == 0) {
            return 1;
        }
        if (order > 0) {
            break;
        }
    }
    if (report->count == report->capacity) {
        size_t capacity = GROUP_INITIAL_CAPACITY;
        if (report->capacity > 0) {
            capacity = report->capacity * 2;
        }
        if (capacity > GROUP_MAX_CAPACITY) {
            return 0;
        }
        GroupName *next = realloc(report->names, capacity * sizeof(*next));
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
    memmove(report->names + position + 1, report->names + position,
        (report->count - position) * sizeof(*report->names));
    report->names[position].name = copy;
    ++report->count;
    return 1;
}

#if defined(SSL_CTRL_GET0_IMPLEMENTED_GROUPS)

static int enumerate_report_groups(SSL_CTX *probe, GroupReport *report) {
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
    GroupReport *report;
    size_t count;
    unsigned int ids[GROUP_MAX_CAPACITY];
    int failed;
} ProviderReport;

static int provider_group(const OSSL_PARAM params[], void *argument) {
    ProviderReport *state = argument;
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
    ProviderReport *state = argument;
    ERR_clear_error();
    if (OSSL_PROVIDER_get_capabilities(provider, "TLS-GROUP", provider_group, state) != 1 &&
        ERR_peek_error() != 0) {
        state->failed = 1;
    }
    return !state->failed;
}

static int enumerate_report_groups(SSL_CTX *probe, GroupReport *report) {
    ProviderReport state = { .probe = probe, .report = report };
    return OSSL_PROVIDER_do_all(NULL, report_provider, &state) == 1 && !state.failed;
}

int32_t silly_tls_key_exchanges_scope(void) {
    return 2;
}

#else

static int enumerate_report_groups(SSL_CTX *probe, GroupReport *report) {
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
    GroupReport report = { 0 };
    int ok = enumerate_report_groups(probe, &report);
    SSL_CTX_free(probe);
    int64_t used = 0;
    if (ok && report.count > 0 && output.len >= 0) {
        for (size_t i = 0; i < report.count; ++i) {
            size_t length = strlen(report.names[i].name);
            if (length >= (uint64_t)(output.len - used)) {
                ok = 0;
                break;
            }
            memcpy(output.data + used, report.names[i].name, length);
            used += (int64_t)length;
            output.data[used++] = '\n';
        }
    } else {
        ok = 0;
    }
    for (size_t i = 0; i < report.count; ++i) {
        free(report.names[i].name);
    }
    free(report.names);
    if (!ok) {
        return -1;
    }
    return used;
}
