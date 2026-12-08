#include <openssl/ssl.h>
#include <stdio.h>
#include <strings.h>
#include <stdbool.h>

#if OPENSSL_VERSION_NUMBER >= 0x30000000L && !defined(SSL_CTRL_GET0_IMPLEMENTED_GROUPS)
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/err.h>

#define MAX_GROUPS 4096

typedef struct {
    unsigned int id;
    int argument;
} Group;

typedef struct {
    SSL_CTX *ctx;
    char **argv;
    size_t count;
    int argc;
    Group groups[MAX_GROUPS];
    bool matched[MAX_GROUPS];
    bool failed;
} GroupCheck;

static Group *group_for_id(GroupCheck *check, unsigned int id) {
    for (size_t i = 0; i < check->count; ++i) {
        if (check->groups[i].id == id) {
            return &check->groups[i];
        }
    }
    if (check->count >= MAX_GROUPS) {
        return NULL;
    }
    Group *group = &check->groups[check->count++];
    group->id = id;
    group->argument = -1;
    return group;
}

static int compare_group(const OSSL_PARAM params[], void *argument) {
    GroupCheck *check = argument;
    const OSSL_PARAM *name_param = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME);
    const OSSL_PARAM *id_param = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_ID);
    const char *name = NULL;
    unsigned int id = 0;
    if (!name_param || !id_param || !OSSL_PARAM_get_utf8_string_ptr(name_param, &name) ||
        !OSSL_PARAM_get_uint(id_param, &id)) {
        check->failed = true;
        return 0;
    }
    if (SSL_CTX_set1_groups_list(check->ctx, name) != 1) {
        ERR_clear_error();
        return 1;
    }
    Group *group = group_for_id(check, id);
    if (!group) {
        check->failed = true;
        return 0;
    }
    for (int i = 1; i < check->argc; ++i) {
        if (strcasecmp(name, check->argv[i]) == 0) {
            if (group->argument != -1 && group->argument != i) {
                fputs("multiple report aliases for TLS group: ", stderr);
                fputs(name, stderr);
                fputc('\n', stderr);
                check->failed = true;
                return 0;
            }
            group->argument = i;
            check->matched[i] = true;
        }
    }
    return 1;
}

static int compare_provider(OSSL_PROVIDER *provider, void *argument) {
    GroupCheck *check = argument;
    ERR_clear_error();
    if (OSSL_PROVIDER_get_capabilities(provider, "TLS-GROUP", compare_group, check) != 1 &&
        ERR_peek_error() != 0) {
        check->failed = true;
    }
    return !check->failed;
}

static bool complete_groups(SSL_CTX *ctx, int argc, char **argv) {
    if (argc >= MAX_GROUPS) {
        return false;
    }
    GroupCheck check = {
        .ctx = ctx,
        .argv = argv,
        .argc = argc,
    };
    if (OSSL_PROVIDER_do_all(NULL, compare_provider, &check) != 1 || check.failed ||
        check.count == 0) {
        return false;
    }
    for (size_t i = 0; i < check.count; ++i) {
        if (check.groups[i].argument == -1) {
            fputs("report omitted an enumerated TLS group\n", stderr);
            return false;
        }
    }
    for (int i = 1; i < argc; ++i) {
        if (!check.matched[i]) {
            fputs("reported group not enumerated by provider: ", stderr);
            fputs(argv[i], stderr);
            fputc('\n', stderr);
            return false;
        }
    }
    return true;
}
#else
static bool complete_groups(SSL_CTX *ctx, int argc, char **argv) {
    (void)ctx;
    (void)argc;
    (void)argv;
    return true;
}
#endif

int main(int argc, char **argv) {
    puts(OpenSSL_version(OPENSSL_VERSION));
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx || argc < 2) {
        SSL_CTX_free(ctx);
        return 1;
    }
    bool x25519 = false;
    for (int i = 1; i < argc; ++i) {
        x25519 = x25519 || strcasecmp(argv[i], "X25519") == 0;
        if (SSL_CTX_set1_groups_list(ctx, argv[i]) != 1) {
            fputs("unsupported group reported: ", stderr);
            fputs(argv[i], stderr);
            fputc('\n', stderr);
            SSL_CTX_free(ctx);
            return 1;
        }
    }
    bool positive = SSL_CTX_set1_groups_list(ctx, "X25519") != 1 || x25519;
    bool absent = SSL_CTX_set1_groups_list(ctx, "not-a-real-tls-group") != 1;
    bool complete = complete_groups(ctx, argc, argv);
    SSL_CTX_free(ctx);
    if (!positive || !absent || !complete) {
        return 1;
    }
    return 0;
}
