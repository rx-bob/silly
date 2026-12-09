#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "../../native/tls_provider.h"
#include "../../packages/tls/native/test_accessors.h"
int64_t silly_tls_session_create(int64_t, int32_t);
int64_t silly_tls_session_create_limited(int64_t, int32_t, size_t);
void silly_tls_session_free(int64_t);
int64_t silly_tls_handshake(int64_t);
int64_t silly_tls_alpn(int64_t);
void silly_tls_context_free(int64_t);

static tls_bytes bytes(char *s) {
    return (tls_bytes){ (uint8_t *)s, (int64_t)strlen(s) };
}

static int report_negotiated_map_details;
int64_t silly_tls_map_new(void);
int64_t silly_tls_map_bind(int64_t, int64_t, tls_bytes, tls_map_error *);
int64_t silly_tls_map_add(int64_t, int64_t, tls_bytes, tls_bytes, tls_map_error *);
int64_t silly_tls_map_seal(int64_t, int64_t, tls_map_error *);
void silly_tls_map_free(int64_t);
int64_t silly_tls_map_certificate_count(int64_t);
int64_t silly_tls_map_binding_count(int64_t);
int64_t silly_tls_map_default(int64_t);
int64_t silly_tls_map_lookup(int64_t, tls_bytes);

static int64_t version_code(const char *text) {
    if (strcmp(text, "omit") == 0) {
        return 0;
    }
    if (strcmp(text, "1.2") == 0) {
        return 1;
    }
    if (strcmp(text, "1.3") == 0) {
        return 2;
    }
    if (strncmp(text, "code:", 5) == 0) {
        char *end = NULL;
        long value = strtol(text + 5, &end, 10);
        if (end != text + 5 && *end == 0 && value >= 0 && value <= 9) {
            return (int64_t)value;
        }
    }
    return -1;
}

static int64_t preference_code(const char *text) {
    if (strcmp(text, "omit") == 0) {
        return 0;
    }
    if (strcmp(text, "provider") == 0) {
        return 0;
    }
    if (strcmp(text, "client") == 0) {
        return 1;
    }
    if (strcmp(text, "server") == 0) {
        return 2;
    }
    if (strncmp(text, "code:", 5) == 0) {
        char *end = NULL;
        long value = strtol(text + 5, &end, 10);
        if (end != text + 5 && *end == 0 && value >= -1 && value <= 9) {
            return (int64_t)value;
        }
    }
    return -2;
}

static void print_bounds(int64_t ctx) {
    printf("bounds %lld %lld\n", (long long)silly_tls_context_min_version(ctx),
        (long long)silly_tls_context_max_version(ctx));
    fflush(stdout);
}

static int serve_published_map(int64_t published, int64_t connections, int budget_retry) {
    printf("map %lld %lld %lld\n", (long long)silly_tls_map_certificate_count(published),
        (long long)silly_tls_map_binding_count(published),
        (long long)silly_tls_map_default(published));
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = { 0 };
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) ||
        listen(listener, 8)) {
        return 4;
    }
    socklen_t len = sizeof(addr);
    if (getsockname(listener, (struct sockaddr *)&addr, &len)) {
        return 5;
    }
    printf("%d\n", ntohs(addr.sin_port));
    fflush(stdout);
    for (int64_t served = 0; served < connections; ++served) {
        int fd = accept(listener, NULL, NULL);
        if (fd < 0 || fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) < 0) {
            return 6;
        }
        int64_t limited = -1;
        if (budget_retry) {
            limited = silly_tls_session_create_limited(published, fd, 128);
        }
        if (budget_retry) {
            printf("session-budget %lld retry\n", (long long)limited);
            fflush(stdout);
            if (limited) {
                silly_tls_session_free(limited);
                close(fd);
                return 7;
            }
        }
        int64_t session = silly_tls_session_create(published, fd);
        int64_t r = -4;
        if (session) {
            for (;;) {
                ERR_put_error(ERR_LIB_SSL, 0, 1, __FILE__, __LINE__);
                r = silly_tls_handshake(session);
                if (r != -1 && r != -2) {
                    break;
                }
                short events = POLLOUT;
                if (r == -1) {
                    events = POLLIN;
                }
                struct pollfd p = { fd, events, 0 };
                if (poll(&p, 1, 5000) <= 0) {
                    break;
                }
            }
        }
        const char *offered = silly_tls_session_server_name(session);
        tls_bytes offered_bytes = { NULL, 0 };
        if (offered) {
            offered_bytes = bytes((char *)offered);
        }
        int64_t lookup = silly_tls_map_lookup(published, offered_bytes);
        if (report_negotiated_map_details) {
            const char *version = silly_tls_session_version_name(session);
            const char *cipher = silly_tls_session_cipher_name(session);
            const char *group = silly_tls_session_group_name(session);
            const char *version_text = "unknown";
            const char *cipher_text = "unknown";
            const char *group_text = "none";
            if (version) {
                version_text = version;
            }
            if (cipher) {
                cipher_text = cipher;
            }
            if (group) {
                group_text = group;
            }
            printf("session %lld %lld %lld %s %s %s\n", (long long)r,
                (long long)silly_tls_alpn(session), (long long)lookup, version_text, cipher_text,
                group_text);
        } else {
            printf("session %lld %lld %lld\n", (long long)r, (long long)silly_tls_alpn(session),
                (long long)lookup);
        }
        fflush(stdout);
        silly_tls_session_free(session);
        close(fd);
    }
    close(listener);
    silly_tls_context_free(published);
    return 0;
}

static int serve_map_retry(int argc, char **argv) {
    if (argc != 5) {
        puts("fixture-argument");
        return 3;
    }
    int64_t builder = silly_tls_policy_new();
    int64_t map1 = silly_tls_map_new();
    if (!builder || !map1) {
        return 3;
    }
    tls_map_error error = { 0, -1, -1 };
    int64_t ok = silly_tls_map_add(map1, builder, bytes(argv[1]), bytes(argv[2]), &error) &&
                 silly_tls_map_add(map1, builder, bytes(argv[1]), bytes(argv[4]), &error);
    printf("retry-first %lld %lld %lld %lld\n", (long long)ok, (long long)error.field,
        (long long)error.index, (long long)error.detail);
    silly_tls_map_free(map1);
    int64_t map2 = silly_tls_map_new();
    if (!map2) {
        silly_tls_policy_free(builder);
        return 3;
    }
    ok = silly_tls_map_add(map2, builder, bytes(argv[1]), bytes(argv[2]), &error) &&
         silly_tls_map_add(map2, builder, bytes(argv[1]), bytes(argv[2]), &error) &&
         silly_tls_map_bind(map2, 0, bytes("localhost"), &error) &&
         silly_tls_map_bind(map2, 1, bytes("api.example.com"), &error);
    int64_t published = 0;
    if (ok) {
        published = silly_tls_map_seal(map2, 1, &error);
    }
    silly_tls_policy_free(builder);
    silly_tls_map_free(map2);
    if (!published) {
        return 3;
    }
    return serve_published_map(published, 3, 0);
}

static int serve_map_shared(int argc, char **argv) {
    if (argc != 4) {
        puts("fixture-argument");
        return 3;
    }
    int64_t builder = silly_tls_policy_new();
    int64_t map = silly_tls_map_new();
    if (!builder || !map) {
        return 3;
    }
    tls_map_error error = { 0, -1, -1 };
    int64_t ok = silly_tls_map_add(map, builder, bytes(argv[1]), bytes(argv[2]), &error) &&
                 silly_tls_map_add(map, builder, bytes(argv[1]), bytes(argv[2]), &error) &&
                 silly_tls_map_bind(map, 0, bytes("localhost"), &error) &&
                 silly_tls_map_bind(map, 1, bytes("api.example.com"), &error);
    int64_t published = 0;
    if (ok) {
        published = silly_tls_map_seal(map, 0, &error);
    }
    silly_tls_policy_free(builder);
    silly_tls_map_free(map);
    if (!published) {
        return 3;
    }
    if (SSL_CTX_up_ref((SSL_CTX *)(intptr_t)published) != 1) {
        silly_tls_context_free(published);
        return 3;
    }
    silly_tls_context_free(published);
    return serve_published_map(published, 2, 0);
}

static int serve_map_member_retry(int argc, char **argv) {
    if (argc != 7) {
        puts("fixture-argument");
        return 3;
    }
    const char *cipher_names = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256";
    const char *group_names = "P-256";
    int64_t builder = silly_tls_policy_new();
    int64_t map = silly_tls_map_new();
    if (!builder || !map) {
        return 3;
    }
    silly_tls_policy_versions(builder, 1, 1);
    silly_tls_policy_ciphers(builder, bytes((char *)cipher_names), 1, (tls_bytes){ NULL, 0 }, 0);
    silly_tls_policy_groups(builder, bytes((char *)group_names), 1);
    silly_tls_policy_preference(builder, 2);
    tls_map_error error = { 0, -1, -1 };
    int64_t ok =
        silly_tls_map_add_member(map, builder, bytes(argv[1]), bytes(argv[2]), &error) &&
        silly_tls_map_bind(map, 0, bytes("localhost"), &error) &&
        silly_tls_map_add_alternate(map, builder, 0, bytes(argv[4]), bytes(argv[5]), &error);
    int64_t published = 0;
    if (ok) {
        published = silly_tls_map_seal(map, -1, &error);
    }
    silly_tls_policy_free(builder);
    silly_tls_map_free(map);
    if (!published || SSL_CTX_up_ref((SSL_CTX *)(intptr_t)published) != 1) {
        silly_tls_context_free(published);
        return 3;
    }
    silly_tls_context_free(published);

    builder = silly_tls_policy_new();
    map = silly_tls_map_new();
    if (!builder || !map) {
        return 3;
    }
    silly_tls_policy_versions(builder, 1, 1);
    silly_tls_policy_ciphers(builder, bytes((char *)cipher_names), 1, (tls_bytes){ NULL, 0 }, 0);
    silly_tls_policy_groups(builder, bytes((char *)group_names), 1);
    silly_tls_policy_preference(builder, 2);
    int64_t started =
        silly_tls_map_add_member(map, builder, bytes(argv[1]), bytes(argv[2]), &error) &&
        silly_tls_map_bind(map, 0, bytes("localhost"), &error);
    int64_t incomplete = 0;
    if (started) {
        incomplete = silly_tls_map_seal(map, -1, &error);
    }
    printf("member-retry-incomplete %lld %lld %lld %lld\n", (long long)incomplete,
        (long long)error.field, (long long)error.index, (long long)error.detail);
    int64_t failed = started && silly_tls_map_add_alternate(
                                    map, builder, 0, bytes(argv[4]), bytes(argv[6]), &error);
    printf("member-retry-failed %lld %lld %lld\n", (long long)error.field, (long long)error.index,
        (long long)error.detail);
    int64_t failed_seal = silly_tls_map_seal(map, -1, &error);
    printf("member-retry-seal %lld %lld %lld %lld\n", (long long)failed_seal,
        (long long)error.field, (long long)error.index, (long long)error.detail);
    silly_tls_policy_free(builder);
    silly_tls_map_free(map);
    if (failed || failed_seal) {
        silly_tls_context_free(published);
        return 3;
    }

    builder = silly_tls_policy_new();
    map = silly_tls_map_new();
    if (!builder || !map) {
        silly_tls_context_free(published);
        return 3;
    }
    silly_tls_policy_versions(builder, 1, 1);
    silly_tls_policy_ciphers(builder, bytes((char *)cipher_names), 1, (tls_bytes){ NULL, 0 }, 0);
    silly_tls_policy_groups(builder, bytes((char *)group_names), 1);
    silly_tls_policy_preference(builder, 2);
    ok = silly_tls_map_add_member(map, builder, bytes(argv[1]), bytes(argv[2]), &error) &&
         silly_tls_map_bind(map, 0, bytes("localhost"), &error);
    int64_t retry_incomplete = 0;
    if (ok) {
        retry_incomplete = silly_tls_map_seal(map, -1, &error);
    }
    printf("member-retry-corrected-incomplete %lld %lld %lld %lld\n", (long long)retry_incomplete,
        (long long)error.field, (long long)error.index, (long long)error.detail);
    ok = ok && silly_tls_map_add_alternate(map, builder, 0, bytes(argv[4]), bytes(argv[5]), &error);
    int64_t retried = 0;
    if (ok) {
        retried = silly_tls_map_seal(map, -1, &error);
    }
    silly_tls_policy_free(builder);
    silly_tls_map_free(map);
    if (!retried) {
        silly_tls_context_free(published);
        return 3;
    }
    report_negotiated_map_details = 1;
    int result = serve_published_map(retried, 2, 1);
    if (result) {
        return result;
    }
    return serve_published_map(published, 2, 0);
}

static int serve_map(int argc, char **argv) {

    if (argc < 12) {
        puts("fixture-argument");
        return 3;
    }
    int64_t minimum = version_code(argv[4]);
    int64_t maximum = version_code(argv[5]);
    int64_t preference = preference_code(argv[9]);
    if (minimum < 0 || maximum < 0 || preference < -1) {
        puts("fixture-argument");
        return 3;
    }

    int64_t fallback = -1;
    if (strcmp(argv[10], "omit") != 0) {
        char *end = NULL;
        long value = strtol(argv[10], &end, 10);
        if (end == argv[10] || *end != 0 || value < 0 || value > 7) {
            puts("fixture-argument");
            return 3;
        }
        fallback = (int64_t)value;
    }
    int64_t builder = silly_tls_policy_new();
    int64_t map = silly_tls_map_new();
    if (!builder || !map) {
        puts("map-error 6 -1 -1");
        return 3;
    }
    silly_tls_policy_versions(builder, minimum, maximum);
    int supplied12 = strcmp(argv[6], "omit") != 0;
    int supplied13 = strcmp(argv[7], "omit") != 0;
    int supplied_groups = strcmp(argv[8], "omit") != 0;
    tls_bytes list12 = { NULL, 0 };
    tls_bytes list13 = { NULL, 0 };
    tls_bytes groups = { NULL, 0 };
    if (supplied12) {
        list12 = bytes(argv[6]);
    }
    if (supplied13) {
        list13 = bytes(argv[7]);
    }
    if (supplied_groups) {
        groups = bytes(argv[8]);
    }
    silly_tls_policy_ciphers(builder, list12, supplied12, list13, supplied13);
    silly_tls_policy_groups(builder, groups, supplied_groups);
    if (strcmp(argv[9], "omit") != 0) {
        silly_tls_policy_preference(builder, preference);
    }
    tls_map_error error = { 0, -1, -1 };
    int64_t bound = 0;
    int64_t status = 1;
    int64_t connections = -1;
    for (int i = 11; status && i < argc;) {
        if (i + 1 < argc && strcmp(argv[i], "client-auth") == 0) {
            silly_tls_policy_client_auth(
                builder, SILLY_TLS_CLIENT_AUTH_REQUIRE, bytes(argv[i + 1]));
            i += 2;
        } else if (strcmp(argv[i], "auth-fallback") == 0) {
            status = silly_tls_map_set_fallback(map, 1, builder, &error);
            i++;
        } else if (i + 1 < argc && strcmp(argv[i], "auth-scope") == 0) {
            status = silly_tls_map_scope(map, 1, bytes(argv[i + 1]), builder, &error);
            i += 2;
        } else if (i + 1 < argc && strcmp(argv[i], "rpk") == 0) {
            status = silly_tls_map_add_rpk(map, builder, bytes(argv[i + 1]), &error);
            i += 2;
        } else if (i + 2 < argc && strcmp(argv[i], "add") == 0) {
            status =
                silly_tls_map_add(map, builder, bytes(argv[i + 1]), bytes(argv[i + 2]), &error);
            i += 3;
        } else if (i + 2 < argc && strcmp(argv[i], "member") == 0) {
            status = silly_tls_map_add_member(
                map, builder, bytes(argv[i + 1]), bytes(argv[i + 2]), &error);
            i += 3;
        } else if (i + 3 < argc && strcmp(argv[i], "alternate") == 0) {
            int64_t certificate = (int64_t)atoi(argv[i + 1]);
            status = silly_tls_map_add_alternate(
                map, builder, certificate, bytes(argv[i + 2]), bytes(argv[i + 3]), &error);
            i += 4;
        } else if (i + 2 < argc && strcmp(argv[i], "bind") == 0) {
            int64_t certificate = (int64_t)atoi(argv[i + 1]);
            status = silly_tls_map_bind(map, certificate, bytes(argv[i + 2]), &error);
            if (status) {
                bound++;
            }
            i += 3;
        } else if (i + 1 < argc && strcmp(argv[i], "count") == 0) {
            connections = (int64_t)atoi(argv[i + 1]);
            i += 2;
        } else {
            puts("fixture-argument");
            silly_tls_policy_free(builder);
            silly_tls_map_free(map);
            return 3;
        }
    }
    int64_t published = 0;
    if (status) {
        published = silly_tls_map_seal(map, fallback, &error);
    }
    silly_tls_policy_free(builder);
    if (!published) {
        printf("map-error %lld %lld %lld\n", (long long)error.field, (long long)error.index,
            (long long)error.detail);
        silly_tls_map_free(map);
        return 3;
    }

    silly_tls_map_free(map);
    int64_t serve_count = bound + 1;
    if (connections > 0) {
        serve_count = connections;
    }
    return serve_published_map(published, serve_count, 0);
}

static int verify_ticket_policy(char *chain, char *key) {
    int64_t builder = silly_tls_policy_new();
    if (!builder) {
        return 1;
    }
    tls_policy_error error = { 0, -1 };
    silly_tls_policy_tickets(builder, 0, 0, 0);
    int64_t disabled = silly_tls_context_create_policy(builder, bytes(chain), bytes(key), &error);
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)disabled;
    int ok = ctx && SSL_CTX_get_session_cache_mode(ctx) == SSL_SESS_CACHE_OFF &&
             (SSL_CTX_get_options(ctx) & SSL_OP_NO_TICKET) != 0 &&
             SSL_CTX_get_num_tickets(ctx) == 0 && SSL_CTX_get_max_early_data(ctx) == 0;
    silly_tls_context_free(disabled);
    silly_tls_policy_tickets(builder, 1, 60, 1);
    int64_t enabled = silly_tls_context_create_policy(builder, bytes(chain), bytes(key), &error);
    ctx = (SSL_CTX *)(intptr_t)enabled;
    ok = ok && ctx && SSL_CTX_get_session_cache_mode(ctx) == SSL_SESS_CACHE_OFF &&
         (SSL_CTX_get_options(ctx) & SSL_OP_NO_TICKET) == 0 && SSL_CTX_get_num_tickets(ctx) == 1 &&
         SSL_CTX_get_timeout(ctx) == 60 && SSL_CTX_get_max_early_data(ctx) == 0;
    silly_tls_context_free(enabled);
    silly_tls_policy_tickets(builder, 1, 60, 0);
    int64_t zero = silly_tls_context_create_policy(builder, bytes(chain), bytes(key), &error);
    ctx = (SSL_CTX *)(intptr_t)zero;
    ok = ok && ctx && (SSL_CTX_get_options(ctx) & SSL_OP_NO_TICKET) == 0 &&
         SSL_CTX_get_num_tickets(ctx) == 0;
    silly_tls_context_free(zero);
    silly_tls_policy_free(builder);
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc == 4 && strcmp(argv[3], "ticket-policy") == 0) {
        return verify_ticket_policy(argv[1], argv[2]);
    }
    if (argc == 2 && strcmp(argv[1], "--provider-max") == 0) {
        printf("%lld\n", (long long)silly_tls_provider_max_version());
        return 0;
    }

    if (argc == 2 && strcmp(argv[1], "--provider-preference") == 0) {
        printf("%lld\n", (long long)silly_tls_provider_server_preference());
        return 0;
    }

    if (argc == 4 && strcmp(argv[1], "--suite-supported") == 0) {
        int64_t generation = version_code(argv[3]);
        if (generation != 1 && generation != 2) {
            puts("fixture-argument");
            return 3;
        }
        const char *support = "unsupported";
        if (silly_tls_suite_supported(argv[2], generation)) {
            support = "supported";
        }
        puts(support);
        return 0;
    }

    if (argc == 3 && strcmp(argv[1], "--group-supported") == 0) {
        const char *support = "unsupported";
        if (silly_tls_group_supported(bytes(argv[2]))) {
            support = "supported";
        }
        puts(support);
        return 0;
    }
    if (argc > 3 && strcmp(argv[3], "map") == 0) {
        return serve_map(argc, argv);
    }
    if (argc > 3 && strcmp(argv[3], "map-retry") == 0) {
        return serve_map_retry(argc, argv);
    }
    if (argc > 3 && strcmp(argv[3], "map-shared") == 0) {
        return serve_map_shared(argc, argv);
    }
    if (argc > 3 && strcmp(argv[3], "map-member-retry") == 0) {
        return serve_map_member_retry(argc, argv);
    }
    int raw_client_auth = argc == 5 && strcmp(argv[3], "client-auth-rpk") == 0;
    int client_auth = raw_client_auth || (argc == 5 && strcmp(argv[3], "client-auth") == 0);
    if (argc < 3 || argc > 9 || (argc > 3 && !client_auth && argc < 4)) {
        puts("fixture-argument");
        return 3;
    }
    int policy = argc > 3;
    int64_t minimum = 0;
    int64_t maximum = 0;
    if (argc > 3 && !client_auth) {
        minimum = version_code(argv[3]);
        if (minimum < 0) {
            puts("fixture-argument");
            return 3;
        }
    }
    if (argc > 4 && !client_auth) {
        maximum = version_code(argv[4]);
        if (maximum < 0) {
            puts("fixture-argument");
            return 3;
        }
    }

    int preference_token = argc > 8;
    int preference_given = 0;
    int64_t preference = 0;
    if (preference_token) {
        preference = preference_code(argv[8]);
        if (preference < -1) {
            puts("fixture-argument");
            return 3;
        }
        preference_given = strcmp(argv[8], "omit") != 0;
    }
    int64_t ctx;
    if (!policy) {
        ctx = silly_tls_context_create(bytes(argv[1]), bytes(argv[2]));
        if (!ctx) {
            puts("context-error");
        }
    } else {
        int64_t builder = silly_tls_policy_new();
        if (!builder) {
            puts("policy-error 6 -1");
            return 3;
        }
        silly_tls_policy_versions(builder, minimum, maximum);

        int supplied12 = argc > 5 && strcmp(argv[5], "omit") != 0;
        int supplied13 = argc > 6 && strcmp(argv[6], "omit") != 0;
        int supplied_groups = argc > 7 && strcmp(argv[7], "omit") != 0;
        tls_bytes list12 = { NULL, 0 };
        tls_bytes list13 = { NULL, 0 };
        tls_bytes groups = { NULL, 0 };
        if (supplied12) {
            list12 = bytes(argv[5]);
        }
        if (supplied13) {
            list13 = bytes(argv[6]);
        }
        if (supplied_groups) {
            groups = bytes(argv[7]);
        }
        silly_tls_policy_ciphers(builder, list12, supplied12, list13, supplied13);
        silly_tls_policy_groups(builder, groups, supplied_groups);
        if (preference_given) {
            silly_tls_policy_preference(builder, preference);
        }
        if (client_auth) {
            silly_tls_policy_client_auth(builder, SILLY_TLS_CLIENT_AUTH_REQUIRE, bytes(argv[4]));
        }
        tls_policy_error error = { 0, -1 };
        if (raw_client_auth) {
            ctx = silly_tls_context_create_rpk(builder, bytes(argv[2]), &error);
        } else {
            ctx = silly_tls_context_create_policy(builder, bytes(argv[1]), bytes(argv[2]), &error);
        }
        silly_tls_policy_free(builder);
        if (!ctx) {
            printf("policy-error %lld %lld\n", (long long)error.field, (long long)error.index);
        }
    }
    if (!ctx) {
        return 3;
    }
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = { 0 };
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) ||
        listen(listener, 1)) {
        return 4;
    }
    socklen_t len = sizeof(addr);
    if (getsockname(listener, (struct sockaddr *)&addr, &len)) {
        return 5;
    }
    printf("%d\n", ntohs(addr.sin_port));
    fflush(stdout);
    int fd = accept(listener, NULL, NULL);
    close(listener);
    if (fd < 0 || fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) < 0) {
        return 6;
    }

    if (silly_tls_session_create_limited(ctx, fd, 128) != 0) {
        return 7;
    }
    int64_t session = silly_tls_session_create(ctx, fd);
    int64_t r = -4;
    if (session) {
        for (;;) {

            ERR_put_error(ERR_LIB_SSL, 0, 1, __FILE__, __LINE__);
            r = silly_tls_handshake(session);
            if (r != -1 && r != -2) {
                break;
            }
            short events = POLLOUT;
            if (r == -1) {
                events = POLLIN;
            }
            struct pollfd p = { fd, events, 0 };
            if (poll(&p, 1, 5000) <= 0) {
                break;
            }
        }
    }
    printf("%lld %lld\n", (long long)r, (long long)silly_tls_alpn(session));
    fflush(stdout);
    if (policy && r > 0) {
        const char *version = silly_tls_session_version_name(session);
        const char *cipher = silly_tls_session_cipher_name(session);
        const char *group = silly_tls_session_group_name(session);
        const char *version_text = "unknown";
        const char *cipher_text = "unknown";
        const char *group_text = "none";
        if (version) {
            version_text = version;
        }
        if (cipher) {
            cipher_text = cipher;
        }
        if (group) {
            group_text = group;
        }
        printf("%s %s %s\n", version_text, cipher_text, group_text);
        fflush(stdout);
    }
    print_bounds(ctx);
    if (preference_token) {
        printf("preference %lld\n", (long long)silly_tls_context_server_preference(ctx));
        fflush(stdout);
    }
    silly_tls_session_free(session);
    close(fd);
    silly_tls_context_free(ctx);
    return 0;
}
