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
#include "../../tls/native/test_accessors.h"
int64_t silly_tls_session_create(int64_t, int32_t);
int64_t silly_tls_session_create_limited(int64_t, int32_t, size_t);
void silly_tls_session_free(int64_t);
int64_t silly_tls_handshake(int64_t);
int64_t silly_tls_alpn(int64_t);
void silly_tls_context_free(int64_t);
static tls_bytes bytes(char *s) { return (tls_bytes){(uint8_t *)s, (int64_t)strlen(s)}; }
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
/* 0 omitted, 1 TLS 1.2, 2 TLS 1.3. `code:N` forwards a raw native code so the
 * provider's own range validation is observable. -1 marks unrecognised text. */
static int64_t version_code(const char *text) {
    if (strcmp(text, "omit") == 0) return 0;
    if (strcmp(text, "1.2") == 0) return 1;
    if (strcmp(text, "1.3") == 0) return 2;
    if (strncmp(text, "code:", 5) == 0) {
        char *end = NULL;
        long value = strtol(text + 5, &end, 10);
        if (end != text + 5 && *end == 0 && value >= 0 && value <= 9) return (int64_t)value;
    }
    return -1;
}
/* Preference tokens: `omit` never touches the builder, so the provider's own
 * options stay in place; `provider`, `client` and `server` name the three modes;
 * `code:N` forwards a raw native code so the provider's own range check is
 * observable. -2 marks unrecognised text, so a raw negative code survives. */
static int64_t preference_code(const char *text) {
    if (strcmp(text, "omit") == 0) return 0;
    if (strcmp(text, "provider") == 0) return 0;
    if (strcmp(text, "client") == 0) return 1;
    if (strcmp(text, "server") == 0) return 2;
    if (strncmp(text, "code:", 5) == 0) {
        char *end = NULL;
        long value = strtol(text + 5, &end, 10);
        if (end != text + 5 && *end == 0 && value >= -1 && value <= 9) return (int64_t)value;
    }
    return -2;
}
/* Report the prepared range in policy codes: 1 TLS 1.2, 2 TLS 1.3. */
static void print_bounds(int64_t ctx) {
    printf("bounds %lld %lld\n", (long long)silly_tls_context_min_version(ctx),
        (long long)silly_tls_context_max_version(ctx));
    fflush(stdout);
}
/* `fixture <cert> <key>` keeps the legacy default policy. Additional arguments
 * select explicit bounds, cipher lists, one context-wide group list and the
 * cipher selection preference so startup failures are observable before
 * listening: `<min> <max> <ciphers12> <ciphers13> <groups> <preference>`. `omit`
 * inherits, any other token (including an empty argument) is supplied. A
 * preference token is always reported back as the effective provider option bit,
 * so an omitted preference is visible as the provider's own value. */
/* Listener certificate map mode.
 *   fixture <ignored> <ignored> map <min> <max> <ciphers12> <ciphers13> <groups>
 *          <preference> <default> (<add> <chain> <key> | <member> <chain> <key> |
 *          <alternate> <idx> <chain> <key> | <bind> <idx> <name>)*
 * The six policy tokens are the same ones the single-context mode takes. Every
 * credential is added under the one shared policy, so the configured versions,
 * suites, groups and preference apply to each. `<default>` is `omit` or a
 * certificate index. The fixture reports the startup diagnostic before binding
 * (`map-error <field> <index> <detail>`), then `map <certificates> <bindings>
 * <default>` and the port. One connection is served per binding plus one for
 * the default/unknown probe; each line is `session <status> <alpn> <lookup>`
 * where `<lookup>` is the map's own answer for the SNI name the client
 * offered. */
static int serve_published_map(int64_t published, int64_t connections, int budget_retry) {
    printf("map %lld %lld %lld\n", (long long)silly_tls_map_certificate_count(published),
        (long long)silly_tls_map_binding_count(published), (long long)silly_tls_map_default(published));
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0}; addr.sin_family = AF_INET; addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) || listen(listener, 8)) return 4;
    socklen_t len = sizeof(addr);
    if (getsockname(listener, (struct sockaddr *)&addr, &len)) return 5;
    printf("%d\n", ntohs(addr.sin_port)); fflush(stdout);
    for (int64_t served = 0; served < connections; ++served) {
        int fd = accept(listener, NULL, NULL);
        if (fd < 0 || fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) < 0) return 6;
        int64_t limited = budget_retry ? silly_tls_session_create_limited(published, fd, 128) : -1;
        if (budget_retry) {
            printf("session-budget %lld retry\n", (long long)limited);
            fflush(stdout);
            if (limited) { silly_tls_session_free(limited); close(fd); return 7; }
        }
        int64_t session = silly_tls_session_create(published, fd), r = -4;
        if (session) for (;;) {
            ERR_put_error(ERR_LIB_SSL, 0, 1, __FILE__, __LINE__);
            r = silly_tls_handshake(session);
            if (r != -1 && r != -2) break;
            struct pollfd p = {fd, r == -1 ? POLLIN : POLLOUT, 0};
            if (poll(&p, 1, 5000) <= 0) break;
        }
        const char *offered = silly_tls_session_server_name(session);
        int64_t lookup = silly_tls_map_lookup(published, offered ? bytes((char *)offered) : (tls_bytes){NULL, 0});
        if (report_negotiated_map_details) {
            const char *version = silly_tls_session_version_name(session);
            const char *cipher = silly_tls_session_cipher_name(session);
            const char *group = silly_tls_session_group_name(session);
            printf("session %lld %lld %lld %s %s %s\n", (long long)r,
                (long long)silly_tls_alpn(session), (long long)lookup,
                version ? version : "unknown", cipher ? cipher : "unknown",
                group ? group : "none");
        } else {
            printf("session %lld %lld %lld\n", (long long)r,
                (long long)silly_tls_alpn(session), (long long)lookup);
        }
        fflush(stdout);
        silly_tls_session_free(session); close(fd);
    }
    close(listener);
    silly_tls_context_free(published);
    return 0;
}
/* Partial setup failure followed by a valid retry in the same process. */
static int serve_map_retry(int argc, char **argv) {
    if (argc != 5) { puts("fixture-argument"); return 3; }
    int64_t builder = silly_tls_policy_new(), map1 = silly_tls_map_new();
    if (!builder || !map1) return 3;
    tls_map_error error = {0, -1, -1};
    int64_t ok = silly_tls_map_add(map1, builder, bytes(argv[1]), bytes(argv[2]), &error)
        && silly_tls_map_add(map1, builder, bytes(argv[1]), bytes(argv[4]), &error);
    printf("retry-first %lld %lld %lld %lld\n", (long long)ok, (long long)error.field,
        (long long)error.index, (long long)error.detail);
    silly_tls_map_free(map1);
    int64_t map2 = silly_tls_map_new();
    if (!map2) { silly_tls_policy_free(builder); return 3; }
    ok = silly_tls_map_add(map2, builder, bytes(argv[1]), bytes(argv[2]), &error)
        && silly_tls_map_add(map2, builder, bytes(argv[1]), bytes(argv[2]), &error)
        && silly_tls_map_bind(map2, 0, bytes("localhost"), &error)
        && silly_tls_map_bind(map2, 1, bytes("api.example.com"), &error);
    int64_t published = ok ? silly_tls_map_seal(map2, 1, &error) : 0;
    silly_tls_policy_free(builder);
    silly_tls_map_free(map2);
    if (!published) return 3;
    return serve_published_map(published, 3, 0);
}
/* Retain a shared reference, release the original published handle, then serve
 * and release the retained reference so map teardown waits for the last owner. */
static int serve_map_shared(int argc, char **argv) {
    if (argc != 4) { puts("fixture-argument"); return 3; }
    int64_t builder = silly_tls_policy_new(), map = silly_tls_map_new();
    if (!builder || !map) return 3;
    tls_map_error error = {0, -1, -1};
    int64_t ok = silly_tls_map_add(map, builder, bytes(argv[1]), bytes(argv[2]), &error)
        && silly_tls_map_add(map, builder, bytes(argv[1]), bytes(argv[2]), &error)
        && silly_tls_map_bind(map, 0, bytes("localhost"), &error)
        && silly_tls_map_bind(map, 1, bytes("api.example.com"), &error);
    int64_t published = ok ? silly_tls_map_seal(map, 0, &error) : 0;
    silly_tls_policy_free(builder);
    silly_tls_map_free(map);
    if (!published) return 3;
    if (SSL_CTX_up_ref((SSL_CTX *)(intptr_t)published) != 1) {
        silly_tls_context_free(published);
        return 3;
    }
    silly_tls_context_free(published);
    return serve_published_map(published, 2, 0);
}
/* Keep a published dual-family context retained while a second preparation
 * fails on its alternate credential, then prove both original slots handshake. */
static int serve_map_member_retry(int argc, char **argv) {
    if (argc != 7) { puts("fixture-argument"); return 3; }
    const char *cipher_names = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256";
    const char *group_names = "P-256";
    int64_t builder = silly_tls_policy_new(), map = silly_tls_map_new();
    if (!builder || !map) return 3;
    silly_tls_policy_versions(builder, 1, 1);
    silly_tls_policy_ciphers(builder, bytes((char *)cipher_names), 1, (tls_bytes){NULL, 0}, 0);
    silly_tls_policy_groups(builder, bytes((char *)group_names), 1);
    silly_tls_policy_preference(builder, 2);
    tls_map_error error = {0, -1, -1};
    int64_t ok = silly_tls_map_add_member(map, builder, bytes(argv[1]), bytes(argv[2]), &error)
        && silly_tls_map_bind(map, 0, bytes("localhost"), &error)
        && silly_tls_map_add_alternate(map, builder, 0, bytes(argv[4]), bytes(argv[5]), &error);
    int64_t published = ok ? silly_tls_map_seal(map, -1, &error) : 0;
    silly_tls_policy_free(builder);
    silly_tls_map_free(map);
    if (!published || SSL_CTX_up_ref((SSL_CTX *)(intptr_t)published) != 1) {
        silly_tls_context_free(published);
        return 3;
    }
    silly_tls_context_free(published);

    builder = silly_tls_policy_new(); map = silly_tls_map_new();
    if (!builder || !map) return 3;
    silly_tls_policy_versions(builder, 1, 1);
    silly_tls_policy_ciphers(builder, bytes((char *)cipher_names), 1, (tls_bytes){NULL, 0}, 0);
    silly_tls_policy_groups(builder, bytes((char *)group_names), 1);
    silly_tls_policy_preference(builder, 2);
    int64_t started = silly_tls_map_add_member(map, builder, bytes(argv[1]), bytes(argv[2]), &error)
        && silly_tls_map_bind(map, 0, bytes("localhost"), &error);
    int64_t incomplete = started ? silly_tls_map_seal(map, -1, &error) : 0;
    printf("member-retry-incomplete %lld %lld %lld %lld\n", (long long)incomplete,
        (long long)error.field, (long long)error.index, (long long)error.detail);
    int64_t failed = started && silly_tls_map_add_alternate(map, builder, 0,
        bytes(argv[4]), bytes(argv[6]), &error);
    printf("member-retry-failed %lld %lld %lld\n", (long long)error.field,
        (long long)error.index, (long long)error.detail);
    int64_t failed_seal = silly_tls_map_seal(map, -1, &error);
    printf("member-retry-seal %lld %lld %lld %lld\n", (long long)failed_seal,
        (long long)error.field, (long long)error.index, (long long)error.detail);
    silly_tls_policy_free(builder);
    silly_tls_map_free(map);
    if (failed || failed_seal) { silly_tls_context_free(published); return 3; }

    builder = silly_tls_policy_new(); map = silly_tls_map_new();
    if (!builder || !map) { silly_tls_context_free(published); return 3; }
    silly_tls_policy_versions(builder, 1, 1);
    silly_tls_policy_ciphers(builder, bytes((char *)cipher_names), 1, (tls_bytes){NULL, 0}, 0);
    silly_tls_policy_groups(builder, bytes((char *)group_names), 1);
    silly_tls_policy_preference(builder, 2);
    ok = silly_tls_map_add_member(map, builder, bytes(argv[1]), bytes(argv[2]), &error)
        && silly_tls_map_bind(map, 0, bytes("localhost"), &error);
    int64_t retry_incomplete = ok ? silly_tls_map_seal(map, -1, &error) : 0;
    printf("member-retry-corrected-incomplete %lld %lld %lld %lld\n",
        (long long)retry_incomplete, (long long)error.field,
        (long long)error.index, (long long)error.detail);
    ok = ok && silly_tls_map_add_alternate(map, builder, 0,
        bytes(argv[4]), bytes(argv[5]), &error);
    int64_t retried = ok ? silly_tls_map_seal(map, -1, &error) : 0;
    silly_tls_policy_free(builder);
    silly_tls_map_free(map);
    if (!retried) { silly_tls_context_free(published); return 3; }
    report_negotiated_map_details = 1;
    int result = serve_published_map(retried, 2, 1);
    return result ? result : serve_published_map(published, 2, 0);
}
static int serve_map(int argc, char **argv) {
    /* map <min> <max> <ciphers12> <ciphers13> <groups> <preference> <default> <verb>... */
    if (argc < 12) { puts("fixture-argument"); return 3; }
    int64_t minimum = version_code(argv[4]), maximum = version_code(argv[5]);
    int64_t preference = preference_code(argv[9]);
    if (minimum < 0 || maximum < 0 || preference < -1) { puts("fixture-argument"); return 3; }
    /* The default is `omit` or one decimal certificate index. */
    int64_t fallback = -1;
    if (strcmp(argv[10], "omit") != 0) {
        char *end = NULL;
        long value = strtol(argv[10], &end, 10);
        if (end == argv[10] || *end != 0 || value < 0 || value > 7) { puts("fixture-argument"); return 3; }
        fallback = (int64_t)value;
    }
    int64_t builder = silly_tls_policy_new();
    int64_t map = silly_tls_map_new();
    if (!builder || !map) { puts("map-error 6 -1 -1"); return 3; }
    silly_tls_policy_versions(builder, minimum, maximum);
    int supplied12 = strcmp(argv[6], "omit") != 0, supplied13 = strcmp(argv[7], "omit") != 0;
    int supplied_groups = strcmp(argv[8], "omit") != 0;
    tls_bytes list12 = supplied12 ? bytes(argv[6]) : (tls_bytes){NULL, 0};
    tls_bytes list13 = supplied13 ? bytes(argv[7]) : (tls_bytes){NULL, 0};
    tls_bytes groups = supplied_groups ? bytes(argv[8]) : (tls_bytes){NULL, 0};
    silly_tls_policy_ciphers(builder, list12, supplied12, list13, supplied13);
    silly_tls_policy_groups(builder, groups, supplied_groups);
    if (strcmp(argv[9], "omit") != 0) silly_tls_policy_preference(builder, preference);
    tls_map_error error = {0, -1, -1};
    int64_t bound = 0, status = 1, connections = -1;
    for (int i = 11; status && i < argc;) {
        if (i + 2 < argc && strcmp(argv[i], "add") == 0) {
            status = silly_tls_map_add(map, builder, bytes(argv[i + 1]), bytes(argv[i + 2]), &error);
            i += 3;
        } else if (i + 2 < argc && strcmp(argv[i], "member") == 0) {
            status = silly_tls_map_add_member(map, builder, bytes(argv[i + 1]), bytes(argv[i + 2]), &error);
            i += 3;
        } else if (i + 3 < argc && strcmp(argv[i], "alternate") == 0) {
            int64_t certificate = (int64_t)atoi(argv[i + 1]);
            status = silly_tls_map_add_alternate(map, builder, certificate,
                bytes(argv[i + 2]), bytes(argv[i + 3]), &error);
            i += 4;
        } else if (i + 2 < argc && strcmp(argv[i], "bind") == 0) {
            int64_t certificate = (int64_t)atoi(argv[i + 1]);
            status = silly_tls_map_bind(map, certificate, bytes(argv[i + 2]), &error);
            if (status) bound++;
            i += 3;
        } else if (i + 1 < argc && strcmp(argv[i], "count") == 0) {
            connections = (int64_t)atoi(argv[i + 1]);
            i += 2;
        } else {
            puts("fixture-argument");
            silly_tls_policy_free(builder); silly_tls_map_free(map);
            return 3;
        }
    }
    int64_t published = status ? silly_tls_map_seal(map, fallback, &error) : 0;
    silly_tls_policy_free(builder);
    if (!published) {
        printf("map-error %lld %lld %lld\n", (long long)error.field, (long long)error.index,
            (long long)error.detail);
        silly_tls_map_free(map);
        return 3;
    }
    /* Seal succeeded: the published context carries its own map reference, so the
     * caller's reference is dropped here; the map is freed when the context is. */
    silly_tls_map_free(map);
    return serve_published_map(published, connections > 0 ? connections : bound + 1, 0);
}
int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--provider-max") == 0) {
        printf("%lld\n", (long long)silly_tls_provider_max_version());
        return 0;
    }
    /* Test-only capability probe: the provider's own preference bit, which an
     * omitted preference must preserve. */
    if (argc == 2 && strcmp(argv[1], "--provider-preference") == 0) {
        printf("%lld\n", (long long)silly_tls_provider_server_preference());
        return 0;
    }
    /* Test-only capability probe: optional suites are asserted only when the
     * linked library really configures them. */
    if (argc == 4 && strcmp(argv[1], "--suite-supported") == 0) {
        int64_t generation = version_code(argv[3]);
        if (generation != 1 && generation != 2) { puts("fixture-argument"); return 3; }
        puts(silly_tls_suite_supported(argv[2], generation) ? "supported" : "unsupported");
        return 0;
    }
    /* Test-only capability probe: a hybrid group is asserted only when the
     * linked library really implements it. */
    if (argc == 3 && strcmp(argv[1], "--group-supported") == 0) {
        puts(silly_tls_group_supported(bytes(argv[2])) ? "supported" : "unsupported");
        return 0;
    }
    if (argc > 3 && strcmp(argv[3], "map") == 0) return serve_map(argc, argv);
    if (argc > 3 && strcmp(argv[3], "map-retry") == 0) return serve_map_retry(argc, argv);
    if (argc > 3 && strcmp(argv[3], "map-shared") == 0) return serve_map_shared(argc, argv);
    if (argc > 3 && strcmp(argv[3], "map-member-retry") == 0) return serve_map_member_retry(argc, argv);
    if (argc < 3 || argc > 9) { puts("fixture-argument"); return 3; }
    int policy = argc > 3;
    int64_t minimum = 0, maximum = 0;
    if (argc > 3) {
        minimum = version_code(argv[3]);
        if (minimum < 0) { puts("fixture-argument"); return 3; }
    }
    if (argc > 4) {
        maximum = version_code(argv[4]);
        if (maximum < 0) { puts("fixture-argument"); return 3; }
    }
    /* The token is always reported back; `omit` is a token that must leave the
     * builder untouched, so a caller can compare an omitted preference with an
     * explicit provider default. */
    int preference_token = argc > 8;
    int preference_given = 0;
    int64_t preference = 0;
    if (preference_token) {
        preference = preference_code(argv[8]);
        if (preference < -1) { puts("fixture-argument"); return 3; }
        preference_given = strcmp(argv[8], "omit") != 0;
    }
    int64_t ctx;
    if (!policy) {
        ctx = silly_tls_context_create(bytes(argv[1]), bytes(argv[2]));
        if (!ctx) puts("context-error");
    } else {
        int64_t builder = silly_tls_policy_new();
        if (!builder) { puts("policy-error 6 -1"); return 3; }
        silly_tls_policy_versions(builder, minimum, maximum);
        /* Every token other than `omit` is a supplied list, so an empty
         * argument reaches the provider as an explicitly empty list. */
        int supplied12 = argc > 5 && strcmp(argv[5], "omit") != 0;
        int supplied13 = argc > 6 && strcmp(argv[6], "omit") != 0;
        int supplied_groups = argc > 7 && strcmp(argv[7], "omit") != 0;
        tls_bytes list12 = supplied12 ? bytes(argv[5]) : (tls_bytes){NULL, 0};
        tls_bytes list13 = supplied13 ? bytes(argv[6]) : (tls_bytes){NULL, 0};
        tls_bytes groups = supplied_groups ? bytes(argv[7]) : (tls_bytes){NULL, 0};
        silly_tls_policy_ciphers(builder, list12, supplied12, list13, supplied13);
        silly_tls_policy_groups(builder, groups, supplied_groups);
        if (preference_given) silly_tls_policy_preference(builder, preference);
        tls_policy_error error = {0, -1};
        ctx = silly_tls_context_create_policy(builder, bytes(argv[1]), bytes(argv[2]), &error);
        silly_tls_policy_free(builder);
        if (!ctx) printf("policy-error %lld %lld\n", (long long)error.field, (long long)error.index);
    }
    if (!ctx) return 3;
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0}; addr.sin_family = AF_INET; addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) || listen(listener, 1)) return 4;
    socklen_t len = sizeof(addr);
    if (getsockname(listener, (struct sockaddr *)&addr, &len)) return 5;
    printf("%d\n", ntohs(addr.sin_port)); fflush(stdout);
    int fd = accept(listener, NULL, NULL); close(listener);
    if (fd < 0 || fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) < 0) return 6;
    /* Exhaust a tiny account, then retry with a fresh account on the same owner. */
    if (silly_tls_session_create_limited(ctx, fd, 128) != 0) return 7;
    int64_t session = silly_tls_session_create(ctx, fd), r = -4;
    if (session) for (;;) {
        /* A prior operation on this thread may have left an OpenSSL error. */
        ERR_put_error(ERR_LIB_SSL, 0, 1, __FILE__, __LINE__);
        r = silly_tls_handshake(session);
        if (r != -1 && r != -2) break;
        struct pollfd p = {fd, r == -1 ? POLLIN : POLLOUT, 0};
        if (poll(&p, 1, 5000) <= 0) break;
    }
    printf("%lld %lld\n", (long long)r, (long long)silly_tls_alpn(session)); fflush(stdout);
    if (policy && r > 0) {
        const char *version = silly_tls_session_version_name(session);
        const char *cipher = silly_tls_session_cipher_name(session);
        const char *group = silly_tls_session_group_name(session);
        printf("%s %s %s\n", version ? version : "unknown", cipher ? cipher : "unknown", group ? group : "none");
        fflush(stdout);
    }
    print_bounds(ctx);
    if (preference_token) {
        printf("preference %lld\n", (long long)silly_tls_context_server_preference(ctx));
        fflush(stdout);
    }
    silly_tls_session_free(session); close(fd); silly_tls_context_free(ctx);
    return 0;
}
