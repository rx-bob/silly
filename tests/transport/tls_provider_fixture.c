#include <arpa/inet.h>
#include <openssl/err.h>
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
