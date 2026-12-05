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
/* Report the prepared range in policy codes: 1 TLS 1.2, 2 TLS 1.3. */
static void print_bounds(int64_t ctx) {
    printf("bounds %lld %lld\n", (long long)silly_tls_context_min_version(ctx),
        (long long)silly_tls_context_max_version(ctx));
    fflush(stdout);
}
/* `fixture <cert> <key>` keeps the legacy default policy. Additional arguments
 * select explicit bounds so startup failures are observable before listening. */
int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--provider-max") == 0) {
        printf("%lld\n", (long long)silly_tls_provider_max_version());
        return 0;
    }
    if (argc < 3 || argc > 5) { puts("fixture-argument"); return 3; }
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
    int64_t ctx;
    if (!policy) {
        ctx = silly_tls_context_create(bytes(argv[1]), bytes(argv[2]));
        if (!ctx) puts("context-error");
    } else {
        int64_t builder = silly_tls_policy_new();
        if (!builder) { puts("policy-error 6 -1"); return 3; }
        silly_tls_policy_versions(builder, minimum, maximum);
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
    silly_tls_session_free(session); close(fd); silly_tls_context_free(ctx);
    return 0;
}
