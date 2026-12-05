#include <arpa/inet.h>
#include <openssl/err.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
typedef struct { uint8_t *data; int64_t len; } tls_bytes;
int64_t silly_tls_context_create(tls_bytes, tls_bytes);
void silly_tls_context_free(int64_t);
int64_t silly_tls_session_create(int64_t, int32_t);
int64_t silly_tls_session_create_limited(int64_t, int32_t, size_t);
void silly_tls_session_free(int64_t);
int64_t silly_tls_handshake(int64_t);
int64_t silly_tls_alpn(int64_t);
static tls_bytes bytes(char *s) { return (tls_bytes){(uint8_t *)s, (int64_t)strlen(s)}; }
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    int64_t ctx = silly_tls_context_create(bytes(argv[1]), bytes(argv[2]));
    if (!ctx) { puts("context-error"); return 3; }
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
    silly_tls_session_free(session); close(fd); silly_tls_context_free(ctx);
    return 0;
}
