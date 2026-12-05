#include "../../../native/tls_provider.h"
#include <sys/socket.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static struct silly_tls_dispatch counted;
static const struct silly_tls_dispatch *source;
static int64_t blocked;
static const char *pause_span;
static int paused;
static int64_t first_session;
static int64_t open_session(int64_t context, int32_t fd) {
    int size = 8192;
    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size))) return 0;
    int64_t s = source->create(context, fd);
    if (!first_session) first_session = s;
    return s;
}
static int64_t write_bytes(int64_t s, const uint8_t *p, int64_t n) {
    if (!paused && s == first_session && pause_span && ((strcmp(pause_span, "head") == 0 && n >= 5 && !memcmp(p, "HTTP/", 5))
        || (strcmp(pause_span, "payload") == 0 && n == 4096)
        || (strcmp(pause_span, "ending") == 0 && n == 5 && !memcmp(p, "0\r\n\r\n", 5)))) {
        paused = 1;
        return -1;
    }
    int64_t result = source->write(s, p, n);
    if (result == -1 || result == -2) ++blocked;
    return result;
}
int64_t pressure_provider(int64_t provider) {
    source = (const struct silly_tls_dispatch *)(intptr_t)provider;
    pause_span = getenv("SILLY_TEST_PAUSE_SPAN");
    counted = *source;
    counted.create = open_session;
    counted.write = write_bytes;
    return (int64_t)(intptr_t)&counted;
}
int64_t pressure_blocked(void) { return paused ? -1 : blocked; }
