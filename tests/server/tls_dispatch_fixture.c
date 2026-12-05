#include "../../native/tls_provider.h"
#include <stdint.h>
static int reads, writes;
static int64_t rd(int64_t s, uint8_t *p, int64_t n) {
    (void)s; ++reads; if (reads == 1) return -2;
    if (n < 1) return -4; p[0] = 'G'; return 1;
}
static int64_t wr(int64_t s, const uint8_t *p, int64_t n) {
    (void)s; (void)p; ++writes; return writes == 1 ? -1 : n;
}
static int64_t pending(int64_t s) { (void)s; return 0; }
int64_t tls_dispatch_fixture_provider(void) {
    static const struct silly_tls_dispatch table = { .read = rd, .write = wr, .pending = pending };
    return (int64_t)(intptr_t)&table;
}
int64_t tls_dispatch_fixture_reads(void) { return reads; }
int64_t tls_dispatch_fixture_writes(void) { return writes; }
