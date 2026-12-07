#include "../../../native/tls_provider.h"
#include <stdint.h>
static int reads, writes, handshakes;

static int64_t handshake(int64_t session) {
    (void)session;
    ++handshakes;
    if (handshakes == 1) {
        return -1;
    }
    if (handshakes == 2) {
        return -2;
    }
    if (handshakes == 3) {
        return -4;
    }
    if (handshakes == 4) {
        return -3;
    }
    if (handshakes == 5) {
        return -1;
    }
    if (handshakes == 6) {
        return -2;
    }
    return 0;
}

static int64_t protocol(int64_t session) {
    (void)session;
    return 0;
}

static void release_session(int64_t session) {
    (void)session;
}

static int64_t rd(int64_t s, uint8_t *p, int64_t n) {
    (void)s;
    ++reads;
    if (reads == 1) {
        return -2;
    }
    if (n < 1) {
        return -4;
    }
    p[0] = 'G';
    return 1;
}

static int64_t wr(int64_t s, const uint8_t *p, int64_t n) {
    (void)s;
    (void)p;
    ++writes;
    if (writes == 1) {
        return -1;
    }
    return n;
}

static int64_t pending(int64_t s) {
    (void)s;
    return 0;
}

int64_t tls_dispatch_fixture_provider(void) {
    static const struct silly_tls_dispatch table = { .release = release_session,
        .protocol = protocol,
        .handshake = handshake,
        .read = rd,
        .write = wr,
        .pending = pending };
    return (int64_t)(intptr_t)&table;
}

int64_t tls_dispatch_fixture_reads(void) {
    return reads;
}

int64_t tls_dispatch_fixture_writes(void) {
    return writes;
}

void tls_dispatch_fixture_reset_handshakes(void) {
    handshakes = 0;
}
