#include "../../../native/tls_provider.h"
#include <stdint.h>
static int calls, releases;

static int64_t fake_close(int64_t session) {
    (void)session;
    ++calls;
    if (calls == 1) {
        return -1;
    }
    return 1;
}

static void fake_release(int64_t session) {
    (void)session;
    ++releases;
}

int64_t close_test_provider(void) {
    static const struct silly_tls_dispatch table = { .release = fake_release, .close = fake_close };
    calls = releases = 0;
    return (int64_t)(intptr_t)&table;
}

int64_t close_test_releases(void) {
    return releases;
}
