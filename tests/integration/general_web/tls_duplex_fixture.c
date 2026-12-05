#include "../../../native/tls_provider.h"
#include <stdlib.h>
#include <string.h>

/* Force the provider to request input precisely when the upload echoes its
 * first body segment. A second body segment makes the pending write runnable. */
static struct silly_tls_dispatch duplex;
static const struct silly_tls_dispatch *source;
static int suspended;
static int resumed;

static int64_t upload_write(int64_t session, const uint8_t *bytes, int64_t count) {
    if (count == 5 && memcmp(bytes, "hello", 5) == 0) {
        if (!suspended) {
            suspended = 1;
            return -1;
        }
        resumed = 1;
    }
    return source->write(session, bytes, count);
}

int64_t tls_duplex_provider(int64_t provider) {
    if (!getenv("SILLY_TEST_DUPLEX_RETRY")) return provider;
    source = (const struct silly_tls_dispatch *)(intptr_t)provider;
    duplex = *source;
    duplex.write = upload_write;
    return (int64_t)(intptr_t)&duplex;
}

int32_t tls_duplex_retried(void) {
    return !getenv("SILLY_TEST_DUPLEX_RETRY") || (suspended && resumed);
}
