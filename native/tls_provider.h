#ifndef SILLY_TLS_PROVIDER_H
#define SILLY_TLS_PROVIDER_H
#include <stdint.h>
/* All functions are owner-confined. Session borrows fd; release never closes it.
 * Positive operation result means complete/count; -1 read, -2 write, -3 close,
 * -4 fatal. Protocol: 1 fallback, 2 negotiated HTTP/1.1. */
struct silly_tls_dispatch {
    int64_t (*create)(int64_t context, int32_t fd);
    void (*release)(int64_t session);
    int64_t (*handshake)(int64_t session);
    int64_t (*read)(int64_t session, uint8_t *bytes, int64_t len);
    int64_t (*write)(int64_t session, const uint8_t *bytes, int64_t len);
    int64_t (*pending)(int64_t session);
    int64_t (*protocol)(int64_t session);
    int64_t (*close)(int64_t session);
    int64_t (*context_retain)(int64_t context);
    void (*context_release)(int64_t context);
    int (*inventory_fits)(int64_t slots);
};
#endif
