#ifndef SILLY_TLS_SESSION_INTERNAL_H
#define SILLY_TLS_SESSION_INTERNAL_H
#include <stdint.h>

/* A session owns one SSL object and the allocation account it draws from. The
 * provider and the test-only accessors share this layout. */
struct tls_budget;

typedef struct {
    int64_t ssl;
    struct tls_budget *budget;
} tls_session;

#endif
