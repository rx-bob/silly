#ifndef SILLY_TLS_SESSION_INTERNAL_H
#define SILLY_TLS_SESSION_INTERNAL_H
#include <stdint.h>


struct tls_budget;

typedef struct {
    int64_t ssl;
    struct tls_budget *budget;
} tls_session;

#endif
