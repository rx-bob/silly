#ifndef SILLY_TLS_OCSP_INTERNAL_H
#define SILLY_TLS_OCSP_INTERNAL_H
#include "ocsp.h"
#include <pthread.h>
#include <stdint.h>
#include <stddef.h>

#define OCSP_DER_MAX 65536
#define OCSP_MEMBERS_MAX ((int64_t)SILLY_TLS_CERTIFICATES_MAX * SILLY_TLS_CREDENTIAL_MEMBERS_MAX)
#define OCSP_CHAIN_MAX (INT64_C(256) * 1024)
#define OCSP_VERIFIED_MAGIC UINT64_C(0x4f43535056455249)

typedef struct tls_ocsp_member {
    X509 *leaf;
    X509 *issuer;
    char *uri;
    int64_t uri_length;
    unsigned char *chain;
    int64_t chain_length;
    unsigned char identity[32];
    unsigned char *der;
    size_t der_length;
    int64_t this_update;
    int64_t valid_until;
    int has_good;
    int64_t slot;
    int has_observation;
    int last_status;
    int64_t newest_update;
    pthread_mutex_t lock;
} tls_ocsp_member;

struct tls_ocsp_store {
    int64_t count;
    tls_ocsp_member *members[OCSP_MEMBERS_MAX];
};

typedef struct {
    int64_t authenticated;
    int64_t status;
    int64_t this_update;
    int64_t next_update;
    int64_t certificate_expiry;
    int64_t identity;
} ocsp_observation;

typedef struct {
    uint64_t magic;
    tls_ocsp_member *owner;
    ocsp_observation observation;
    size_t der_length;
    unsigned char der[];
} tls_ocsp_verified;

#endif
