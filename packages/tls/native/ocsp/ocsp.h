#ifndef SILLY_TLS_OCSP_H
#define SILLY_TLS_OCSP_H
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include "../../../../native/tls_provider.h"
typedef struct tls_ocsp_store tls_ocsp_store;

typedef struct {
    int64_t *data;
    int64_t len;
} tls_i64s;

int64_t tls_ocsp_store_prepare(tls_ocsp_store **out, SSL_CTX **contexts, int64_t count, int custom);
tls_ocsp_store *tls_ocsp_store_new(void);
int64_t tls_ocsp_store_add_cert(
    tls_ocsp_store *store, X509 *leaf, X509 *issuer, int custom, int64_t slot);
int64_t tls_ocsp_member_slot(int64_t member);
void tls_ocsp_store_free(tls_ocsp_store *store);
int64_t tls_ocsp_store_count(const tls_ocsp_store *store);
int64_t tls_ocsp_store_member(tls_ocsp_store *store, int64_t index);
int64_t tls_ocsp_member_chain(int64_t member, tls_bytes output);
int64_t tls_ocsp_member_uri(int64_t member, tls_bytes output);
int64_t tls_ocsp_verify(int64_t member, tls_bytes der, int64_t now);
int64_t tls_ocsp_verified_observation(int64_t verified, void *output);
int64_t tls_ocsp_commit(int64_t member, int64_t verified, int64_t accept_good);
int64_t tls_ocsp_discard(int64_t verified);
int64_t tls_ocsp_clear(int64_t member);
int64_t tls_ocsp_select(int64_t member, int64_t now, tls_bytes output);
int tls_ocsp_status_callback(SSL *ssl, void *arg);
#endif
