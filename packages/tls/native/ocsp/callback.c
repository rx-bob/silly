#include "ocsp_internal.h"
#include <openssl/tls1.h>
#include <time.h>
#include <string.h>

int tls_ocsp_status_callback(SSL *ssl, void *arg) {
    if (!ssl) {
        return SSL_TLSEXT_ERR_NOACK;
    }
#if OPENSSL_VERSION_NUMBER >= 0x30200000L && !defined(LIBRESSL_VERSION_NUMBER) &&                  \
    !defined(OPENSSL_NO_RPK)
    if (SSL_get_negotiated_server_cert_type(ssl) == TLSEXT_cert_type_rpk) {
        return SSL_TLSEXT_ERR_NOACK;
    }
#endif
    tls_ocsp_store *store = arg;
    X509 *selected = SSL_get_certificate(ssl);
    tls_ocsp_member *member = NULL;
    for (int64_t i = 0; store && selected && i < store->count; ++i) {
        if (selected == store->members[i]->leaf) {
            member = store->members[i];
            break;
        }
    }
    if (!member) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    time_t wall = time(NULL);
    if (wall < 0) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    pthread_mutex_lock(&member->lock);
    if (!member->has_good || (int64_t)wall < member->this_update ||
        (int64_t)wall >= member->valid_until) {
        pthread_mutex_unlock(&member->lock);
        return SSL_TLSEXT_ERR_NOACK;
    }
    unsigned char *copy = OPENSSL_malloc(member->der_length);
    if (!copy) {
        pthread_mutex_unlock(&member->lock);
        return SSL_TLSEXT_ERR_NOACK;
    }
    memcpy(copy, member->der, member->der_length);
    size_t length = member->der_length;
    pthread_mutex_unlock(&member->lock);
    if (SSL_set_tlsext_status_ocsp_resp(ssl, copy, (int)length) != 1) {
        OPENSSL_free(copy);
        return SSL_TLSEXT_ERR_NOACK;
    }
    return SSL_TLSEXT_ERR_OK;
}
