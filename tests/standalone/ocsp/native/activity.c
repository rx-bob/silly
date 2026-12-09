#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <stdint.h>

int64_t ocsp_fixture_callback_installed(int64_t handle) {
    SSL_CTX *context = (SSL_CTX *)(intptr_t)handle;
    if (!context) {
        return -1;
    }
    int (*callback)(SSL *, void *) = NULL;
    if (SSL_CTX_get_tlsext_status_cb(context, &callback) != 1) {
        return -1;
    }
    return callback != NULL;
}
