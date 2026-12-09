#include "../tickets.h"
#include <string.h>

static int digest_word(EVP_MD_CTX *hash, uint64_t word) {
    unsigned char bytes[8];
    for (size_t i = sizeof(bytes); i > 0; --i) {
        bytes[i - 1] = (unsigned char)word;
        word >>= 8U;
    }
    return EVP_DigestUpdate(hash, bytes, sizeof(bytes)) == 1;
}

static int digest_certificate(EVP_MD_CTX *hash, X509 *certificate) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    return certificate && X509_digest(certificate, EVP_sha256(), digest, &len) == 1 &&
           EVP_DigestUpdate(hash, digest, len) == 1;
}

int tls_ticket_context_digest(SSL_CTX *context, int64_t lifetime, unsigned char scope[32]) {
    EVP_MD_CTX *hash = EVP_MD_CTX_new();
    unsigned int length = 0;
    STACK_OF(X509) *chain = NULL;
    int ok = hash && EVP_DigestInit_ex(hash, EVP_sha256(), NULL) == 1 &&
             digest_certificate(hash, SSL_CTX_get0_certificate(context)) &&
             digest_word(hash, (uint64_t)SSL_CTX_get_min_proto_version(context)) &&
             digest_word(hash, (uint64_t)SSL_CTX_get_max_proto_version(context)) &&
             digest_word(hash, SSL_CTX_get_options(context)) &&
             digest_word(hash, (uint64_t)lifetime);
    if (ok) {
        SSL_CTX_get0_chain_certs(context, (void *)&chain);
        int count = chain ? sk_X509_num(chain) : 0;
        ok = digest_word(hash, (uint64_t)count);
        for (int i = 0; ok && i < count; ++i) {
            ok = digest_certificate(hash, sk_X509_value(chain, i));
        }
    }
    STACK_OF(SSL_CIPHER) *ciphers = SSL_CTX_get_ciphers(context);
    int count = ciphers ? sk_SSL_CIPHER_num(ciphers) : 0;
    ok = ok && digest_word(hash, (uint64_t)count);
    for (int i = 0; ok && i < count; ++i) {
        ok = digest_word(hash, SSL_CIPHER_get_id(sk_SSL_CIPHER_value(ciphers, i)));
    }
    ok = ok && EVP_DigestFinal_ex(hash, scope, &length) == 1 && length == 32;
    EVP_MD_CTX_free(hash);
    return ok;
}

int tls_ticket_combine_scope(unsigned char existing[32], tls_bytes scope) {
    if (!scope.data || scope.len <= 0 || scope.len > 16384) {
        return 0;
    }
    unsigned char digest[32];
    unsigned int length = 0;
    EVP_MD_CTX *hash = EVP_MD_CTX_new();
    int ok = hash && EVP_DigestInit_ex(hash, EVP_sha256(), NULL) == 1 &&
             EVP_DigestUpdate(hash, existing, 32) == 1 && digest_word(hash, (uint64_t)scope.len) &&
             EVP_DigestUpdate(hash, scope.data, (size_t)scope.len) == 1 &&
             EVP_DigestFinal_ex(hash, digest, &length) == 1 && length == sizeof(digest);
    EVP_MD_CTX_free(hash);
    if (ok) {
        memcpy(existing, digest, sizeof(digest));
    }
    return ok;
}
