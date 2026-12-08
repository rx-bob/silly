#ifdef __linux__
#define _POSIX_C_SOURCE 200809L
#endif
#include "../../../native/tls_provider.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    int64_t *data;
    int64_t len;
} AcmeTimes;

int64_t silly_tls_acme_clock(tls_bytes chain, AcmeTimes times, tls_bytes digest) {
    char path[PATH_MAX];
    if (chain.len < 1 || chain.len >= (int64_t)sizeof(path) || times.len != 2 || digest.len != 32 ||
        memchr(chain.data, 0, (size_t)chain.len)) {
        return -EINVAL;
    }
    memcpy(path, chain.data, (size_t)chain.len);
    path[chain.len] = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return errno == ENOENT ? 0 : -errno;
    }
    struct stat status;
    int64_t result = -EINVAL;
    BIO *bio = NULL;
    X509 *leaf = NULL;
    if (fstat(fd, &status) == 0 && S_ISREG(status.st_mode) && status.st_size > 0 &&
        status.st_size <= 1024LL * 1024LL) {
        bio = BIO_new_fd(fd, BIO_NOCLOSE);
        if (bio) {
            leaf = PEM_read_bio_X509(bio, NULL, NULL, "");
        }
    }
    if (leaf) {
        int lifespan_days;
        int lifespan_seconds;
        int remaining_days;
        int remaining_seconds;
        unsigned int digest_size = 0;
        const ASN1_TIME *start = X509_get0_notBefore(leaf);
        const ASN1_TIME *end = X509_get0_notAfter(leaf);
        if (ASN1_TIME_diff(&lifespan_days, &lifespan_seconds, start, end) &&
            ASN1_TIME_diff(&remaining_days, &remaining_seconds, NULL, end) &&
            X509_digest(leaf, EVP_sha256(), digest.data, &digest_size) && digest_size == 32) {
            times.data[0] = (int64_t)lifespan_days * 86400 + lifespan_seconds;
            times.data[1] = (int64_t)remaining_days * 86400 + remaining_seconds;
            result = times.data[0] > 0 ? 1 : -EINVAL;
        }
    }
    X509_free(leaf);
    BIO_free(bio);
    close(fd);
    ERR_clear_error();
    return result;
}

extern int64_t silly_tls_managed_initialize(void);

int64_t silly_tls_acme_namespace(tls_bytes url, tls_bytes email, tls_bytes output) {
    if (output.len < 64 || url.len <= 0 || email.len <= 0) {
        return -1;
    }
    if (!silly_tls_managed_initialize()) {
        return -1;
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned char hash[SHA256_DIGEST_LENGTH];
    unsigned int hash_len = 0;
    int ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) &&
             EVP_DigestUpdate(ctx, url.data, url.len) && EVP_DigestUpdate(ctx, "\0", 1) &&
             EVP_DigestUpdate(ctx, email.data, email.len) &&
             EVP_DigestFinal_ex(ctx, hash, &hash_len);
    EVP_MD_CTX_free(ctx);
    if (!ok || hash_len != SHA256_DIGEST_LENGTH) {
        return -1;
    }
    const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        output.data[2 * i] = hex[(unsigned int)hash[i] >> 4U];
        output.data[2 * i + 1] = hex[(unsigned int)hash[i] & 15U];
    }
    return 64;
}
