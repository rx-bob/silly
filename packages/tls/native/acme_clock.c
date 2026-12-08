#ifdef __linux__
#define _POSIX_C_SOURCE 200809L
#endif
#include "../../../native/tls_provider.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/err.h>
#include <openssl/pem.h>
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
        status.st_size <= 1024 * 1024) {
        bio = BIO_new_fd(fd, BIO_NOCLOSE);
        if (bio) {
            leaf = PEM_read_bio_X509(bio, NULL, NULL, NULL);
        }
    }
    if (leaf) {
        int lifespan_days, lifespan_seconds, remaining_days, remaining_seconds;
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
