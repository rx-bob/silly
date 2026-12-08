#ifdef __linux__
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/evp.h>
#define SHA256_DIGEST_LENGTH 32U
#define ACME_ARTIFACT_BYTES_MAX 1048576LL

typedef struct {
    const unsigned char *data;
    int64_t len;
} Bytes;

typedef struct {
    unsigned char *data;
    int64_t len;
} Buffer;

static int path(Bytes input, char output[4096]) {
    if (input.len <= 0 || input.len >= 4096 || memchr(input.data, 0, input.len)) {
        return -1;
    }
    memcpy(output, input.data, input.len);
    output[input.len] = 0;
    return 0;
}

static int private_directory(const char *name, int create) {
    if (create && mkdir(name, 0700) && errno != EEXIST) {
        return -1;
    }
    int fd = open(name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return errno == ENOENT ? -2 : -1;
    }
    struct stat st;
    if (fstat(fd, &st) || st.st_uid != geteuid() || (st.st_mode & 077U)) {
        close(fd);
        return -1;
    }
    return fd;
}

extern int64_t silly_tls_managed_initialize(void);

int64_t silly_acme_namespace(Bytes url, Bytes email, Buffer output) {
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

int64_t silly_acme_private_directory(Bytes name, int32_t create) {
    char p[4096];
    if (path(name, p)) {
        return -1;
    }
    int fd = private_directory(p, create);
    if (fd < 0) {
        return fd;
    }
    close(fd);
    return 0;
}

int64_t silly_acme_lock(Bytes name) {
    char p[4096];
    if (path(name, p)) {
        return -1;
    }
    int fd = private_directory(p, 0);
    if (fd < 0) {
        return -1;
    }
    int lock = openat(fd, ".writer", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    close(fd);
    struct stat st;
    if (lock < 0) {
        return -1;
    }
    if (fstat(lock, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077U) ||
        flock(lock, LOCK_EX | LOCK_NB)) {
        close(lock);
        return -1;
    }
    return lock;
}

static int complete_write(int fd, const unsigned char *data, size_t size) {
    while (size) {
        ssize_t n = write(fd, data, size);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return -1;
        }
        size -= n;
        data += n;
    }
    return 0;
}

int64_t silly_acme_open_private(Bytes dir) {
    char p[4096];
    if (path(dir, p)) {
        return -1;
    }
    return private_directory(p, 0);
}

static int copy_file_data(int in, const struct stat *st, int out) {
    unsigned char bytes[8192];
    off_t total = 0;
    while (total < st->st_size) {
        ssize_t n = read(in, bytes, sizeof bytes);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0 || total + n > st->st_size || complete_write(out, bytes, n)) {
            return -1;
        }
        total += n;
    }
    return 0;
}

int64_t silly_acme_copy(int32_t src, int32_t dst, Bytes filename, int32_t key) {
    char name[4096];
    if (path(filename, name) || strchr(name, '/') || src < 0 || dst < 0) {
        return -1;
    }
    int in = -1;
    int out = -1;
    int ok = -1;
    struct stat st;
    struct stat after;
    in = openat(src, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (in < 0 || fstat(in, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        st.st_nlink != 1 || (key && (st.st_mode & 077U)) || st.st_size <= 0 ||
        st.st_size > ACME_ARTIFACT_BYTES_MAX) {
        goto done;
    }
    out = openat(dst, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (out < 0) {
        goto done;
    }
    if (copy_file_data(in, &st, out)) {
        goto done;
    }
    if (fstat(in, &after) || after.st_size != st.st_size || after.st_mtime != st.st_mtime ||
        fsync(out) || fsync(dst)) {
        goto done;
    }
    ok = 0;
done:
    if (in >= 0) {
        close(in);
    }
    if (out >= 0) {
        close(out);
        if (ok) {
            unlinkat(dst, name, 0);
        }
    }
    return ok;
}

int64_t silly_acme_read_version(Bytes dir) {
    char p[4096];
    if (path(dir, p)) {
        return -1;
    }
    int fd = private_directory(p, 0);
    if (fd == -2) {
        return 0;
    }
    if (fd < 0) {
        return -1;
    }
    int in = openat(fd, "selected", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int error = errno;
    close(fd);
    if (in < 0) {
        return error == ENOENT ? 0 : -1;
    }
    struct stat st;
    char bytes[32];
    ssize_t n = -1;
    if (!fstat(in, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() && !(st.st_mode & 077U) &&
        st.st_size > 0 && st.st_size < (off_t)sizeof bytes) {
        n = read(in, bytes, sizeof bytes - 1);
    }
    close(in);
    if (n <= 0 || n != st.st_size) {
        return -1;
    }
    int64_t version = 0;
    for (ssize_t i = 0; i < n; i++) {
        if (bytes[i] < '0' || bytes[i] > '9' || version > (INT64_MAX - 9) / 10) {
            return -1;
        }
        version = version * 10 + bytes[i] - '0';
    }
    return version;
}

int64_t silly_acme_write_version(Bytes dir, int64_t version) {
    char p[4096];
    char bytes[32];
    if (path(dir, p) || version < 0) {
        return -1;
    }
    int fd = private_directory(p, 0);
    if (fd < 0) {
        return -1;
    }
    // Zero represents the absence of a previous manifest during bootstrap.
    if (version == 0) {
        int removed = unlinkat(fd, "selected", 0);
        int ok = (!removed || errno == ENOENT) && !fsync(fd) ? 0 : -1;
        close(fd);
        return ok;
    }
    unlinkat(fd, ".selected.tmp", 0);
    int out =
        openat(fd, ".selected.tmp", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    int n = snprintf(bytes, sizeof bytes, "%lld", (long long)version);
    int ok = -1;
    if (out >= 0) {
        if (!complete_write(out, (unsigned char *)bytes, n) && !fsync(out) &&
            !renameat(fd, ".selected.tmp", fd, "selected") && !fsync(fd)) {
            ok = 0;
        }
        close(out);
    }
    if (ok) {
        unlinkat(fd, ".selected.tmp", 0);
    }
    close(fd);
    return ok;
}

int64_t silly_acme_sync_directory(Bytes dir) {
    char p[4096];
    if (path(dir, p)) {
        return -1;
    }
    int fd = private_directory(p, 0);
    if (fd < 0) {
        return -1;
    }
    int status = fsync(fd);
    close(fd);
    return status;
}

int64_t silly_acme_private_artifact(Bytes dir, Bytes filename) {
    char p[4096];
    char name[4096];
    if (path(dir, p) || path(filename, name) || strchr(name, '/')) {
        return -1;
    }
    int fd = private_directory(p, 0);
    if (fd < 0) {
        return -1;
    }
    int file = openat(fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    close(fd);
    if (file < 0) {
        return -1;
    }
    struct stat st;
    int ok = !fstat(file, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
             !(st.st_mode & 077U) && st.st_nlink == 1 && st.st_size > 0 &&
             st.st_size <= ACME_ARTIFACT_BYTES_MAX;
    close(file);
    return ok ? 0 : -1;
}

int64_t silly_acme_new_directory(Bytes dir) {
    char p[4096];
    if (path(dir, p)) {
        return -1;
    }
    if (mkdir(p, 0700)) {
        return errno == EEXIST ? -2 : -1;
    }
    return 0;
}

int64_t silly_acme_remove_artifact(Bytes dir, Bytes filename) {
    char p[4096];
    char name[4096];
    if (path(dir, p) || path(filename, name) || strchr(name, '/')) {
        return -1;
    }
    int fd = private_directory(p, 0);
    if (fd < 0) {
        return -1;
    }
    int status = unlinkat(fd, name, 0);
    if (status && errno == ENOENT) {
        status = 0;
    }
    close(fd);
    return status;
}

int64_t silly_acme_remove_directory(Bytes dir) {
    char p[4096];
    if (path(dir, p)) {
        return -1;
    }
    return rmdir(p);
}

int64_t silly_acme_open_challenges(Bytes dir) {
    char p[4096];
    if (path(dir, p)) {
        return -1;
    }
    return open(p, O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
}

static int challenge_token(Bytes token) {
    for (int64_t i = 0; i < token.len; i++) {
        unsigned char c = token.data[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                c == '_' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

static int64_t read_challenge_file(int file, Buffer output) {
    int64_t total = 0;
    for (;;) {
        ssize_t n = read(file, output.data + total, output.len - total);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 || total + n >= output.len) {
            return -1;
        }
        if (!n) {
            break;
        }
        total += n;
    }
    return total;
}

int64_t silly_acme_read_challenge(int32_t dir, Bytes token, Buffer output) {
    char name[4096];
    if (path(token, name) || token.len > 255) {
        return -1;
    }
    if (!challenge_token(token)) {
        return -1;
    }
    int file = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (file < 0) {
        return -1;
    }
    struct stat st;
    int64_t total = -1;
    if (!fstat(file, &st) && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size < output.len &&
        st.st_nlink == 1) {
        total = read_challenge_file(file, output);
        if (total != st.st_size) {
            total = -1;
        }
    }
    close(file);
    return total;
}

int64_t silly_acme_state_overlaps(Bytes state, Bytes root) {
    char a[4096];
    char b[4096];
    char canonical[4096];
    if (path(state, a) || path(root, b) || !realpath(b, canonical)) {
        return -1;
    }
    char prefix[4096];
    if (!realpath(a, prefix)) {
        char *slash = strrchr(a, '/');
        if (!slash) {
            return -1;
        }
        *slash = 0;
        if (!realpath(a, prefix)) {
            return -1;
        }
        size_t n = strlen(prefix);
        if (snprintf(prefix + n, sizeof(prefix) - n, "/%s", slash + 1) >=
            (int)(sizeof(prefix) - n)) {
            return -1;
        }
    }
    size_t n = strlen(canonical);
    size_t m = strlen(prefix);
    if (n == 1 && canonical[0] == '/') {
        return 1;
    }
    return (strncmp(prefix, canonical, n) == 0 && (prefix[n] == 0 || prefix[n] == '/')) ||
           (strncmp(canonical, prefix, m) == 0 && (canonical[m] == 0 || canonical[m] == '/'));
}

int64_t silly_acme_public_directory(Bytes dir) {
    char p[4096];
    if (path(dir, p)) {
        return -1;
    }
    if (mkdir(p, 0755) && errno != EEXIST) {
        return -1;
    }
    int fd = open(p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    int ok = !fstat(fd, &st) && st.st_uid == geteuid() && !(st.st_mode & 022U) && !fchmod(fd, 0755);
    close(fd);
    return ok ? 0 : -1;
}
