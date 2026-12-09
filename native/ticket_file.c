#ifdef __linux__
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "tls_provider.h"

#define TICKET_FILE_MAX 16384

static void cleanse(void *pointer, size_t length) {
    volatile unsigned char *bytes = pointer;
    while (length > 0) {
        *bytes++ = 0;
        --length;
    }
}

static int stable_ticket_file(const struct stat *before, const struct stat *after, int64_t count) {
    if (before->st_size != count || after->st_size != count || before->st_mode != after->st_mode ||
        before->st_uid != after->st_uid || before->st_mtime != after->st_mtime ||
        before->st_ctime != after->st_ctime) {
        return 0;
    }
#ifdef __APPLE__
    return before->st_mtimespec.tv_nsec == after->st_mtimespec.tv_nsec &&
           before->st_ctimespec.tv_nsec == after->st_ctimespec.tv_nsec;
#else
    return before->st_mtim.tv_nsec == after->st_mtim.tv_nsec &&
           before->st_ctim.tv_nsec == after->st_ctim.tv_nsec;
#endif
}

static int permitted_ticket_owner(const struct stat *info, int64_t service) {
    uid_t actual = info->st_uid;
    if (actual == geteuid() || actual == getuid()) {
        return 1;
    }
    return geteuid() == 0 && service >= 0 && (int64_t)(uid_t)service == service &&
           actual == (uid_t)service;
}

static int64_t read_bounded(int fd, tls_bytes output) {
    int64_t count = 0;
    unsigned interrupted = 0;
    while (count < output.len) {
        ssize_t amount = read(fd, output.data + count, (size_t)(output.len - count));
        if (amount < 0 && errno == EINTR && interrupted++ < 8) {
            continue;
        }
        if (amount < 0) {
            return -1;
        }
        if (amount == 0) {
            break;
        }
        interrupted = 0;
        count += amount;
    }
    return count;
}

static int64_t read_private_file(int fd, tls_bytes output, int64_t service) {
    struct stat before;
    if (fstat(fd, &before) != 0 || !S_ISREG(before.st_mode) || (before.st_mode & 077U) != 0 ||
        !permitted_ticket_owner(&before, service) || before.st_size <= 0 ||
        before.st_size > TICKET_FILE_MAX) {
        return -1;
    }
    int64_t count = read_bounded(fd, output);
    struct stat after;
    if (count <= 0 || fstat(fd, &after) != 0 || !stable_ticket_file(&before, &after, count)) {
        return -1;
    }
    return count;
}

int64_t silly_ticket_file_read(tls_bytes path, tls_bytes output, int64_t service) {
    if (!path.data || !output.data || path.len <= 0 || path.len >= 4096 ||
        output.len != TICKET_FILE_MAX + 1 || memchr(path.data, 0, (size_t)path.len)) {
        return -1;
    }
    char name[4096];
    memcpy(name, path.data, (size_t)path.len);
    name[path.len] = 0;
    int fd = open(name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return -1;
    }
    int64_t count = read_private_file(fd, output, service);
    close(fd);
    if (count <= 0 || count > TICKET_FILE_MAX) {
        cleanse(output.data, (size_t)output.len);
        return -1;
    }
    return count;
}

void silly_ticket_file_cleanse(tls_bytes output) {
    if (output.data && output.len > 0) {
        cleanse(output.data, (size_t)output.len);
    }
}

int64_t silly_ticket_file_time(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec < 0 ||
        now.tv_sec > (INT64_MAX - 999) / 1000 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000) {
        return -1;
    }
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}
