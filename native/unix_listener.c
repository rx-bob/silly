#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <grp.h>
#include <stdbool.h>
#include <pwd.h>
#include <stddef.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/un.h>

#include "transport_internal.h"

typedef struct {
    uint64_t *data;
    int64_t len;
} silly_uint64s;

static bool copy_text(silly_bytes text, char *output, size_t capacity) {
    if (text.len < 1 || text.len >= (int64_t)capacity || memchr(text.data, 0, (size_t)text.len)) {
        return false;
    }
    memcpy(output, text.data, (size_t)text.len);
    output[text.len] = 0;
    return true;
}

int32_t silly_unix_account_buffer_error(void) {
    return ERANGE;
}

int32_t silly_unix_path_limit(void) {
    return (int32_t)sizeof(((struct sockaddr_un *)0)->sun_path) - 1;
}

int64_t silly_unix_socket(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return silly_failure(errno);
    }
    if (silly_configure(fd) < 0) {
        return silly_discard(fd, errno);
    }
    return fd;
}

int64_t silly_unix_bind(int32_t fd, silly_bytes path) {
    struct sockaddr_un address = { 0 };
    if (!copy_text(path, address.sun_path, sizeof address.sun_path)) {
        return silly_failure(EINVAL);
    }
    address.sun_family = AF_UNIX;
    socklen_t length = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + (size_t)path.len + 1);
#ifdef __APPLE__
    address.sun_len = (uint8_t)length;
#endif
    if (bind(fd, (struct sockaddr *)&address, length) < 0) {
        return silly_failure(errno);
    }
    return 0;
}

int64_t silly_unix_parent(silly_bytes name) {
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    if (!copy_text(name, path, sizeof path)) {
        return silly_failure(EINVAL);
    }
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        return silly_failure(errno);
    }
    return fd;
}

int64_t silly_unix_identity(int32_t parent, silly_bytes name, silly_uint64s identity) {
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    if (identity.len != 2 || !copy_text(name, path, sizeof path)) {
        return silly_failure(EINVAL);
    }
    struct stat status;
    if (fstatat(parent, path, &status, AT_SYMLINK_NOFOLLOW) < 0) {
        if (errno == ENOENT) {
            return 0;
        }
        return silly_failure(errno);
    }
    if (!S_ISSOCK(status.st_mode)) {
        return 2;
    }
    identity.data[0] = (uint64_t)status.st_dev;
    identity.data[1] = (uint64_t)status.st_ino;
    return 1;
}

int64_t silly_unix_chown(int32_t parent, silly_bytes name, uint64_t uid, uint64_t gid) {
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    if (!copy_text(name, path, sizeof path)) {
        return silly_failure(EINVAL);
    }
    if (fchownat(parent, path, (uid_t)uid, (gid_t)gid, AT_SYMLINK_NOFOLLOW) < 0) {
        return silly_failure(errno);
    }
    return 0;
}

int64_t silly_unix_chmod(int32_t parent, silly_bytes name, int32_t mode) {
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    if (!copy_text(name, path, sizeof path)) {
        return silly_failure(EINVAL);
    }
    if (fchmodat(parent, path, (mode_t)mode, 0) < 0) {
        return silly_failure(errno);
    }
    return 0;
}

int64_t silly_unix_unlink(int32_t parent, silly_bytes name) {
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    if (!copy_text(name, path, sizeof path)) {
        return silly_failure(EINVAL);
    }
    if (unlinkat(parent, path, 0) < 0) {
        return silly_failure(errno);
    }
    return 0;
}

int64_t silly_unix_listen(int32_t fd) {
    if (listen(fd, 128) < 0) {
        return silly_failure(errno);
    }
    return 0;
}

int64_t silly_unix_user(silly_bytes name, silly_uint64s ids) {
    char account[256];
    char buffer[16384];
    if (ids.len != 2 || !copy_text(name, account, sizeof account)) {
        return silly_failure(EINVAL);
    }
    struct passwd entry;
    struct passwd *result = NULL;
    int error = getpwnam_r(account, &entry, buffer, sizeof buffer, &result);
    if (error != 0) {
        return silly_failure(error);
    }
    if (!result) {
        return 0;
    }
    ids.data[0] = (uint64_t)entry.pw_uid;
    ids.data[1] = (uint64_t)entry.pw_gid;
    return 1;
}

int64_t silly_unix_group(silly_bytes name, silly_uint64s ids) {
    char account[256];
    char buffer[16384];
    if (ids.len != 2 || !copy_text(name, account, sizeof account)) {
        return silly_failure(EINVAL);
    }
    struct group entry;
    struct group *result = NULL;
    int error = getgrnam_r(account, &entry, buffer, sizeof buffer, &result);
    if (error != 0) {
        return silly_failure(error);
    }
    if (!result) {
        return 0;
    }
    ids.data[1] = (uint64_t)entry.gr_gid;
    return 1;
}
