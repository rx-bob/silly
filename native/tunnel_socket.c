#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "transport_internal.h"

static bool copy_unix_path(silly_bytes path, struct sockaddr_un *address, socklen_t *length) {
    if (!path.data || path.len < 1 || path.len >= (int64_t)sizeof(address->sun_path) ||
        memchr(path.data, 0, (size_t)path.len)) {
        return false;
    }
    memset(address, 0, sizeof *address);
    address->sun_family = AF_UNIX;
    memcpy(address->sun_path, path.data, (size_t)path.len);
    *length = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + (size_t)path.len + 1);
#ifdef __APPLE__
    address->sun_len = (uint8_t)*length;
#endif
    return true;
}

int64_t silly_native_shutdown_write(int32_t fd) {
    if (fd < 0) {
        return silly_failure(EBADF);
    }
    if (shutdown(fd, SHUT_WR) < 0) {
        return silly_failure(errno);
    }
    return 0;
}

int64_t silly_native_connect_unix(silly_bytes path) {
    struct sockaddr_un address;
    socklen_t length = 0;
    if (!copy_unix_path(path, &address, &length)) {
        return silly_failure(EINVAL);
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return silly_failure(errno);
    }
    if (silly_configure(fd) < 0) {
        return silly_discard(fd, errno);
    }
    if (connect(fd, (struct sockaddr *)&address, length) == 0) {
        return fd;
    }
    if (errno == EINPROGRESS || errno == EALREADY || errno == EINTR) {
        return ((int64_t)1 << 32) + fd;
    }
    return silly_discard(fd, errno);
}
