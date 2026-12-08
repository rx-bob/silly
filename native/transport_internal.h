#ifndef SILLY_TRANSPORT_INTERNAL_H
#define SILLY_TRANSPORT_INTERNAL_H

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct {
    uint8_t *data;
    int64_t len;
} silly_bytes;

static inline int64_t silly_failure(int error) {
    int kind = 5;
    if (error == EAGAIN || error == EWOULDBLOCK) {
        kind = 1;
    } else if (error == EINTR) {
        kind = 2;
    } else if (error == EPIPE || error == ECONNRESET || error == ENOTCONN) {
        kind = 3;
    } else if (error == EINVAL || error == EBADF) {
        kind = 4;
    }
    return -((int64_t)error * 256 + kind);
}

static inline int silly_configure(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return -1;
    }
    flags = fcntl(fd, F_GETFD, 0);
    if (flags < 0 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0) {
        return -1;
    }
#ifdef SO_NOSIGPIPE
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one) < 0) {
        return -1;
    }
#endif
    return 0;
}

static inline int64_t silly_discard(int fd, int error) {
    close(fd);
    return silly_failure(error);
}

#endif
