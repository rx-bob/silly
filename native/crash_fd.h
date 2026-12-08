#ifndef SILLY_CRASH_FD_H
#define SILLY_CRASH_FD_H

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

static inline int crash_fd_cloexec(int fd) {
    const int flags = fcntl(fd, F_GETFD);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFD, (unsigned int)flags | (unsigned int)FD_CLOEXEC);
}

static inline int crash_fd_nonblocking(int fd) {
    const int flags = fcntl(fd, F_GETFL);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, (unsigned int)flags | (unsigned int)O_NONBLOCK);
}

static inline int crash_fd_close_pair(int fds[2]) {
    int error = 0;
    if (fds[0] >= 0 && close(fds[0]) < 0) {
        error = errno;
    }
    if (fds[1] >= 0 && close(fds[1]) < 0 && error == 0) {
        error = errno;
    }
    fds[0] = fds[1] = -1;
    return error;
}

#endif
