#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct {
    int64_t *data;
    int64_t len;
} rt_ints;

typedef struct {
    uint8_t *data;
    int64_t len;
} rt_bytes;

static int fault_is(const char *name) {
    const char *f = getenv("SAUL_FAULT");
    return f && strcmp(f, name) == 0;
}

int64_t rt_fault_code(void) {
    if (fault_is("allow_connect_when_off")) {
        return 1;
    }
    if (fault_is("switch_on_non_101")) {
        return 2;
    }
    if (fault_is("close_both_on_ds_eof")) {
        return 3;
    }
    if (fault_is("ignore_backpressure_cap")) {
        return 4;
    }
    return 0;
}

static int set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

int64_t rt_socketpair_open(rt_ints fds_out) {
    if (!fds_out.data || fds_out.len < 2) {
        return -1;
    }
    int sp[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) {
        return -1;
    }
    if (set_nonblock(sp[0]) != 0 || set_nonblock(sp[1]) != 0) {
        close(sp[0]);
        close(sp[1]);
        return -1;
    }
    fds_out.data[0] = sp[0];
    fds_out.data[1] = sp[1];
    return 0;
}

void rt_fd_close(int64_t fd) {
    if (fd >= 0) {
        close((int)fd);
    }
}

int64_t rt_fd_write(int64_t fd, rt_bytes data) {
    if (fd < 0 || !data.data || data.len <= 0) {
        return -1;
    }
    ssize_t n = send((int)fd, data.data, (size_t)data.len, 0);
    if (n < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -1;
    }
    return (int64_t)n;
}

int64_t rt_fd_read(int64_t fd, rt_bytes buf) {
    if (fd < 0 || !buf.data || buf.len <= 0) {
        return -1;
    }
    ssize_t n = recv((int)fd, buf.data, (size_t)buf.len, 0);
    if (n == 0) {
        return 0;
    }
    if (n < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? -2 : -1;
    }
    return (int64_t)n;
}

int64_t rt_fd_shutdown_wr(int64_t fd) {
    if (fd < 0) {
        return -1;
    }
    return shutdown((int)fd, SHUT_WR) == 0 ? 0 : -1;
}
