#define _POSIX_C_SOURCE 200809L
#define _XOPEN_SOURCE 700
#define _GNU_SOURCE
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include "crash_fd.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

struct crash_bytes {
    const uint8_t *data;
    int64_t len;
};

struct crash_output {
    int64_t *data;
    int64_t len;
};

int32_t silly_crash_reserve_standard_streams(void) {
    // Reserve closed standard slots before any listener, root or PID owner
    // can take them. The reporter then maps diagnostics only to standard I/O.
    for (int fd = STDIN_FILENO; fd <= STDERR_FILENO; ++fd) {
        if (fcntl(fd, F_GETFD) >= 0) {
            continue;
        }
        if (errno != EBADF) {
            return errno;
        }
        const int opened = open("/dev/null", O_RDWR);
        if (opened < 0) {
            return errno;
        }
        if (opened != fd) {
            if (dup2(opened, fd) < 0) {
                const int error = errno;
                (void)close(opened);
                return error;
            }
            if (close(opened) < 0) {
                return errno;
            }
        }
    }
    return 0;
}

int32_t silly_crash_channel_open(int32_t output[2]) {
    if (output == NULL) {
        return EINVAL;
    }
    int fds[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0) {
        return errno;
    }
    if (crash_fd_cloexec(fds[0]) < 0 || crash_fd_cloexec(fds[1]) < 0 ||
        crash_fd_nonblocking(fds[0]) < 0) {
        int error = errno;
        crash_fd_close_pair(fds);
        return error;
    }
#ifdef SO_NOSIGPIPE
    int enabled = 1;
    if (setsockopt(fds[0], SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) < 0) {
        int error = errno;
        crash_fd_close_pair(fds);
        return error;
    }
#endif
    output[0] = fds[0];
    output[1] = fds[1];
    return 0;
}

int32_t silly_crash_channel_close(int32_t fd) {
    if (fd < 0) {
        return EINVAL;
    }
    int result = shutdown(fd, SHUT_WR);
    int error = 0;
    if (result < 0 && errno != ENOTCONN) {
        error = errno;
    }
    if (close(fd) < 0 && error == 0) {
        error = errno;
    }
    return error;
}

typedef struct {
    int *values;
    size_t count;
    size_t capacity;
} CrashDescriptorList;

static int remember_descriptor(CrashDescriptorList *list, int fd) {
    if (list->count == list->capacity) {
        if (list->capacity >= SIZE_MAX / (2U * sizeof(int))) {
            return ENOMEM;
        }
        size_t capacity = 16U;
        if (list->capacity != 0) {
            capacity = list->capacity * 2U;
        }
        int *values = realloc(list->values, capacity * sizeof(*values));
        if (!values) {
            return ENOMEM;
        }
        list->values = values;
        list->capacity = capacity;
    }
    list->values[list->count++] = fd;
    return 0;
}

static int collect_descriptors(CrashDescriptorList *list, int keep) {
#if defined(__linux__)
    const char *path = "/proc/self/fd";
#elif defined(__APPLE__)
    const char *path = "/dev/fd";
#else
    return ENOTSUP;
#endif
    DIR *directory = opendir(path);
    if (!directory) {
        return errno;
    }
    int error = 0;
    for (;;) {
        errno = 0;
        const struct dirent *entry = readdir(directory);
        if (!entry) {
            error = errno;
            break;
        }
        if (entry->d_name[0] == '.') {
            continue;
        }
        char *end = NULL;
        errno = 0;
        const long fd = strtol(entry->d_name, &end, 10);
        if (errno || *end != '\0' || fd < 0 || fd > INT_MAX) {
            error = EINVAL;
            break;
        }
        if (fd >= 3 && fd != keep) {
            error = remember_descriptor(list, (int)fd);
            if (error != 0) {
                break;
            }
        }
    }
    if (closedir(directory) != 0 && error == 0) {
        error = errno;
    }
    return error;
}

static int child_close_descriptors(const CrashDescriptorList *list) {
    // The worker completed its exclusive-thread gate before the snapshot.
    // No resource is opened in this child between the snapshot and exec.
    for (size_t index = 0; index < list->count; ++index) {
        if (close(list->values[index]) != 0 && errno != EBADF) {
            return errno;
        }
    }
    return 0;
}

int32_t silly_crash_spawn(struct crash_bytes path, int32_t internal, struct crash_output output) {
    if (output.data == NULL || output.len < 2 || path.len < 0 || path.len > 4096 ||
        (internal != 0 && internal != 1)) {
        return EINVAL;
    }
    char executable[4097];
    if (path.len == 0) {
#if defined(__linux__)
        ssize_t length = readlink("/proc/self/exe", executable, sizeof(executable) - 1U);
        if (length <= 0 || (size_t)length >= sizeof(executable) - 1U) {
            if (errno == 0) {
                return ENAMETOOLONG;
            }
            return errno;
        }
        executable[length] = '\0';
#elif defined(__APPLE__)
        uint32_t length = (uint32_t)sizeof(executable);
        if (_NSGetExecutablePath(executable, &length) != 0) {
            return ENAMETOOLONG;
        }
#else
        return ENOTSUP;
#endif
    } else {
        if (path.data == NULL || memchr(path.data, '\0', (size_t)path.len) != NULL) {
            return EINVAL;
        }
        memcpy(executable, path.data, (size_t)path.len);
        executable[path.len] = '\0';
    }
    int sockets[2] = { -1, -1 };
    int error = silly_crash_channel_open(sockets);
    if (error != 0) {
        return error;
    }
    int status_pipe[2] = { -1, -1 };
    if (pipe(status_pipe) < 0) {
        error = errno;
        crash_fd_close_pair(sockets);
        return error;
    }
    if (crash_fd_cloexec(status_pipe[0]) < 0 || crash_fd_cloexec(status_pipe[1]) < 0) {
        error = errno;
        crash_fd_close_pair(status_pipe);
        crash_fd_close_pair(sockets);
        return error;
    }
    CrashDescriptorList descriptors = { 0 };
    error = collect_descriptors(&descriptors, status_pipe[1]);
    if (error != 0) {
        free(descriptors.values);
        crash_fd_close_pair(status_pipe);
        crash_fd_close_pair(sockets);
        return error;
    }
    pid_t child = fork();
    if (child < 0) {
        error = errno;
        free(descriptors.values);
        crash_fd_close_pair(status_pipe);
        crash_fd_close_pair(sockets);
        return error;
    }
    if (child == 0) {
        (void)close(status_pipe[0]);
        (void)close(sockets[0]);
        if (dup2(sockets[1], STDIN_FILENO) < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
            int child_error = errno;
            (void)write(status_pipe[1], &child_error, sizeof(child_error));
            _exit(127);
        }
        const int closed = child_close_descriptors(&descriptors);
        if (closed != 0) {
            (void)write(status_pipe[1], &closed, sizeof(closed));
            _exit(127);
        }
        char *arguments[3];
        arguments[0] = executable;
        arguments[1] = (char *)"--internal-crash-reporter";
        arguments[2] = NULL;
        if (internal) {
            execv(executable, arguments);
        } else {
            char *custom_arguments[2] = { executable, NULL };
            execv(executable, custom_arguments);
        }
        int child_error = errno;
        (void)write(status_pipe[1], &child_error, sizeof(child_error));
        _exit(127);
    }
    free(descriptors.values);
    (void)close(status_pipe[1]);
    (void)close(sockets[1]);
    int child_error = 0;
    ssize_t amount;
    do {
        amount = read(status_pipe[0], &child_error, sizeof(child_error));
    } while (amount < 0 && errno == EINTR);
    error = 0;
    if (amount == (ssize_t)sizeof(child_error)) {
        error = child_error;
    } else if (amount != 0) {
        error = EIO;
    }
    (void)close(status_pipe[0]);
    if (error != 0) {
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {
        }
        crash_fd_close_pair(sockets);
        return error;
    }
    output.data[0] = sockets[0];
    output.data[1] = (int64_t)child;
    return 0;
}

static int wait_for_child(pid_t pid, int32_t timeout_ms) {
    for (int32_t elapsed = 0; elapsed <= timeout_ms; elapsed += 10) {
        const pid_t result = waitpid(pid, NULL, WNOHANG);
        if (result == pid || (result < 0 && errno == ECHILD)) {
            return 0;
        }
        if (result < 0 && errno != EINTR) {
            return errno;
        }
        if (elapsed < timeout_ms) {
            (void)usleep(10000);
        }
    }
    return ETIMEDOUT;
}

int32_t silly_crash_reap(int64_t child, int32_t timeout_ms) {
    if (child <= 0 || child > INT32_MAX || timeout_ms < 0 || timeout_ms > 30000) {
        return EINVAL;
    }
    const pid_t pid = (pid_t)child;
    int error = wait_for_child(pid, timeout_ms);
    if (error != ETIMEDOUT) {
        return error;
    }
    if (kill(pid, SIGTERM) < 0 && errno != ESRCH) {
        return errno;
    }
    error = wait_for_child(pid, 250);
    if (error != ETIMEDOUT) {
        return error;
    }
    if (kill(pid, SIGKILL) < 0 && errno != ESRCH) {
        return errno;
    }
    return wait_for_child(pid, 1000);
}
