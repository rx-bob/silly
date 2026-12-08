#ifndef __APPLE__
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../privilege/observation_support.h"

// Each record includes process identity so the fixture can prove the master
// never calls accept. Record only setup and private local socket operations.
static void observe(char token) {
    const char *path = getenv("SILLY_MANAGED_TEST_OBSERVATIONS");
    if (!path) {
        return;
    }
    int saved = errno;
    char line[64];
    int length = snprintf(line, sizeof line, "%d %c\n", (int)getpid(), token);
    int fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC);
    if (fd < 0 || length <= 0 || length >= (int)sizeof line ||
        write(fd, line, (size_t)length) != length || close(fd)) {
        abort();
    }
    errno = saved;
}

#ifdef __APPLE__
static
#endif
    int OBSERVED(posix_spawn)(pid_t *pid, const char *path,
        const posix_spawn_file_actions_t *actions, const posix_spawnattr_t *attrs,
        char *const argv[], char *const env[]) {
#ifndef __APPLE__
    int (*real_posix_spawn)(pid_t *, const char *, const posix_spawn_file_actions_t *,
        const posix_spawnattr_t *, char *const[], char *const[]);
    LOOKUP(posix_spawn);
#endif
    observe('S');
    return REAL(posix_spawn)(pid, path, actions, attrs, argv, env);
}

REGISTER(posix_spawn);

#ifdef __APPLE__
static
#endif
    int OBSERVED(bind)(int fd, const struct sockaddr *address, socklen_t length) {
#ifndef __APPLE__
    int (*real_bind)(int, const struct sockaddr *, socklen_t);
    LOOKUP(bind);
#endif
    observe('B');
    return REAL(bind)(fd, address, length);
}

REGISTER(bind);

#ifdef __APPLE__
static
#endif
    int OBSERVED(getaddrinfo)(const char *node, const char *service, const struct addrinfo *hints,
        struct addrinfo **result) {
#ifndef __APPLE__
    int (*real_getaddrinfo)(
        const char *, const char *, const struct addrinfo *, struct addrinfo **);
    LOOKUP(getaddrinfo);
#endif
    observe('R');
    return REAL(getaddrinfo)(node, service, hints, result);
}

REGISTER(getaddrinfo);

#ifdef __APPLE__
static
#endif
    int OBSERVED(flock)(int fd, int operation) {
#ifndef __APPLE__
    int (*real_flock)(int, int);
    LOOKUP(flock);
#endif
    observe('L');
    return REAL(flock)(fd, operation);
}

REGISTER(flock);

#ifdef __APPLE__
static
#endif
    FILE *OBSERVED(fopen)(const char *path, const char *mode) {
#ifndef __APPLE__
    FILE *(*real_fopen)(const char *, const char *);
    LOOKUP(fopen);
#endif
    if (strcmp(path, "silly.conf") == 0) {
        observe('G');
    }
    return REAL(fopen)(path, mode);
}

REGISTER(fopen);

static void hold_pause_acknowledgement(const struct msghdr *message) {
    const char *gate = getenv("SILLY_MANAGED_TEST_PAUSE_GATE");
    if (!gate || message->msg_iovlen < 1 || message->msg_iov[0].iov_len != 1 ||
        *(const unsigned char *)message->msg_iov[0].iov_base != 'Q' || access(gate, F_OK) != 0) {
        return;
    }
    observe('Q');
    for (int attempts = 0; attempts < 500; ++attempts) {
        if (access(gate, F_OK) != 0) {
            return;
        }
        usleep(10000);
    }
    abort();
}

#ifdef __APPLE__
static
#endif
    ssize_t OBSERVED(sendmsg)(int fd, const struct msghdr *message, int flags) {
#ifndef __APPLE__
    ssize_t (*real_sendmsg)(int, const struct msghdr *, int);
    LOOKUP(sendmsg);
#endif
    int saved = errno;
    struct sockaddr_storage address;
    socklen_t length = sizeof address;
    if (getsockname(fd, (struct sockaddr *)&address, &length) == 0 &&
        address.ss_family == AF_UNIX) {
        observe('M');
        hold_pause_acknowledgement(message);
    }
    errno = saved;
    return REAL(sendmsg)(fd, message, flags);
}

REGISTER(sendmsg);

#ifdef __APPLE__
static
#endif
    int OBSERVED(accept)(int fd, struct sockaddr *address, socklen_t *length) {
#ifndef __APPLE__
    int (*real_accept)(int, struct sockaddr *, socklen_t *);
    LOOKUP(accept);
#endif
    observe('A');
    return REAL(accept)(fd, address, length);
}

REGISTER(accept);

#ifndef __APPLE__
__attribute__((constructor)) static void observe_image(void) {
    const char *path = getenv("SILLY_MANAGED_TEST_OBSERVATIONS");
    if (!path) {
        return;
    }
    struct stat image;
    if (stat("/proc/self/exe", &image)) {
        abort();
    }
    char line[96];
    int length =
        snprintf(line, sizeof line, "%d I %llu\n", (int)getpid(), (unsigned long long)image.st_ino);
    int fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC);
    if (fd < 0 || length <= 0 || length >= (int)sizeof line ||
        write(fd, line, (size_t)length) != length || close(fd)) {
        abort();
    }
}
#endif
