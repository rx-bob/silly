// Setup-scoped test observation only; no instrumentation in the server.
#ifndef __APPLE__
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
#include "../privilege/observation_support.h"

static void event(char code) {
    const char *path = getenv("SILLY_ACME_OBSERVATIONS");
    if (!path) {
        return;
    }
    int saved = errno;
#ifndef __APPLE__
    int (*real_open)(const char *, int, ...);
    LOOKUP(open);
#endif
    int fd = REAL(open)(path, O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (fd < 0 || write(fd, &code, 1) != 1 || close(fd) != 0) {
        abort();
    }
    errno = saved;
}

static void inspect_path(const char *path) {
    if (!path) {
        return;
    }
    const char *state = getenv("SILLY_ACME_STATE");
    size_t len = strlen(path);
    if (strstr(path, "fixture_token")) {
        event('H');
    } else if ((state && strstr(path, state)) || !strcmp(path, "selected") ||
               !strcmp(path, ".selected.tmp") ||
               (len > 4 && (!strcmp(path + len - 4, ".crt") || !strcmp(path + len - 4, ".key")))) {
        event('F');
    }
}

static mode_t open_mode(int flags, va_list args) {
    if (flags & O_CREAT) {
        return (mode_t)va_arg(args, int);
    }
    return 0;
}

#ifdef __APPLE__
static
#endif
    int OBSERVED(open)(const char *path, int flags, ...) {
#ifndef __APPLE__
    int (*real_open)(const char *, int, ...);
    LOOKUP(open);
#endif
    va_list args;
    va_start(args, flags);
    mode_t mode = open_mode(flags, args);
    va_end(args);
    inspect_path(path);
    return REAL(open)(path, flags, mode);
}
REGISTER(open);

#ifdef __APPLE__
static
#endif
    int OBSERVED(openat)(int dir, const char *path, int flags, ...) {
#ifndef __APPLE__
    int (*real_openat)(int, const char *, int, ...);
    LOOKUP(openat);
#endif
    va_list args;
    va_start(args, flags);
    mode_t mode = open_mode(flags, args);
    va_end(args);
    inspect_path(path);
    return REAL(openat)(dir, path, flags, mode);
}
REGISTER(openat);

#ifdef __APPLE__
static
#endif
    FILE *OBSERVED(fopen)(const char *path, const char *mode) {
#ifndef __APPLE__
    FILE *(*real_fopen)(const char *, const char *);
    LOOKUP(fopen);
#endif
    inspect_path(path);
    return REAL(fopen)(path, mode);
}
REGISTER(fopen);

#ifdef __APPLE__
static
#endif
    int OBSERVED(connect)(int fd, const struct sockaddr *addr, socklen_t len) {
#ifndef __APPLE__
    int (*real_connect)(int, const struct sockaddr *, socklen_t);
    LOOKUP(connect);
#endif
    if (addr && (addr->sa_family == AF_INET || addr->sa_family == AF_INET6)) {
        event('C');
    }
    return REAL(connect)(fd, addr, len);
}
REGISTER(connect);

#ifdef __APPLE__
static
#endif
    ssize_t OBSERVED(send)(int fd, const void *bytes, size_t count, int flags) {
#ifndef __APPLE__
    ssize_t (*real_send)(int, const void *, size_t, int);
    LOOKUP(send);
#endif
    int saved = errno;
    struct sockaddr_storage address;
    socklen_t length = sizeof(address);
    if (!getsockname(fd, (struct sockaddr *)&address, &length) && address.ss_family == AF_UNIX) {
        event('I');
    }
    errno = saved;
    return REAL(send)(fd, bytes, count, flags);
}
REGISTER(send);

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
    socklen_t length = sizeof(address);
    if (!getsockname(fd, (struct sockaddr *)&address, &length) && address.ss_family == AF_UNIX) {
        event('I');
    }
    errno = saved;
    return REAL(sendmsg)(fd, message, flags);
}
REGISTER(sendmsg);
