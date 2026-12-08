#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#ifndef __APPLE__
#include <dlfcn.h>
#endif

static void event(char byte) {
    int saved_error = errno;
    const char *path = getenv("SILLY_LISTENER_OBSERVATIONS");
    if (path) {
        int fd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0600);
        if (fd < 0) {
            abort();
        }
        ssize_t written = write(fd, &byte, 1);
        if (close(fd) || written != 1) {
            abort();
        }
    }
    errno = saved_error;
}

static void observe_bind(int fd, const struct sockaddr *addr) {
    if (addr->sa_family == AF_UNIX) {
        int status = fcntl(fd, F_GETFL);
        int flags = fcntl(fd, F_GETFD);
        if (status < 0 || flags < 0 || !((unsigned int)status & O_NONBLOCK) ||
            !((unsigned int)flags & FD_CLOEXEC)) {
            abort();
        }
    }
    event('b');
}

#ifdef __APPLE__
static int observed_resolve(
    const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    event('r');
    return getaddrinfo(node, service, hints, res);
}

static int observed_bind(int fd, const struct sockaddr *addr, socklen_t len) {
    observe_bind(fd, addr);
    return bind(fd, addr, len);
}

#define INTERPOSE(replacement, original)                                                           \
    __attribute__((used, section("__DATA,__interpose"))) static const struct {                     \
        const void *replacement_ptr;                                                               \
        const void *original_ptr;                                                                  \
    } interpose_##original = { (const void *)(replacement), (const void *)(original) }
INTERPOSE(observed_resolve, getaddrinfo);
INTERPOSE(observed_bind, bind);
#else
int getaddrinfo(
    const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    int (*real)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
    void *symbol = dlsym(RTLD_NEXT, "getaddrinfo");
    _Static_assert(sizeof real == sizeof symbol, "Function pointer ABI");
    if (!symbol) {
        abort();
    }
    memcpy(&real, &symbol, sizeof real);
    event('r');
    return real(node, service, hints, res);
}

int bind(int fd, const struct sockaddr *addr, socklen_t len) {
    int (*real)(int, const struct sockaddr *, socklen_t);
    void *symbol = dlsym(RTLD_NEXT, "bind");
    _Static_assert(sizeof real == sizeof symbol, "Function pointer ABI");
    if (!symbol) {
        abort();
    }
    memcpy(&real, &symbol, sizeof real);
    observe_bind(fd, addr);
    return real(fd, addr, len);
}
#endif

// Account operations and only the configured Unix fixture basename.
static void path_event(const char *path, char key) {
    if (strcmp(path, "http.sock") == 0) {
        event(key);
    }
}

#ifdef __APPLE__
#define OBSERVED(name) observed_##name
#define REAL(name, type) name
#define REGISTER(name) INTERPOSE(observed_##name, name)
#else
#define OBSERVED(name) name
#define REAL(name, type) real_##name
#define REGISTER(name)
#define LOOKUP(name)                                                                               \
    void *symbol = dlsym(RTLD_NEXT, #name);                                                        \
    _Static_assert(sizeof real_##name == sizeof symbol, "Function pointer ABI");                   \
    if (!symbol) {                                                                                 \
        abort();                                                                                   \
    }                                                                                              \
    memcpy(&real_##name, &symbol, sizeof symbol)
#endif

#ifdef __APPLE__
static
#endif
    int OBSERVED(getpwnam_r)(
        const char *name, struct passwd *entry, char *buf, size_t size, struct passwd **result) {
#ifndef __APPLE__
    int (*real_getpwnam_r)(const char *, struct passwd *, char *, size_t, struct passwd **);
    LOOKUP(getpwnam_r);
#endif
    event('u');
    return REAL(getpwnam_r, unused)(name, entry, buf, size, result);
}

REGISTER(getpwnam_r);

#ifdef __APPLE__
static
#endif
    int OBSERVED(getgrnam_r)(
        const char *name, struct group *entry, char *buf, size_t size, struct group **result) {
#ifndef __APPLE__
    int (*real_getgrnam_r)(const char *, struct group *, char *, size_t, struct group **);
    LOOKUP(getgrnam_r);
#endif
    event('g');
    return REAL(getgrnam_r, unused)(name, entry, buf, size, result);
}

REGISTER(getgrnam_r);

#ifdef __APPLE__
static
#endif
    int OBSERVED(fstatat)(int fd, const char *name, struct stat *status, int flags) {
#ifndef __APPLE__
    int (*real_fstatat)(int, const char *, struct stat *, int);
    LOOKUP(fstatat);
#endif
    path_event(name, 'i');
    return REAL(fstatat, unused)(fd, name, status, flags);
}

REGISTER(fstatat);

#ifdef __APPLE__
static
#endif
    int OBSERVED(fchownat)(int fd, const char *name, uid_t uid, gid_t gid, int flags) {
#ifndef __APPLE__
    int (*real_fchownat)(int, const char *, uid_t, gid_t, int);
    LOOKUP(fchownat);
#endif
    path_event(name, 'o');
    return REAL(fchownat, unused)(fd, name, uid, gid, flags);
}

REGISTER(fchownat);

#ifdef __APPLE__
static
#endif
    int OBSERVED(fchmodat)(int fd, const char *name, mode_t mode, int flags) {
#ifndef __APPLE__
    int (*real_fchmodat)(int, const char *, mode_t, int);
    LOOKUP(fchmodat);
#endif
    path_event(name, 'm');
    return REAL(fchmodat, unused)(fd, name, mode, flags);
}

REGISTER(fchmodat);

#ifdef __APPLE__
static
#endif
    int OBSERVED(unlinkat)(int fd, const char *name, int flags) {
#ifndef __APPLE__
    int (*real_unlinkat)(int, const char *, int);
    LOOKUP(unlinkat);
#endif
    path_event(name, 'd');
    return REAL(unlinkat, unused)(fd, name, flags);
}

REGISTER(unlinkat);
