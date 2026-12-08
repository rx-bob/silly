#ifndef __APPLE__
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <dlfcn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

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

static void path_event(const char *path, char key) {
    if (strcmp(path, "http.sock") == 0) {
        event(key);
    }
}

#ifdef __APPLE__
#define OBSERVED(name) observed_##name
#define REAL(name) name
#define REGISTER(name) INTERPOSE(observed_##name, name)
#else
#define OBSERVED(name) name
#define REAL(name) real_##name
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
    return REAL(getpwnam_r)(name, entry, buf, size, result);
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
    return REAL(getgrnam_r)(name, entry, buf, size, result);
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
    return REAL(fstatat)(fd, name, status, flags);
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
    return REAL(fchownat)(fd, name, uid, gid, flags);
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
    return REAL(fchmodat)(fd, name, mode, flags);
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
    return REAL(unlinkat)(fd, name, flags);
}

REGISTER(unlinkat);

static int policy_call(const void *caller, const char *symbol) {
    if (!getenv("SILLY_DESCRIPTOR_EVENTS_FD")) {
        return 0;
    }
    Dl_info info;
    if (!dladdr(caller, &info)) {
        return 0;
    }
    if (info.dli_sname && strcmp(info.dli_sname, symbol) == 0) {
        return 1;
    }
    const char *ranges = getenv("SILLY_DESCRIPTOR_RANGES");
    const char *binary = getenv("SILLY_DESCRIPTOR_BINARY");
    if (!ranges || !binary || !info.dli_fname || strcmp(info.dli_fname, binary) != 0) {
        return 0;
    }
    const uintptr_t offset = (uintptr_t)caller - (uintptr_t)info.dli_fbase;
    const char *entry = strstr(ranges, symbol);
    if (!entry) {
        return 0;
    }
    const char *first = entry + strlen(symbol) + 1;
    char *separator;
    errno = 0;
    const unsigned long long start = strtoull(first, &separator, 16);
    if (errno || separator == first || *separator != ':') {
        abort();
    }
    const char *second = separator + 1;
    const unsigned long long end = strtoull(second, &separator, 16);
    if (errno || separator == second || (*separator != ' ' && *separator != '\0')) {
        abort();
    }
    return offset >= start && offset < end;
}

static void descriptor_event(char kind, int result, uint64_t soft, uint64_t hard) {
    const int saved = errno;
    const char *output = getenv("SILLY_DESCRIPTOR_EVENTS_FD");
    if (output) {
        char line[128];
        const int length = snprintf(line, sizeof line, "%c %d %llu %llu\n", kind, result,
            (unsigned long long)soft, (unsigned long long)hard);
        char *end;
        errno = 0;
        const long fd = strtol(output, &end, 10);
        if (errno || end == output || *end != '\0' || fd < 0 || fd > INT_MAX || length <= 0 ||
            (size_t)length >= sizeof line || write((int)fd, line, (size_t)length) != length) {
            abort();
        }
    }
    errno = saved;
}

static int descriptor_fault(const char *stage) {
    const char *fault = getenv("SILLY_DESCRIPTOR_FAULT");
    return fault && strcmp(fault, stage) == 0;
}

#ifdef __GLIBC__
typedef __rlimit_resource_t DescriptorResource;
#else
typedef int DescriptorResource;
#endif

#ifdef __APPLE__
static
#endif
    int OBSERVED(getrlimit)(DescriptorResource resource, struct rlimit *limits) {
#ifndef __APPLE__
    int (*real_getrlimit)(DescriptorResource, struct rlimit *);
    LOOKUP(getrlimit);
#endif
    int result = REAL(getrlimit)(resource, limits);
    int saved_error = errno;
    if (resource == RLIMIT_NOFILE &&
        policy_call(__builtin_return_address(0), "silly_descriptor_get")) {
        if (descriptor_fault("query") ||
            (descriptor_fault("verify") && result == 0 && limits->rlim_cur >= 32)) {
            saved_error = EIO;
            result = -1;
        }
        uint64_t soft = 0;
        uint64_t hard = 0;
        if (result == 0) {
            soft = (uint64_t)limits->rlim_cur;
            hard = (uint64_t)limits->rlim_max;
        }
        descriptor_event('g', result, soft, hard);
    }
    errno = saved_error;
    return result;
}

REGISTER(getrlimit);

#ifdef __APPLE__
static
#endif
    int OBSERVED(setrlimit)(DescriptorResource resource, const struct rlimit *limits) {
#ifndef __APPLE__
    int (*real_setrlimit)(DescriptorResource, const struct rlimit *);
    LOOKUP(setrlimit);
#endif
    const int policy = resource == RLIMIT_NOFILE &&
                       policy_call(__builtin_return_address(0), "silly_descriptor_set");
    int result;
    if (policy && descriptor_fault("raise")) {
        errno = EPERM;
        result = -1;
    } else if (policy && descriptor_fault("insufficient")) {
        result = 0;
    } else {
        result = REAL(setrlimit)(resource, limits);
    }
    const int saved_error = errno;
    if (policy) {
        descriptor_event('s', result, (uint64_t)limits->rlim_cur, (uint64_t)limits->rlim_max);
    }
    errno = saved_error;
    return result;
}

REGISTER(setrlimit);

#ifdef __APPLE__
static
#endif
    int OBSERVED(fcntl)(int fd, int command, ...) {
#ifndef __APPLE__
    int (*real_fcntl)(int, int, ...);
    LOOKUP(fcntl);
#endif
    if (command == F_GETFD || command == F_GETFL) {
        int result = REAL(fcntl)(fd, command);
        int saved_error = errno;
        if (command == F_GETFD &&
            policy_call(__builtin_return_address(0), "silly_descriptor_slot")) {
            if (descriptor_fault("inventory")) {
                saved_error = EIO;
                result = -1;
            }
            descriptor_event('p', result, (uint64_t)fd, 0);
        }
        errno = saved_error;
        return result;
    }
    va_list args;
    va_start(args, command);
    int result;
    switch (command) {
    case F_SETFD:
    case F_SETFL:
    case F_DUPFD:
#ifdef F_DUPFD_CLOEXEC
    case F_DUPFD_CLOEXEC:
#endif
#ifdef F_SETNOSIGPIPE
    case F_SETNOSIGPIPE:
#endif
        result = REAL(fcntl)(fd, command, va_arg(args, int));
        break;
    case F_GETOWN:
#ifdef F_GETNOSIGPIPE
    case F_GETNOSIGPIPE:
#endif
        result = REAL(fcntl)(fd, command);
        break;
    default:
        result = REAL(fcntl)(fd, command, va_arg(args, void *));
        break;
    }
    va_end(args);
    return result;
}

REGISTER(fcntl);
