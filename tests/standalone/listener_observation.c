/* Test-only process interposition: count actual libc calls, not HTTP requests. */
#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <netdb.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
#ifndef __APPLE__
#include <dlfcn.h>
#endif

static void event(char byte) {
    const char *path = getenv("SILLY_LISTENER_OBSERVATIONS");
    if (!path) {
        return;
    }
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (fd >= 0) {
        (void)write(fd, &byte, 1);
        (void)close(fd);
    }
}

#ifdef __APPLE__
static int observed_resolve(
    const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    event('r');
    return getaddrinfo(node, service, hints, res);
}

static int observed_bind(int fd, const struct sockaddr *addr, socklen_t len) {
    event('b');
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
    int (*real)(const char *, const char *, const struct addrinfo *, struct addrinfo **) =
        dlsym(RTLD_NEXT, "getaddrinfo");
    event('r');
    return real(node, service, hints, res);
}

int bind(int fd, const struct sockaddr *addr, socklen_t len) {
    int (*real)(int, const struct sockaddr *, socklen_t) = dlsym(RTLD_NEXT, "bind");
    event('b');
    return real(fd, addr, len);
}
#endif
