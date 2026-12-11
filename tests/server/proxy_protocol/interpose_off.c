#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>

static int forbid_enabled(void) {
    const char *v = getenv("SILLY_INTERPOSE_FORBID");
    return v && v[0] == '1';
}

#ifdef __APPLE__
static int interpose_getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
    if (forbid_enabled()) {
        fprintf(stderr, "perf_gate violation: getpeername called when proxy-protocol is OFF\n");
        abort();
    }
    return getpeername(fd, addr, len);
}

__attribute__((used)) static struct {
    const void *replacement;
    const void *replacee;
} interpose_entry_getpeername __attribute__((section("__DATA,__interpose"))) = {
    (const void *)interpose_getpeername,
    (const void *)getpeername,
};
#else
int getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
    if (forbid_enabled()) {
        fprintf(stderr, "perf_gate violation: getpeername called when proxy-protocol is OFF\n");
        abort();
    }
    int (*real_fn)(int, struct sockaddr *, socklen_t *) = dlsym(RTLD_NEXT, "getpeername");
    return real_fn(fd, addr, len);
}
#endif
