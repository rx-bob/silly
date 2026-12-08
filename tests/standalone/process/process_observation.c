#ifndef __APPLE__
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <unistd.h>
#include "../privilege/observation_support.h"

// Process lifecycle boundary observer. Enabled only by the dedicated fixture.
static void process_event(char byte) {
    const char *path = getenv("SILLY_PROCESS_OBSERVATIONS");
    if (!path) {
        return;
    }
    const int saved = errno;
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (fd < 0 || write(fd, &byte, 1) != 1 || close(fd) != 0) {
        abort();
    }
    errno = saved;
}

#ifdef __APPLE__
static
#endif
    int OBSERVED(flock)(int fd, int operation) {
#ifndef __APPLE__
    int (*real_flock)(int, int);
    LOOKUP(flock);
#endif
    process_event('L');
    return REAL(flock)(fd, operation);
}

REGISTER(flock);

#ifdef __APPLE__
static
#endif
    int OBSERVED(sigaction)(int number, const struct sigaction *action, struct sigaction *prior) {
#ifndef __APPLE__
    int (*real_sigaction)(int, const struct sigaction *, struct sigaction *);
    LOOKUP(sigaction);
#endif
    if (number == SIGABRT || number == SIGBUS || number == SIGFPE || number == SIGILL ||
        number == SIGSEGV) {
        process_event('D');
    }
    if (number == SIGFPE && action && ((unsigned int)action->sa_flags & (unsigned int)SA_SIGINFO) &&
        getenv("SILLY_TEST_FAIL_FATAL_INSTALL")) {
        errno = EIO;
        return -1;
    }
    return REAL(sigaction)(number, action, prior);
}

REGISTER(sigaction);

#ifdef __APPLE__
static
#endif
    pid_t OBSERVED(fork)(void) {
#ifndef __APPLE__
    pid_t (*real_fork)(void);
    LOOKUP(fork);
#endif
    process_event('F');
    return REAL(fork)();
}

REGISTER(fork);

#ifdef __APPLE__
static
#endif
    int OBSERVED(execv)(const char *path, char *const argv[]) {
#ifndef __APPLE__
    int (*real_execv)(const char *, char *const[]);
    LOOKUP(execv);
#endif
    process_event('E');
    return REAL(execv)(path, argv);
}

REGISTER(execv);

#ifdef __APPLE__
static
#endif
    int OBSERVED(socketpair)(int family, int type, int protocol, int sockets[2]) {
#ifndef __APPLE__
    int (*real_socketpair)(int, int, int, int[2]);
    LOOKUP(socketpair);
#endif
    process_event('C');
    return REAL(socketpair)(family, type, protocol, sockets);
}

REGISTER(socketpair);

#ifdef __APPLE__
static
#endif
    ssize_t OBSERVED(send)(int fd, const void *bytes, size_t count, int flags) {
#ifndef __APPLE__
    ssize_t (*real_send)(int, const void *, size_t, int);
    LOOKUP(send);
#endif
    if (getenv("SILLY_PROCESS_OBSERVATIONS")) {
        int saved = errno;
        struct sockaddr_storage address;
        socklen_t length = sizeof(address);
        if (getsockname(fd, (struct sockaddr *)&address, &length) == 0 &&
            address.ss_family == AF_UNIX) {
            process_event('W');
        }
        errno = saved;
    }
    return REAL(send)(fd, bytes, count, flags);
}

REGISTER(send);

#ifdef __APPLE__
static
#endif
    FILE *OBSERVED(fopen)(const char *path, const char *mode) {
#ifndef __APPLE__
    FILE *(*real_fopen)(const char *, const char *);
    LOOKUP(fopen);
#endif
    const char *config = getenv("SILLY_PROCESS_CONFIG");
    if (config && strcmp(path, config) == 0) {
        process_event('G');
    }
    return REAL(fopen)(path, mode);
}

REGISTER(fopen);
