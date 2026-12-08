#ifndef __APPLE__
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "observation_support.h"
#ifdef __APPLE__
#include <libproc.h>
#include <sys/proc_info.h>
#else
#include <linux/capability.h>
#include <sys/prctl.h>
#endif

static int privilege_fault(const char *stage) {
    const char *fault = getenv("SILLY_PRIVILEGE_FAULT");
    if (fault && strcmp(fault, stage) == 0) {
        errno = EIO;
        return 1;
    }
    return 0;
}

static void privilege_event(char token) {
    if (getenv("SILLY_PRIVILEGE_OBSERVATIONS")) {
        silly_test_listener_event(token);
    }
}

static int second_event(char token) {
    const char *path = getenv("SILLY_LISTENER_OBSERVATIONS");
    if (!path) {
        abort();
    }
    const int saved_error = errno;
    const int fd = open(path, O_RDONLY);
    if (fd < 0) {
        abort();
    }
    int count = 0;
    char buffer[256];
    while (count <= 2) {
        const ssize_t length = read(fd, buffer, sizeof buffer);
        if (length < 0) {
            if (errno == EINTR) {
                continue;
            }
            abort();
        }
        if (length == 0) {
            break;
        }
        for (ssize_t index = 0; index < length; ++index) {
            if (buffer[index] == token) {
                ++count;
            }
        }
    }
    if (close(fd) != 0) {
        abort();
    }
    errno = saved_error;
    return count == 2;
}

static uid_t inconsistent_uid(uid_t uid) {
    if (uid == 0) {
        return 1;
    }
    return 0;
}

#ifdef __APPLE__

static int observed_proc_pidinfo(int pid, int flavor, uint64_t arg, void *buffer, int size) {
    if (flavor == PROC_PIDTBSDINFO) {
        privilege_event('I');
    }
    int result = proc_pidinfo(pid, flavor, arg, buffer, size);
    if (flavor == PROC_PIDTBSDINFO && result == sizeof(struct proc_bsdinfo) &&
        privilege_fault("verify") && second_event('I')) {
        struct proc_bsdinfo *identity = buffer;
        identity->pbi_svuid = inconsistent_uid(identity->pbi_uid);
    }
    return result;
}

REGISTER(proc_pidinfo);

static int observed_setuid(uid_t uid) {
    privilege_event('U');
    if (privilege_fault("uid")) {
        return -1;
    }
    return setuid(uid);
}

REGISTER(setuid);

static int observed_setgid(gid_t gid) {
    privilege_event('G');
    if (privilege_fault("gid")) {
        return -1;
    }
    return setgid(gid);
}

REGISTER(setgid);
#else
int getresuid(uid_t *real, uid_t *effective, uid_t *saved) {
    int (*real_getresuid)(uid_t *, uid_t *, uid_t *);
    LOOKUP(getresuid);
    privilege_event('I');
    int result = REAL(getresuid)(real, effective, saved);
    if (result == 0 && privilege_fault("verify") && second_event('I')) {
        *saved = inconsistent_uid(*real);
    }
    return result;
}

int getresgid(gid_t *real, gid_t *effective, gid_t *saved) {
    int (*real_getresgid)(gid_t *, gid_t *, gid_t *);
    LOOKUP(getresgid);
    privilege_event('J');
    return REAL(getresgid)(real, effective, saved);
}

int setresuid(uid_t real, uid_t effective, uid_t saved) {
    int (*real_setresuid)(uid_t, uid_t, uid_t);
    LOOKUP(setresuid);
    privilege_event('U');
    if (privilege_fault("uid")) {
        return -1;
    }
    return REAL(setresuid)(real, effective, saved);
}

int setresgid(gid_t real, gid_t effective, gid_t saved) {
    int (*real_setresgid)(gid_t, gid_t, gid_t);
    LOOKUP(setresgid);
    privilege_event('G');
    if (privilege_fault("gid")) {
        return -1;
    }
    return REAL(setresgid)(real, effective, saved);
}
#endif

#ifdef __APPLE__
static int observed_setgroups(int count, const gid_t *groups) {
#else
int setgroups(size_t count, const gid_t *groups) {
    int (*real_setgroups)(size_t, const gid_t *);
    LOOKUP(setgroups);
#endif
    privilege_event('S');
    if (privilege_fault("groups")) {
        return -1;
    }
    return REAL(setgroups)(count, groups);
}
REGISTER(setgroups);

#ifdef __APPLE__
static
#endif
    int OBSERVED(getgroups)(int count, gid_t *groups) {
#ifndef __APPLE__
    int (*real_getgroups)(int, gid_t *);
    LOOKUP(getgroups);
#endif
    privilege_event('Q');
    return REAL(getgroups)(count, groups);
}

REGISTER(getgroups);

#ifndef __APPLE__

int prctl(int option, ...) {
    int (*real_prctl)(int, ...);
    LOOKUP(prctl);
    va_list args;
    va_start(args, option);
    unsigned long a = va_arg(args, unsigned long);
    unsigned long b = va_arg(args, unsigned long);
    unsigned long c = va_arg(args, unsigned long);
    unsigned long d = va_arg(args, unsigned long);
    va_end(args);
    switch (option) {
    case PR_CAP_AMBIENT:
        if (a == PR_CAP_AMBIENT_IS_SET) {
            privilege_event('A');
        } else {
            privilege_event('C');
        }
        break;
    case PR_GET_NO_NEW_PRIVS:
        privilege_event('N');
        break;
    case PR_SET_NO_NEW_PRIVS:
        privilege_event('P');
        break;
    case PR_GET_KEEPCAPS:
        privilege_event('K');
        break;
    case PR_SET_KEEPCAPS:
        privilege_event('M');
        break;
    default:
        break;
    }
    return REAL(prctl)(option, a, b, c, d);
}
#endif

#if defined(__linux__) && defined(__GLIBC__)

int capget(struct __user_cap_header_struct *header, struct __user_cap_data_struct *data) {
    int (*real_capget)(struct __user_cap_header_struct *, struct __user_cap_data_struct *);
    LOOKUP(capget);
    privilege_event('H');
    int result = REAL(capget)(header, data);
    if (result == 0 && privilege_fault("capverify") && second_event('H')) {
        data[0].effective ^= 1U << CAP_NET_BIND_SERVICE;
    }
    return result;
}

int capset(struct __user_cap_header_struct *header, const struct __user_cap_data_struct *data) {
    int (*real_capset)(struct __user_cap_header_struct *, const struct __user_cap_data_struct *);
    LOOKUP(capset);
    privilege_event('T');
    if (privilege_fault("capset")) {
        return -1;
    }
    return REAL(capset)(header, data);
}
#endif

#ifdef __APPLE__
static
#endif
    int OBSERVED(pthread_create)(pthread_t *thread, const pthread_attr_t *attributes,
        void *(*entry)(void *), void *argument) {
#ifndef __APPLE__
    int (*real_pthread_create)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
    LOOKUP(pthread_create);
#endif
    privilege_event('W');
    return REAL(pthread_create)(thread, attributes, entry, argument);
}

REGISTER(pthread_create);
