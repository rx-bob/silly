#ifndef __APPLE__
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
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

#ifdef __APPLE__

static int observed_proc_pidinfo(int pid, int flavor, uint64_t arg, void *buffer, int size) {
    if (flavor == PROC_PIDTBSDINFO) {
        privilege_event('I');
    }
    int result = proc_pidinfo(pid, flavor, arg, buffer, size);
    static int identity_reads;
    if (flavor == PROC_PIDTBSDINFO && result == sizeof(struct proc_bsdinfo) &&
        privilege_fault("verify") && ++identity_reads == 2) {
        struct proc_bsdinfo *identity = buffer;
        identity->pbi_svuid = identity->pbi_uid == 0 ? 1 : 0;
    }
    return result;
}

REGISTER(proc_pidinfo);

static int observed_setuid(uid_t uid) {
    privilege_event('U');
    return privilege_fault("uid") ? -1 : setuid(uid);
}

REGISTER(setuid);

static int observed_setgid(gid_t gid) {
    privilege_event('G');
    return privilege_fault("gid") ? -1 : setgid(gid);
}

REGISTER(setgid);
#else
int getresuid(uid_t *real, uid_t *effective, uid_t *saved) {
    int (*real_getresuid)(uid_t *, uid_t *, uid_t *);
    LOOKUP(getresuid);
    privilege_event('I');
    int result = REAL(getresuid)(real, effective, saved);
    static int identity_reads;
    if (result == 0 && privilege_fault("verify") && ++identity_reads == 2) {
        *saved = *real == 0 ? 1 : 0;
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
    return privilege_fault("uid") ? -1 : REAL(setresuid)(real, effective, saved);
}

int setresgid(gid_t real, gid_t effective, gid_t saved) {
    int (*real_setresgid)(gid_t, gid_t, gid_t);
    LOOKUP(setresgid);
    privilege_event('G');
    return privilege_fault("gid") ? -1 : REAL(setresgid)(real, effective, saved);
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
    return privilege_fault("groups") ? -1 : REAL(setgroups)(count, groups);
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
        privilege_event(a == PR_CAP_AMBIENT_IS_SET ? 'A' : 'C');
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
    static int reads;
    if (result == 0 && privilege_fault("capverify") && ++reads == 2) {
        data[0].effective ^= 1U << CAP_NET_BIND_SERVICE;
    }
    return result;
}

int capset(struct __user_cap_header_struct *header, const struct __user_cap_data_struct *data) {
    int (*real_capset)(struct __user_cap_header_struct *, const struct __user_cap_data_struct *);
    LOOKUP(capset);
    privilege_event('T');
    return privilege_fault("capset") ? -1 : REAL(capset)(header, data);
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
