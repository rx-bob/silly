#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <grp.h>
#include <stdint.h>
#include <unistd.h>
#ifdef __linux__
#include <dirent.h>
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#elif defined(__APPLE__)
#include <libproc.h>
#include <mach/mach.h>
#include <sys/proc_info.h>
#endif

typedef struct {
    uint64_t *data;
    int64_t len;
} PrivilegeValues;

_Static_assert(sizeof(uid_t) <= sizeof(uint64_t), "UID fits the credential ABI");
_Static_assert(sizeof(gid_t) <= sizeof(uint64_t), "GID fits the credential ABI");

enum {
    PRIVILEGE_ID_FIELDS = 6,
    PRIVILEGE_CAP_FIELDS = 6,
    PRIVILEGE_CAP_BITS = 64,
};

int64_t silly_privilege_ids(PrivilegeValues out) {
    if (out.len != PRIVILEGE_ID_FIELDS) {
        return EINVAL;
    }
#ifdef __linux__
    uid_t ruid;
    uid_t euid;
    uid_t suid;
    gid_t rgid;
    gid_t egid;
    gid_t sgid;
    if (getresuid(&ruid, &euid, &suid) != 0 || getresgid(&rgid, &egid, &sgid) != 0) {
        return errno;
    }
    out.data[0] = ruid;
    out.data[1] = euid;
    out.data[2] = suid;
    out.data[3] = rgid;
    out.data[4] = egid;
    out.data[5] = sgid;
#elif defined(__APPLE__)
    struct proc_bsdinfo info;
    if (proc_pidinfo(getpid(), PROC_PIDTBSDINFO, 0, &info, sizeof info) != sizeof info) {
        if (errno != 0) {
            return errno;
        }
        return EIO;
    }
    out.data[0] = info.pbi_ruid;
    out.data[1] = info.pbi_uid;
    out.data[2] = info.pbi_svuid;
    out.data[3] = info.pbi_rgid;
    out.data[4] = info.pbi_gid;
    out.data[5] = info.pbi_svgid;
#else
    return ENOTSUP;
#endif
    return 0;
}

int64_t silly_privilege_exclusive(void) {
#ifdef __linux__
    DIR *tasks = opendir("/proc/self/task");
    if (!tasks) {
        return errno;
    }
    int count = 0;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(tasks)) != NULL) {
        if (entry->d_name[0] != '.') {
            ++count;
            if (count > 1) {
                break;
            }
        }
    }
    int error = errno;
    if (closedir(tasks) != 0 && error == 0) {
        error = errno;
    }
    if (error != 0) {
        return error;
    }
    if (count != 1) {
        return EBUSY;
    }
    return 0;
#elif defined(__APPLE__)
    thread_act_array_t threads;
    mach_msg_type_number_t count;
    if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS) {
        return EIO;
    }
    int error = 0;
    if (count != 1) {
        error = EBUSY;
    }
    for (mach_msg_type_number_t i = 0; i < count; ++i) {
        if (mach_port_deallocate(mach_task_self(), threads[i]) != KERN_SUCCESS) {
            error = EIO;
        }
    }
    if (vm_deallocate(mach_task_self(), (vm_address_t)threads, count * sizeof(*threads)) !=
        KERN_SUCCESS) {
        error = EIO;
    }
    return error;
#else
    return ENOTSUP;
#endif
}

int64_t silly_privilege_clear_groups(void) {
    if (setgroups(0, NULL) != 0) {
        return errno;
    }
    return 0;
}

int64_t silly_privilege_gid(uint64_t id) {
    gid_t target = (gid_t)id;
    if ((uint64_t)target != id || target == (gid_t)-1) {
        return EINVAL;
    }
#ifdef __linux__
    const int result = setresgid(target, target, target);
#else
    const int result = setgid(target);
#endif
    if (result != 0) {
        return errno;
    }
    return 0;
}

int64_t silly_privilege_uid(uint64_t id) {
    uid_t target = (uid_t)id;
    if ((uint64_t)target != id || target == (uid_t)-1 || target == 0) {
        return EINVAL;
    }
#ifdef __linux__
    const int result = setresuid(target, target, target);
#else
    const int result = setuid(target);
#endif
    if (result != 0) {
        return errno;
    }
    return 0;
}

int64_t silly_privilege_primary_group_only(uint64_t id) {
    gid_t target = (gid_t)id;
    int count = getgroups(0, NULL);
    if (count < 0) {
        return errno;
    }
    if (count == 0) {
        return 0;
    }
    if (count != 1) {
        return EACCES;
    }
    gid_t group;
    int found = getgroups(1, &group);
    if (found < 0) {
        return errno;
    }
    if (found != 1) {
        return EIO;
    }
    if (group != target) {
        return EACCES;
    }
    return 0;
}

#ifdef __linux__
#ifdef __GLIBC__
extern int capget(struct __user_cap_header_struct *header, struct __user_cap_data_struct *data);
extern int capset(
    struct __user_cap_header_struct *header, const struct __user_cap_data_struct *data);
#endif

static int read_caps(struct __user_cap_data_struct data[2]) {
    struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
#ifdef __GLIBC__
    const int result = capget(&header, data);
#else
    const long result = syscall(SYS_capget, &header, data);
#endif
    if (result != 0) {
        return errno;
    }
    return 0;
}

int64_t silly_privilege_capabilities(PrivilegeValues out) {
    if (out.len != PRIVILEGE_CAP_FIELDS) {
        return EINVAL;
    }
    struct __user_cap_data_struct data[2];
    int error = read_caps(data);
    if (error) {
        return error;
    }
    out.data[0] = ((uint64_t)data[1].effective << 32) | data[0].effective;
    out.data[1] = ((uint64_t)data[1].permitted << 32) | data[0].permitted;
    out.data[2] = ((uint64_t)data[1].inheritable << 32) | data[0].inheritable;
    int ambient = 0;
    for (int cap = 0; cap < PRIVILEGE_CAP_BITS; ++cap) {
        int result = prctl(
            PR_CAP_AMBIENT, (unsigned long)PR_CAP_AMBIENT_IS_SET, (unsigned long)cap, 0UL, 0UL);
        if (result < 0) {
            if (errno == EINVAL && cap > CAP_NET_BIND_SERVICE) {
                break;
            }
            return errno;
        }
        ambient |= result;
    }
    out.data[3] = (uint64_t)ambient;
    int nnp = prctl(PR_GET_NO_NEW_PRIVS, 0UL, 0UL, 0UL, 0UL);
    if (nnp < 0) {
        return errno;
    }
    out.data[4] = (uint64_t)nnp;
    int keep = prctl(PR_GET_KEEPCAPS, 0UL, 0UL, 0UL, 0UL);
    if (keep < 0) {
        return errno;
    }
    out.data[5] = (uint64_t)keep;
    return 0;
}

int64_t silly_privilege_cap_prepare(int32_t retain) {
    if (prctl(PR_CAP_AMBIENT, (unsigned long)PR_CAP_AMBIENT_CLEAR_ALL, 0UL, 0UL, 0UL) != 0) {
        return errno;
    }
    if (retain && prctl(PR_SET_KEEPCAPS, 1UL, 0UL, 0UL, 0UL) != 0) {
        return errno;
    }
    return 0;
}

int64_t silly_privilege_cap_reduce(int32_t retain) {
    struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
    struct __user_cap_data_struct data[2] = { 0 };
    if (retain) {
        data[0].effective = 1U << CAP_NET_BIND_SERVICE;
        data[0].permitted = data[0].effective;
    }
    if (prctl(PR_SET_KEEPCAPS, 0UL, 0UL, 0UL, 0UL) != 0) {
        return errno;
    }
#ifdef __GLIBC__
    if (capset(&header, data) != 0) {
#else
    if (syscall(SYS_capset, &header, data) != 0) {
#endif
        return errno;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) != 0) {
        return errno;
    }
    return 0;
}
#else
int64_t silly_privilege_capabilities(PrivilegeValues out) {
    (void)out;
    return ENOTSUP;
}

int64_t silly_privilege_cap_prepare(int32_t retain) {
    if (retain) {
        return ENOTSUP;
    }
    return 0;
}

int64_t silly_privilege_cap_reduce(int32_t retain) {
    if (retain) {
        return ENOTSUP;
    }
    return 0;
}
#endif

int32_t silly_privilege_capabilities_supported(void) {
#ifdef __linux__
    return 1;
#else
    return 0;
#endif
}
