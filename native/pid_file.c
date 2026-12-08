#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    const unsigned char *data;
    int64_t len;
} PidBytes;

typedef struct {
    unsigned char *data;
    int64_t len;
} PidBuffer;

typedef struct {
    uint64_t *data;
    int64_t len;
} PidValues;

static int name_copy(PidBytes name, char output[4096]) {
    if (!name.data || name.len <= 0 || name.len >= 4096 || memchr(name.data, 0, (size_t)name.len)) {
        return EINVAL;
    }
    memcpy(output, name.data, (size_t)name.len);
    output[name.len] = 0;
    return 0;
}

int64_t silly_pid_parent(PidBytes path) {
    char name[4096];
    int error = name_copy(path, name);
    if (error) {
        return -error;
    }
    int fd = open(name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    return fd;
}

int64_t silly_pid_open(int32_t dir, PidBytes path, int32_t create) {
    char name[4096];
    int error = name_copy(path, name);
    if (error) {
        return -error;
    }
    int flags = O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC;
    if (create) {
        flags = O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW;
    }
    int fd = openat(dir, name, flags, 0644);
    if (fd < 0) {
        return -errno;
    }
    return fd;
}

int64_t silly_pid_stage_collision(int64_t error) {
    return error == -EEXIST;
}

int64_t silly_pid_lock(int32_t fd) {
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        return errno;
    }
    return 0;
}

static void stat_values(const struct stat *st, PidValues result) {
    result.data[0] = (uint64_t)st->st_dev;
    result.data[1] = (uint64_t)st->st_ino;
    result.data[2] = (uint64_t)st->st_uid;
    result.data[3] = (uint64_t)st->st_nlink;
    result.data[4] = S_ISREG(st->st_mode);
}

int64_t silly_pid_stat(int32_t fd, PidValues result) {
    struct stat st;
    if (!result.data || result.len != 5) {
        return EINVAL;
    }
    if (fstat(fd, &st) != 0) {
        return errno;
    }
    stat_values(&st, result);
    return 0;
}

int64_t silly_pid_path_stat(int32_t dir, PidBytes path, PidValues result) {
    char name[4096];
    struct stat st;
    int error = name_copy(path, name);
    if (error || !result.data || result.len != 5) {
        return EINVAL;
    }
    if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) {
            return -1;
        }
        return errno;
    }
    stat_values(&st, result);
    return 0;
}

int64_t silly_pid_current(void) {
    return getpid();
}

int64_t silly_pid_uid(void) {
    return geteuid();
}

int64_t silly_pid_write(int32_t fd, PidBytes bytes) {
    if (!bytes.data || bytes.len <= 0 || bytes.len > 11) {
        return EINVAL;
    }
    ssize_t n;
    do {
        n = write(fd, bytes.data, (size_t)bytes.len);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        return errno;
    }
    if (n != bytes.len) {
        return EIO;
    }
    return 0;
}

int64_t silly_pid_read(int32_t fd, PidBuffer bytes) {
    if (!bytes.data || bytes.len <= 0 || bytes.len > 12) {
        return -EINVAL;
    }
    ssize_t n;
    do {
        n = pread(fd, bytes.data, (size_t)bytes.len, 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        return -errno;
    }
    return n;
}

int64_t silly_pid_dead(int64_t id) {
    if (id <= 0 || id > INT_MAX || (int64_t)(pid_t)id != id) {
        return 0;
    }
    return kill((pid_t)id, 0) < 0 && errno == ESRCH;
}

int64_t silly_pid_publish(int32_t dir, PidBytes from, PidBytes to, int32_t replace) {
    char stage[4096];
    char name[4096];
    if (name_copy(from, stage) || name_copy(to, name)) {
        return EINVAL;
    }
    if (replace) {
        if (renameat(dir, stage, dir, name) != 0) {
            return errno;
        }
        return 0;
    }
#if defined(__APPLE__)
    if (renameatx_np(dir, stage, dir, name, RENAME_EXCL) == 0) {
        return 0;
    }
    if (errno == EEXIST) {
        return -1;
    }
    return errno;
#elif defined(__linux__)
    if (renameat2(dir, stage, dir, name, RENAME_NOREPLACE) == 0) {
        return 0;
    }
    if (errno == EEXIST) {
        return -1;
    }
    return errno;
#else
    return ENOTSUP;
#endif
}

int64_t silly_pid_unlink(int32_t dir, PidBytes path) {
    char name[4096];
    int error = name_copy(path, name);
    if (error) {
        return error;
    }
    if (unlinkat(dir, name, 0) != 0) {
        return errno;
    }
    return 0;
}

int64_t silly_pid_close(int32_t fd) {
    if (close(fd) != 0) {
        return errno;
    }
    return 0;
}
