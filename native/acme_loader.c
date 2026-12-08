#ifdef __linux__
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

typedef struct {
    const unsigned char *data;
    int64_t len;
} AcmeBytes;

typedef struct {
    int32_t *data;
    int64_t len;
} AcmeFds;

static int loader_text(AcmeBytes text, char *out, size_t cap) {
    if (text.len < 0 || (uint64_t)text.len >= cap ||
        (text.len && memchr(text.data, 0, (size_t)text.len))) {
        return EINVAL;
    }
    if (text.len) {
        memcpy(out, text.data, (size_t)text.len);
    }
    out[text.len] = 0;
    return 0;
}

int64_t silly_acme_executable(AcmeBytes path) {
    char name[PATH_MAX];
    struct stat st;
    return !loader_text(path, name, sizeof(name)) && stat(name, &st) == 0 && S_ISREG(st.st_mode) &&
           access(name, X_OK) == 0;
}

int64_t silly_acme_loader_environment(AcmeBytes url, AcmeBytes trust) {
    char directory[4097], ca[PATH_MAX];
    if (loader_text(url, directory, sizeof(directory)) || loader_text(trust, ca, sizeof(ca))) {
        return EINVAL;
    }
    umask(0077);
    if (setenv("SILLY_ACME_DIRECTORY_URL", directory, 1) ||
        setenv("SILLY_ACME_DIRECTORY_CA_FILE", ca, 1) || unsetenv("LEGO_CA_SERVER_NAME") ||
        unsetenv("LEGO_CA_SYSTEM_CERT_POOL")) {
        return errno;
    }
    if (ca[0] ? setenv("LEGO_CA_CERTIFICATES", ca, 1) : unsetenv("LEGO_CA_CERTIFICATES")) {
        return errno;
    }
    return 0;
}

static int split_arguments(AcmeBytes input, char **argv, size_t cap) {
    if (input.len < 2 || input.len > 65536 || input.data[input.len - 1] != 0) {
        return EINVAL;
    }
    size_t count = 0;
    size_t offset = 0;
    while (offset < (size_t)input.len) {
        if (count + 1 >= cap || !input.data[offset]) {
            return EINVAL;
        }
        argv[count++] = (char *)input.data + offset;
        offset += strlen(argv[count - 1]) + 1;
    }
    argv[count] = NULL;
    return 0;
}

static int child_actions(posix_spawn_file_actions_t *actions, int input) {
    int error = posix_spawn_file_actions_adddup2(actions, input, STDIN_FILENO);
    if (!error) {
        error = posix_spawn_file_actions_addopen(actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    }
    if (!error) {
        error = posix_spawn_file_actions_adddup2(actions, STDOUT_FILENO, STDERR_FILENO);
    }
#ifdef __linux__
    if (!error) {
        error = posix_spawn_file_actions_addclosefrom_np(actions, 3);
    }
#endif
    return error;
}

static int child_attributes(posix_spawnattr_t *attrs) {
    sigset_t empty, defaults;
    sigemptyset(&empty);
    sigemptyset(&defaults);
    sigaddset(&defaults, SIGHUP);
    sigaddset(&defaults, SIGPIPE);
    sigaddset(&defaults, SIGTERM);
    sigaddset(&defaults, SIGINT);
    short flags = POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF;
#ifdef POSIX_SPAWN_CLOEXEC_DEFAULT
    flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
    int error = posix_spawnattr_setsigmask(attrs, &empty);
    if (!error) {
        error = posix_spawnattr_setsigdefault(attrs, &defaults);
    }
    if (!error) {
        error = posix_spawnattr_setpgroup(attrs, 0);
    }
    if (!error) {
        error = posix_spawnattr_setflags(attrs, flags);
    }
    return error;
}

int64_t silly_acme_loader_spawn(AcmeBytes packed, AcmeFds output) {
    char *argv[40];
    if (output.len != 1 || split_arguments(packed, argv, sizeof(argv) / sizeof(argv[0]))) {
        return -EINVAL;
    }
    int fds[2];
    if (pipe(fds)) {
        return -errno;
    }
    int error = 0;
    if (fcntl(fds[0], F_SETFD, FD_CLOEXEC) || fcntl(fds[1], F_SETFD, FD_CLOEXEC)) {
        error = errno;
    }
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    pid_t pid = 0;
    if (!error && !(error = posix_spawn_file_actions_init(&actions))) {
        error = posix_spawnattr_init(&attrs);
        if (!error) {
            error = child_attributes(&attrs);
            if (!error) {
                error = child_actions(&actions, fds[0]);
            }
            if (!error) {
                error = posix_spawn(&pid, argv[0], &actions, &attrs, argv, environ);
            }
            posix_spawnattr_destroy(&attrs);
        }
        posix_spawn_file_actions_destroy(&actions);
    }
    close(fds[0]);
    if (error) {
        close(fds[1]);
        return -error;
    }
    output.data[0] = fds[1];
    return pid;
}

int64_t silly_acme_loader_signal(int32_t pid, int32_t force) {
    if (pid <= 0) {
        return EINVAL;
    }
    if (kill(-pid, force ? SIGKILL : SIGTERM) && errno != ESRCH) {
        return errno;
    }
    return 0;
}

int64_t silly_acme_loader_result(int32_t pid) {
    if (pid <= 0) {
        return -EINVAL;
    }
    siginfo_t info = { 0 };
    if (waitid(P_PID, (id_t)pid, &info, WEXITED | WNOHANG | WNOWAIT)) {
        return errno == EINTR ? 0 : -errno;
    }
    if (!info.si_pid) {
        return 0;
    }
    // The unreaped leader reserves the process group ID while its remaining children exit.
    kill(-pid, SIGKILL);
    int status;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -errno;
        }
    }
    return WIFEXITED(status) ? 1 + WEXITSTATUS(status) : 257 + WTERMSIG(status);
}

typedef struct {
    unsigned char *data;
    int64_t len;
} AcmeBuffer;

int64_t silly_acme_token_names(int32_t dir, AcmeBuffer names) {
    int fd = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    DIR *stream = fdopendir(fd);
    if (!stream) {
        int error = errno;
        close(fd);
        return -error;
    }
    int64_t used = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(stream);
        if (!entry) {
            if (errno) {
                used = -errno;
            }
            break;
        }
        size_t count = strlen(entry->d_name) + 1;
        if ((int64_t)count > names.len - used) {
            used = -E2BIG;
            break;
        }
        memcpy(names.data + used, entry->d_name, count);
        used += (int64_t)count;
    }
    closedir(stream);
    return used;
}

int64_t silly_acme_token_content(
    int32_t dir, AcmeBytes name, AcmeBuffer bytes, AcmeFds output, int32_t only_private) {
    char basename[256];
    if (output.len != 1 || loader_text(name, basename, sizeof(basename)) || strchr(basename, '/')) {
        return 0;
    }
    int fd = openat(dir, basename, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    struct stat status;
    if (fstat(fd, &status) || !S_ISREG(status.st_mode) || status.st_nlink != 1 ||
        status.st_uid != geteuid() || (only_private && (status.st_mode & S_IROTH)) ||
        status.st_size <= 0 || status.st_size > bytes.len) {
        close(fd);
        return 0;
    }
    ssize_t count = pread(fd, bytes.data, (size_t)bytes.len, 0);
    if (count != status.st_size) {
        close(fd);
        return 0;
    }
    output.data[0] = fd;
    return count;
}

int64_t silly_acme_publish_token(int32_t fd) {
    return fchmod(fd, 0644) == 0 ? 0 : errno;
}

int64_t silly_acme_remove_token(int32_t dir, AcmeBytes name, int32_t fd) {
    char basename[256];
    struct stat opened, current;
    if (loader_text(name, basename, sizeof(basename)) || strchr(basename, '/') ||
        fstat(fd, &opened) || fstatat(dir, basename, &current, AT_SYMLINK_NOFOLLOW) ||
        current.st_dev != opened.st_dev || current.st_ino != opened.st_ino) {
        return EINVAL;
    }
    return unlinkat(dir, basename, 0) == 0 ? 0 : errno;
}
