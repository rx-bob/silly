#ifdef __linux__
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <unistd.h>
#ifdef __APPLE__
#include <libproc.h>
#include <sys/proc_info.h>
#endif

extern char **environ;

typedef struct {
    const unsigned char *data;
    int64_t len;
} ManagedBytes;

typedef struct {
    unsigned char *data;
    int64_t len;
} ManagedBuffer;

typedef struct {
    const int32_t *data;
    int64_t len;
} ManagedFds;

typedef struct {
    int32_t *data;
    int64_t len;
} ManagedFields;

static int copy_text(ManagedBytes input, char out[4096]) {
    if (input.len <= 0 || input.len >= 4096 || memchr(input.data, 0, (size_t)input.len)) {
        return EINVAL;
    }
    memcpy(out, input.data, (size_t)input.len);
    out[input.len] = 0;
    return 0;
}

static int find_entry_on_path(const char *name, const char *cwd, char *entry, size_t capacity) {
    int n = -1;
    const char *path = getenv("PATH");
    if (!path) {
        return -1;
    }
    char *copy = strdup(path);
    char *part = copy;
    if (!copy) {
        return -1;
    }
    while (part) {
        char *dir = strsep(&part, ":");
        if (dir[0] == '/') {
            n = snprintf(entry, capacity, "%s/%s", dir, name);
        } else {
            n = snprintf(entry, capacity, "%s/%s/%s", cwd, dir, name);
        }
        if (n > 0 && n < (int)capacity && access(entry, X_OK) == 0) {
            break;
        }
        n = -1;
    }
    free(copy);
    return n;
}

int64_t silly_managed_entry(ManagedBytes input, ManagedBuffer output) {
    char name[4096];
    char cwd[4096];
    char entry[4096];
    int error = copy_text(input, name);
    if (error || !getcwd(cwd, sizeof cwd)) {
        return -1;
    }
    int n = -1;
    if (name[0] == '/') {
        n = snprintf(entry, sizeof entry, "%s", name);
    } else if (strchr(name, '/')) {
        n = snprintf(entry, sizeof entry, "%s/%s", cwd, name);
    } else {
        n = find_entry_on_path(name, cwd, entry, sizeof entry);
    }
    if (n <= 0 || n >= (int)sizeof entry || n > output.len) {
        return -1;
    }
    memcpy(output.data, entry, (size_t)n);
    return n;
}

int64_t silly_managed_log(ManagedBytes input) {
    char path[4096];
    int error = copy_text(input, path);
    if (error) {
        return error;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) {
        return errno;
    }
    if (dup2(fd, STDERR_FILENO) < 0) {
        error = errno;
    }
    if (fd != STDERR_FILENO) {
        close(fd);
    }
    return error;
}

static volatile sig_atomic_t reload_pending;
static volatile sig_atomic_t stop_pending;

static void notify(int sig) {
    if (sig == SIGHUP) {
        reload_pending = 1;
    } else {
        stop_pending = 1;
    }
}

int64_t silly_managed_signals(void) {
    struct sigaction sa = { 0 };
    sa.sa_handler = notify;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGHUP, &sa, NULL) || sigaction(SIGTERM, &sa, NULL) ||
        sigaction(SIGINT, &sa, NULL)) {
        return errno;
    }
    signal(SIGPIPE, SIG_IGN);
    return 0;
}

int64_t silly_managed_stopping(void) {
    return stop_pending != 0;
}

int64_t silly_managed_notice(void) {
    if (stop_pending) {
        return 2;
    }
    if (reload_pending) {
        reload_pending = 0;
        return 1;
    }
    return 0;
}

static int set_spawn_attributes(posix_spawnattr_t *attrs) {
    int err = 0;
    sigset_t mask;
    sigset_t defaults;
    sigemptyset(&mask);
    sigemptyset(&defaults);
    sigaddset(&defaults, SIGTERM);
    sigaddset(&defaults, SIGINT);
    sigaddset(&defaults, SIGHUP);
    sigaddset(&defaults, SIGPIPE);
    if (!err) {
        err = posix_spawnattr_setsigmask(attrs, &mask);
    }
    if (!err) {
        err = posix_spawnattr_setsigdefault(attrs, &defaults);
    }
    unsigned short flags =
        (unsigned short)POSIX_SPAWN_SETSIGMASK | (unsigned short)POSIX_SPAWN_SETSIGDEF;
#ifdef POSIX_SPAWN_CLOEXEC_DEFAULT
    flags |= (unsigned short)POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
    if (!err) {
        err = posix_spawnattr_setflags(attrs, (short)flags);
    }
    return err;
}

int64_t silly_managed_spawn(
    ManagedBytes executable, ManagedBytes config, ManagedFds originals, ManagedBytes mode) {
    char path[4096];
    char conf[4096];
    char flag[4096];
    char count[4];
    if (copy_text(executable, path) || copy_text(config, conf) || copy_text(mode, flag) ||
        originals.len < 1 || originals.len > 7) {
        return -EINVAL;
    }
    const int ticket = strcmp(flag, "--internal-managed-worker-ticket-v2") == 0 ||
        strcmp(flag, "--internal-managed-worker-ticket-ocsp-v3") == 0;
    const int ocsp = strcmp(flag, "--internal-managed-worker-ocsp-v3") == 0 ||
        strcmp(flag, "--internal-managed-worker-ticket-ocsp-v3") == 0;
    if (originals.len < 1 + ticket + ocsp || originals.len > 5 + ticket + ocsp ||
        ((ticket || ocsp) && originals.len < 2 + ticket + ocsp)) {
        return -EINVAL;
    }
    int listeners = (int)originals.len - 1 - ticket - ocsp;
    snprintf(count, sizeof count, "%d", listeners);
    char *argv[] = { path, flag, conf, count, NULL };
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    int err = posix_spawn_file_actions_init(&actions);
    if (err) {
        return -err;
    }
    err = posix_spawnattr_init(&attrs);
    if (err) {
        posix_spawn_file_actions_destroy(&actions);
        return -err;
    }
#ifdef __APPLE__
    for (int fd = 0; fd < 3 && !err; ++fd) {
        err = posix_spawn_file_actions_addinherit_np(&actions, fd);
    }
#endif
    int copies[7] = { -1, -1, -1, -1, -1, -1, -1 };
    for (int i = 0; i < originals.len && !err; ++i) {
        copies[i] = fcntl(originals.data[i], F_DUPFD_CLOEXEC, 8 + ticket + ocsp);
        if (copies[i] < 0) {
            err = errno;
        } else {
            err = posix_spawn_file_actions_adddup2(&actions, copies[i], i + 3);
        }
    }
    for (int i = 0; i < originals.len && !err; ++i) {
        err = posix_spawn_file_actions_addclose(&actions, copies[i]);
    }
#ifdef __linux__
    if (!err) {
        err = posix_spawn_file_actions_addclosefrom_np(&actions, (int)originals.len + 3);
    }
#endif
    if (!err) {
        err = set_spawn_attributes(&attrs);
    }
    pid_t pid = 0;
    if (!err) {
        err = posix_spawn(&pid, path, &actions, &attrs, argv, environ);
    }
    posix_spawnattr_destroy(&attrs);
    posix_spawn_file_actions_destroy(&actions);
    for (int i = 0; i < originals.len; ++i) {
        if (copies[i] >= 0) {
            close(copies[i]);
        }
    }
    if (err) {
        return -err;
    }
    return pid;
}

int64_t silly_managed_reap(int32_t pid) {
    int status;
    pid_t result = waitpid(pid, &status, WNOHANG);
    if (result < 0) {
        if (errno == EINTR) {
            return 0;
        }
        return -errno;
    }
    if (result == 0) {
        return 0;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        return 1;
    }
    return 2;
}

int64_t silly_managed_kill(int32_t pid) {
    if (pid > 0 && kill(pid, SIGKILL)) {
        return errno;
    }
    return 0;
}

int64_t silly_managed_terminate(int32_t pid) {
    if (pid > 0 && kill(pid, SIGTERM)) {
        return errno;
    }
    return 0;
}

int64_t silly_managed_cloexec(int32_t fd) {
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        return errno;
    }
    return 0;
}

int64_t silly_managed_socket(int32_t fd, ManagedFields fields, ManagedBuffer bytes) {
    if (fields.len != 3 || bytes.len < 108) {
        return -1;
    }
#ifdef __APPLE__
    struct socket_fdinfo info = { 0 };
    if (proc_pidfdinfo(getpid(), fd, PROC_PIDFDSOCKETINFO, &info, sizeof info) != sizeof info ||
        !((unsigned int)info.psi.soi_options & (unsigned int)SO_ACCEPTCONN)) {
        return -1;
    }
#else
    int accepting = 0;
    socklen_t option_len = sizeof accepting;
    if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &accepting, &option_len) || !accepting) {
        return -1;
    }
#endif
    socklen_t len;
    struct sockaddr_storage addr = { 0 };
    len = sizeof addr;
    if (getsockname(fd, (struct sockaddr *)&addr, &len)) {
        return -1;
    }
    memset(bytes.data, 0, (size_t)bytes.len);
    fields.data[1] = fields.data[2] = 0;
    if (addr.ss_family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)&addr;
        fields.data[0] = 4;
        fields.data[1] = ntohs(a->sin_port);
        memcpy(bytes.data, &a->sin_addr, 4);
        return 16;
    }
    if (addr.ss_family == AF_INET6) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&addr;
        fields.data[0] = 6;
        fields.data[1] = ntohs(a->sin6_port);
        fields.data[2] = (int32_t)a->sin6_scope_id;
        memcpy(bytes.data, &a->sin6_addr, 16);
        return 16;
    }
    if (addr.ss_family == AF_UNIX) {
        struct sockaddr_un *a = (struct sockaddr_un *)&addr;
        size_t n = strnlen(a->sun_path, sizeof a->sun_path);
        fields.data[0] = 1;
        memcpy(bytes.data, a->sun_path, n);
        return (int64_t)n;
    }
    return -1;
}

int64_t silly_managed_validate_control(int32_t fd) {
    int type;
    socklen_t size = sizeof type;
    struct sockaddr_storage peer;
    socklen_t peer_size = sizeof peer;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) || type != SOCK_STREAM ||
        getpeername(fd, (struct sockaddr *)&peer, &peer_size) || peer.ss_family != AF_UNIX) {
        return -1;
    }
    return 0;
}

int64_t silly_managed_detach(void) {
    if (setsid() < 0) {
        return errno;
    }
    int fd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        return errno;
    }
    int error = 0;
    if (dup2(fd, STDIN_FILENO) < 0 || dup2(fd, STDOUT_FILENO) < 0) {
        error = errno;
    }
    if (fd > STDERR_FILENO) {
        close(fd);
    }
    return error;
}
