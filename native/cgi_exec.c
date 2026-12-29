#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
typedef struct { const unsigned char *data; int64_t len; } CgiBytes;
typedef struct { unsigned char *data; int64_t len; } CgiBuffer;
typedef struct { int32_t *data; int64_t len; } CgiI32Buffer;
static int g_wake_fds[2] = {-1, -1};
static volatile sig_atomic_t g_stop_requested = 0;
static volatile sig_atomic_t g_chld_pending = 0;
static void cgi_sig_handler(int sig) {
    int saved = errno;
    if (sig == SIGCHLD) { g_chld_pending = 1; } else { g_stop_requested = 1; }
    if (g_wake_fds[1] >= 0) {
        unsigned char b = 1;
        ssize_t ignored = write(g_wake_fds[1], &b, 1);
        (void)ignored;
    }
    errno = saved;
}

static int set_fd_flag(int fd, int cmd_get, int cmd_set, int flag) {
    int cur = fcntl(fd, cmd_get);
    return (cur < 0) ? -1 : fcntl(fd, cmd_set, cur | flag);
}

static int open_pipe_cloexec(int fds[2]) {
    if (pipe(fds) != 0) return -1;
    if (set_fd_flag(fds[0], F_GETFD, F_SETFD, FD_CLOEXEC) != 0 ||
        set_fd_flag(fds[1], F_GETFD, F_SETFD, FD_CLOEXEC) != 0) {
        int err = errno; close(fds[0]); close(fds[1]); errno = err; return -1;
    }
    return 0;
}
static int copy_cstr(CgiBytes in, char *out, size_t cap) {
    if (!in.data || in.len <= 0 || (size_t)in.len >= cap || memchr(in.data, 0, (size_t)in.len) != NULL) return EINVAL;
    memcpy(out, in.data, (size_t)in.len); out[in.len] = '\0'; return 0;
}

int64_t silly_cgi_init_signals(void) {
    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    if (sigaction(SIGPIPE, &sa_ign, NULL) != 0) return -(int64_t)errno;

    if (open_pipe_cloexec(g_wake_fds) != 0) return -(int64_t)errno;
    if (set_fd_flag(g_wake_fds[0], F_GETFL, F_SETFL, O_NONBLOCK) != 0 ||
        set_fd_flag(g_wake_fds[1], F_GETFL, F_SETFL, O_NONBLOCK) != 0) {
        int err = errno;
        close(g_wake_fds[0]); close(g_wake_fds[1]);
        g_wake_fds[0] = -1; g_wake_fds[1] = -1;
        return -(int64_t)err;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = cgi_sig_handler; sa.sa_flags = SA_RESTART; sigemptyset(&sa.sa_mask);
    if (sigaction(SIGTERM, &sa, NULL) != 0 || sigaction(SIGINT, &sa, NULL) != 0 || sigaction(SIGCHLD, &sa, NULL) != 0) {
        return -(int64_t)errno;
    }
    return (int64_t)g_wake_fds[0];
}
int64_t silly_cgi_signal_state(CgiI32Buffer out_flags) {
    if (!out_flags.data || out_flags.len < 2) return -(int64_t)EINVAL;
    unsigned char buf[64];
    while (g_wake_fds[0] >= 0) {
        ssize_t n = read(g_wake_fds[0], buf, sizeof(buf));
        if (n <= 0) { if (n < 0 && errno == EINTR) continue; break; }
    }
    out_flags.data[0] = (int32_t)g_stop_requested;
    out_flags.data[1] = (int32_t)g_chld_pending;
    g_chld_pending = 0;
    return 0;
}

int64_t silly_cgi_prepare_inherited_fd(int32_t fd) {
    if (fd < 0) return -(int64_t)EBADF;
    int stype = 0;
    socklen_t slen = sizeof(stype);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) != 0) return -(int64_t)errno;
    if (stype != SOCK_STREAM) return -(int64_t)ENOTSOCK;
#ifdef SO_ACCEPTCONN
    int acc = 0;
    socklen_t alen = sizeof(acc);
    if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &acc, &alen) != 0) return -(int64_t)errno;
    if (acc == 0) return -(int64_t)EINVAL;
#else
    struct sockaddr_storage ss;
    socklen_t sslen = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &sslen) != 0) return -(int64_t)errno;
#endif
    if (set_fd_flag(fd, F_GETFL, F_SETFL, O_NONBLOCK) != 0 ||
        set_fd_flag(fd, F_GETFD, F_SETFD, FD_CLOEXEC) != 0) {
        return -(int64_t)errno;
    }
    return 0;
}

int64_t silly_cgi_unlink_stale_socket(CgiBytes path) {
    char p[1024];
    int err = copy_cstr(path, p, sizeof(p));
    if (err != 0) return -(int64_t)err;
    struct stat st;
    if (lstat(p, &st) != 0) return (errno == ENOENT) ? 0 : -(int64_t)errno;
    if (!S_ISSOCK(st.st_mode)) return -(int64_t)EEXIST;
    return (unlink(p) == 0) ? 0 : -(int64_t)errno;
}

int64_t silly_cgi_stat_script(CgiBytes path) {
    char p[1024];
    if (copy_cstr(path, p, sizeof(p)) != 0) return 1;
    struct stat st;
    if (stat(p, &st) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) return 1;
        return (errno == EACCES) ? 2 : 3;
    }
    if (!S_ISREG(st.st_mode)) return 2;
    if (access(p, X_OK) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) return 1;
        return (errno == EACCES || errno == EPERM || errno == EROFS) ? 2 : 3;
    }
    return 0;
}

int64_t silly_cgi_spawn(CgiBytes script_path, CgiBytes cwd, CgiBytes env_packed, CgiI32Buffer fds_out) {
    if (!fds_out.data || fds_out.len < 3) return -(int64_t)EINVAL;
    char spath[1024], cpath[1024];
    int err = copy_cstr(script_path, spath, sizeof(spath));
    if (err != 0) return -(int64_t)err;
    err = copy_cstr(cwd, cpath, sizeof(cpath));
    if (err != 0) return -(int64_t)err;

    char *envp[257];
    size_t nenv = 0;
    if (env_packed.len > 0) {
        if (!env_packed.data || env_packed.data[env_packed.len - 1] != '\0') return -(int64_t)EINVAL;
        int64_t pos = 0;
        while (pos < env_packed.len) {
            if (nenv >= 256) return -(int64_t)E2BIG;
            const char *entry = (const char *)(env_packed.data + pos);
            size_t elen = strlen(entry);
            if (elen > 0) envp[nenv++] = (char *)(uintptr_t)entry;
            pos += (int64_t)elen + 1;
        }
    }
    envp[nenv] = NULL;

    int in_p[2], out_p[2], err_p[2], ex_p[2];
    if (open_pipe_cloexec(in_p) != 0) return -(int64_t)errno;
    if (open_pipe_cloexec(out_p) != 0) { err = errno; close(in_p[0]); close(in_p[1]); return -(int64_t)err; }
    if (open_pipe_cloexec(err_p) != 0) {
        err = errno; close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]); return -(int64_t)err;
    }
    if (open_pipe_cloexec(ex_p) != 0) {
        err = errno; close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]); return -(int64_t)err;
    }

    pid_t pid = fork();
    if (pid < 0) {
        err = errno;
        close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]); close(ex_p[0]); close(ex_p[1]);
        return -(int64_t)err;
    }
    if (pid == 0) {
        setpgid(0, 0);
        sigset_t mask;
        sigemptyset(&mask);
        sigprocmask(SIG_SETMASK, &mask, NULL);
        struct sigaction dfl;
        memset(&dfl, 0, sizeof(dfl));
        dfl.sa_handler = SIG_DFL;
        sigaction(SIGTERM, &dfl, NULL); sigaction(SIGINT, &dfl, NULL);
        sigaction(SIGHUP, &dfl, NULL); sigaction(SIGPIPE, &dfl, NULL); sigaction(SIGCHLD, &dfl, NULL);
        if (dup2(in_p[0], 0) < 0 || dup2(out_p[1], 1) < 0 || dup2(err_p[1], 2) < 0 || chdir(cpath) != 0) {
            int ce = errno; (void)write(ex_p[1], &ce, sizeof(ce)); _exit(127);
        }
        close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]); close(ex_p[0]);
        char *argv[2] = {spath, NULL};
        execve(spath, argv, envp);
        int ce = errno;
        (void)write(ex_p[1], &ce, sizeof(ce));
        _exit(127);
    }

    close(in_p[0]); close(out_p[1]); close(err_p[1]); close(ex_p[1]);
    int child_err = 0;
    ssize_t r = 0;
    do { r = read(ex_p[0], &child_err, sizeof(child_err)); } while (r < 0 && errno == EINTR);
    close(ex_p[0]);
    if (r > 0) {
        int st = 0; while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        close(in_p[1]); close(out_p[0]); close(err_p[0]);
        return -(int64_t)(child_err ? child_err : ENOEXEC);
    }
    set_fd_flag(in_p[1], F_GETFL, F_SETFL, O_NONBLOCK);
    set_fd_flag(out_p[0], F_GETFL, F_SETFL, O_NONBLOCK);
    set_fd_flag(err_p[0], F_GETFL, F_SETFL, O_NONBLOCK);
    fds_out.data[0] = (int32_t)in_p[1];
    fds_out.data[1] = (int32_t)out_p[0];
    fds_out.data[2] = (int32_t)err_p[0];
    return (int64_t)pid;
}

static int64_t map_io_err(void) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) return -1;
    if (errno == EINTR) return -2;
    return (errno == EPIPE || errno == ECONNRESET) ? -3 : -4;
}

int64_t silly_cgi_pipe_read(int32_t fd, CgiBuffer buf) {
    if (!buf.data || buf.len <= 0) return -4;
    ssize_t n = read(fd, buf.data, (size_t)buf.len);
    return (n >= 0) ? (int64_t)n : map_io_err();
}
int64_t silly_cgi_pipe_write(int32_t fd, CgiBytes data) {
    if (!data.data || data.len <= 0) return 0;
    ssize_t n = write(fd, data.data, (size_t)data.len);
    return (n >= 0) ? (int64_t)n : map_io_err();
}
int64_t silly_cgi_signal(int32_t pid, int32_t force) {
    if (pid <= 0) return -(int64_t)EINVAL;
    if (kill(-pid, force ? SIGKILL : SIGTERM) == 0 || errno == ESRCH) return 0;
    return -(int64_t)errno;
}
int64_t silly_cgi_reap(int32_t pid, CgiI32Buffer status_out) {
    if (pid <= 0 || !status_out.data || status_out.len < 2) return -(int64_t)EINVAL;
    int st = 0; pid_t rc = 0;
    do { rc = waitpid(pid, &st, WNOHANG); } while (rc < 0 && errno == EINTR);
    if (rc == 0) return 0;
    if (rc < 0) return -(int64_t)errno;
    if (WIFEXITED(st)) { status_out.data[0] = 0; status_out.data[1] = (int32_t)WEXITSTATUS(st); return 1; }
    status_out.data[0] = WIFSIGNALED(st) ? 1 : 2;
    status_out.data[1] = WIFSIGNALED(st) ? (int32_t)WTERMSIG(st) : 0;
    return 2;
}
