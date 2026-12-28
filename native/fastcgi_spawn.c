#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

extern char **environ;

typedef struct {
    const unsigned char *data;
    int64_t len;
} FastCgiBytes;

typedef struct {
    unsigned char *data;
    int64_t len;
} FastCgiBuffer;

static int copy_text(FastCgiBytes input, char *out, size_t cap) {
    if (!input.data || input.len <= 0 || (size_t)input.len >= cap ||
        memchr(input.data, 0, (size_t)input.len) != NULL) {
        return EINVAL;
    }
    memcpy(out, input.data, (size_t)input.len);
    out[input.len] = '\0';
    return 0;
}

static int write_buffer(const char *src, FastCgiBuffer out) {
    size_t len = strlen(src);
    if (!out.data || out.len < (int64_t)len) {
        return ENAMETOOLONG;
    }
    memcpy(out.data, src, len);
    if (out.len > (int64_t)len) {
        out.data[len] = '\0';
    }
    return 0;
}

static int set_cloexec(int fd, int enabled) {
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFD, enabled ? (flags | FD_CLOEXEC) : (flags & ~FD_CLOEXEC));
}

static int open_cloexec_pipe(int fds[2]) {
    if (pipe(fds) != 0) return -1;
    if (set_cloexec(fds[0], 1) != 0 || set_cloexec(fds[1], 1) != 0) {
        int err = errno;
        close(fds[0]);
        close(fds[1]);
        errno = err;
        return -1;
    }
    return 0;
}

int64_t silly_fcgi_listen_create(uint64_t owner_uid, uint64_t owner_gid, int32_t chown_owner,
                                 FastCgiBuffer dir_out, FastCgiBuffer sock_out) {
    char dir_path[] = "/tmp/silly-fcgi-XXXXXX";
    if (!mkdtemp(dir_path)) {
        return -(int64_t)errno;
    }
    char sock_path[sizeof(dir_path) + 2];
    snprintf(sock_path, sizeof(sock_path), "%s/s", dir_path);

    int fd = -1;
    int err = write_buffer(dir_path, dir_out);
    if (err == 0) {
        err = write_buffer(sock_path, sock_out);
    }
    if (err != 0) {
        goto fail_errno;
    }

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || set_cloexec(fd, 1) != 0) {
        err = errno;
        goto fail_errno;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        chmod(sock_path, 0600) != 0 || listen(fd, 128) != 0) {
        err = errno;
        goto fail_errno;
    }
    if (chown_owner && (chown(sock_path, (uid_t)owner_uid, (gid_t)owner_gid) != 0 ||
                        chown(dir_path, (uid_t)owner_uid, (gid_t)owner_gid) != 0)) {
        err = errno;
        goto fail_errno;
    }
    return (int64_t)fd;

fail_errno:
    if (fd >= 0) {
        close(fd);
    }
    unlink(sock_path);
    rmdir(dir_path);
    return -(int64_t)err;
}

int64_t silly_fcgi_listen_remove(FastCgiBytes sock_path, FastCgiBytes dir_path) {
    char sock_buf[4096];
    char dir_buf[4096];
    int err = copy_text(sock_path, sock_buf, sizeof(sock_buf));
    if (err != 0) return -(int64_t)err;
    err = copy_text(dir_path, dir_buf, sizeof(dir_buf));
    if (err != 0) return -(int64_t)err;
    if (unlink(sock_buf) != 0 && errno != ENOENT) return -(int64_t)errno;
    if (rmdir(dir_buf) != 0 && errno != ENOENT) return -(int64_t)errno;
    return 0;
}

static void reset_child_signals(void) {
    sigset_t empty;
    sigemptyset(&empty);
    sigprocmask(SIG_SETMASK, &empty, NULL);
    signal(SIGTERM, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    signal(SIGHUP, SIG_DFL);
    signal(SIGPIPE, SIG_DFL);
}

static int drop_child_privileges(uint64_t uid, uint64_t gid) {
    if (setgroups(0, NULL) != 0) {
        return -1;
    }
#ifdef __linux__
    return (setresgid((gid_t)gid, (gid_t)gid, (gid_t)gid) == 0 &&
            setresuid((uid_t)uid, (uid_t)uid, (uid_t)uid) == 0) ? 0 : -1;
#else
    return (setgid((gid_t)gid) == 0 && setuid((uid_t)uid) == 0) ? 0 : -1;
#endif
}

int64_t silly_fcgi_spawn(FastCgiBytes command, int32_t listen_fd, uint64_t uid, uint64_t gid,
                         int32_t drop_user) {
    char cmd_buf[4096];
    int err = copy_text(command, cmd_buf, sizeof(cmd_buf));
    if (err != 0 || listen_fd < 0 || (drop_user && uid == 0)) {
        if (listen_fd >= 0) close(listen_fd);
        return -(int64_t)(err != 0 ? err : EINVAL);
    }
    int err_pipe[2];
    if (open_cloexec_pipe(err_pipe) != 0) {
        err = errno;
        close(listen_fd);
        return -(int64_t)err;
    }
    pid_t pid = fork();
    if (pid < 0) {
        err = errno;
        close(listen_fd);
        close(err_pipe[0]);
        close(err_pipe[1]);
        return -(int64_t)err;
    }
    if (pid == 0) {
        close(err_pipe[0]);
        if (setpgid(0, 0) != 0) {
            goto child_fail;
        }
#ifdef __linux__
        prctl(PR_SET_PDEATHSIG, SIGTERM);
#endif
        reset_child_signals();
        if (listen_fd != STDIN_FILENO) {
            if (dup2(listen_fd, STDIN_FILENO) < 0) {
                goto child_fail;
            }
            close(listen_fd);
        }
        if (set_cloexec(STDIN_FILENO, 0) != 0) {
            goto child_fail;
        }
        int nullfd = open("/dev/null", O_WRONLY);
        if (nullfd < 0 || (nullfd != STDOUT_FILENO && dup2(nullfd, STDOUT_FILENO) < 0)) {
            goto child_fail;
        }
        if (nullfd != STDOUT_FILENO) {
            close(nullfd);
        }
        if (drop_user && drop_child_privileges(uid, gid) != 0) {
            goto child_fail;
        }
        char *argv[] = {"/bin/sh", "-c", cmd_buf, NULL};
        execve("/bin/sh", argv, environ);
    child_fail:
        err = errno ? errno : EIO;
        ssize_t ignored = write(err_pipe[1], &err, sizeof(err));
        (void)ignored;
        _exit(127);
    }
    close(listen_fd);
    close(err_pipe[1]);
    int child_err = 0;
    ssize_t n;
    do {
        n = read(err_pipe[0], &child_err, sizeof(child_err));
    } while (n < 0 && errno == EINTR);
    close(err_pipe[0]);
    if (n == (ssize_t)sizeof(child_err) && child_err != 0) {
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {
        }
        return -(int64_t)child_err;
    }
    return (int64_t)pid;
}

int64_t silly_fcgi_signal(int32_t pid, int32_t force) {
    if (pid <= 0) return -(int64_t)EINVAL;
    if (kill(-pid, force ? SIGKILL : SIGTERM) != 0 && errno != ESRCH) return -(int64_t)errno;
    return 0;
}

int64_t silly_fcgi_reap(int32_t pid) {
    if (pid <= 0) return -(int64_t)EINVAL;
    int status = 0;
    pid_t got;
    do { got = waitpid(pid, &status, WNOHANG); } while (got < 0 && errno == EINTR);
    if (got < 0) return -(int64_t)errno;
    if (got == 0) return 0;
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return 1;
    kill(-pid, SIGKILL);
    return 2;
}
