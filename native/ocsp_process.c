#ifdef __linux__
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

typedef struct {
    const unsigned char *data;
    int64_t len;
} OcspInput;

typedef struct {
    unsigned char *data;
    int64_t len;
} OcspOutput;

typedef struct {
    int64_t *data;
    int64_t len;
} OcspFields;

static int create_input(OcspInput chain) {
    char temp[] = "/tmp/silly-ocsp-input-XXXXXX";
    int input = mkostemp(temp, O_CLOEXEC);
    if (input < 0) {
        return -errno;
    }
    int err = 0;
    if (unlink(temp) || fcntl(input, F_SETFD, FD_CLOEXEC)) {
        err = errno;
    }
    for (int64_t offset = 0; !err && offset < chain.len;) {
        ssize_t n = write(input, chain.data + offset, (size_t)(chain.len - offset));
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            err = n < 0 ? errno : EIO;
            break;
        }
        offset += n;
    }
    if (!err && lseek(input, 0, SEEK_SET) < 0) {
        err = errno;
    }
    if (err) {
        close(input);
        return -err;
    }
    return input;
}

typedef struct {
    char *path;
    int input;
    int output;
    int nullfd;
    int64_t builtin;
} OcspSpawnInputs;

static int64_t spawn_command(OcspSpawnInputs inputs) {
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    int b = 0;
    int err = posix_spawn_file_actions_init(&actions);
    if (err) {
        return -err;
    }
    if (!err) {
        err = posix_spawnattr_init(&attr);
        b = !err;
    }
    if (!err) {
        err = posix_spawn_file_actions_adddup2(&actions, inputs.input, STDIN_FILENO);
    }
    if (!err) {
        err = posix_spawn_file_actions_adddup2(&actions, inputs.output, STDOUT_FILENO);
    }
    if (!err) {
        err = posix_spawn_file_actions_adddup2(&actions, inputs.nullfd, STDERR_FILENO);
    }
    unsigned short flags = (unsigned short)POSIX_SPAWN_SETPGROUP;
#ifdef POSIX_SPAWN_CLOEXEC_DEFAULT
    flags |= (unsigned short)POSIX_SPAWN_CLOEXEC_DEFAULT;
#elif defined(__linux__)
    if (!err) {
        err = posix_spawn_file_actions_addclosefrom_np(&actions, 3);
    }
#else
    if (!err) {
        err = ENOTSUP;
    }
#endif
    if (!err) {
        err = posix_spawnattr_setflags(&attr, (short)flags);
    }
    if (!err) {
        err = posix_spawnattr_setpgroup(&attr, 0);
    }
    char *argv[] = { inputs.path, NULL, NULL };
    if (inputs.builtin) {
        argv[1] = "--internal-ocsp-fetch";
    }
    pid_t pid = -1;
    if (!err) {
        err = posix_spawn(&pid, inputs.path, &actions, &attr, argv, environ);
    }
    if (b) {
        posix_spawnattr_destroy(&attr);
    }
    posix_spawn_file_actions_destroy(&actions);
    if (err) {
        return -err;
    }
    return pid;
}

int64_t silly_ocsp_spawn(OcspInput program, OcspInput chain, int64_t builtin, OcspFields fields) {
    if (program.len <= 0 || program.len >= 4096 || fields.len < 2 || chain.len <= 0 ||
        chain.len > 262144 || memchr(program.data, 0, (size_t)program.len)) {
        return -EINVAL;
    }
    char path[4096];
    memcpy(path, program.data, (size_t)program.len);
    path[program.len] = 0;
    int input = create_input(chain);
    if (input < 0) {
        return input;
    }
    int err = 0;
    int pipefd[2] = { -1, -1 };
    int nullfd = -1;
    if (!err && pipe(pipefd)) {
        err = errno;
    }
    if (!err && (fcntl(pipefd[0], F_SETFD, FD_CLOEXEC) || fcntl(pipefd[1], F_SETFD, FD_CLOEXEC) ||
                    fcntl(pipefd[0], F_SETFL, O_NONBLOCK))) {
        err = errno;
    }
    if (!err) {
        nullfd = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (nullfd < 0) {
            err = errno;
        }
    }
    int64_t pid = -err;
    if (!err) {
        pid = spawn_command((OcspSpawnInputs){ .path = path,
            .input = input,
            .output = pipefd[1],
            .nullfd = nullfd,
            .builtin = builtin });
    }
    close(input);
    if (nullfd >= 0) {
        close(nullfd);
    }
    if (pipefd[1] >= 0) {
        close(pipefd[1]);
    }
    if (pid < 0) {
        if (pipefd[0] >= 0) {
            close(pipefd[0]);
        }
        return pid;
    }
    fields.data[0] = pid;
    fields.data[1] = pipefd[0];
    return 0;
}

int64_t silly_ocsp_read(int64_t fd, OcspOutput output) {
    ssize_t n = read((int)fd, output.data, (size_t)output.len);
    if (n < 0) {
        return (errno == EAGAIN || errno == EINTR) ? -2 : -1;
    }
    return n;
}

int64_t silly_ocsp_close(int64_t fd) {
    return close((int)fd);
}

int64_t silly_ocsp_terminate(int64_t pid) {
    if (pid <= 0) {
        return -1;
    }
    return kill(-(pid_t)pid, SIGTERM);
}

int64_t silly_ocsp_kill(int64_t pid) {
    if (pid <= 0) {
        return -1;
    }
    return kill(-(pid_t)pid, SIGKILL);
}

int64_t silly_ocsp_reap(int64_t pid) {
    siginfo_t info = { 0 };
    if (waitid(P_PID, (id_t)pid, &info, WEXITED | WNOHANG | WNOWAIT) == -1) {
        return errno == EINTR ? 0 : 2;
    }
    if (info.si_pid == 0) {
        return 0;
    }
    kill(-(pid_t)pid, SIGKILL);
    int status = 0;
    pid_t result = waitpid((pid_t)pid, &status, WNOHANG);
    if (!result || (result < 0 && errno == EINTR)) {
        return 0;
    }
    if (result < 0 || !WIFEXITED(status)) {
        return 2;
    }
    if (WEXITSTATUS(status) == 0) {
        return 1;
    }
    if (WEXITSTATUS(status) == 75) {
        return 2;
    }
    return 3;
}

int64_t silly_ocsp_permanent_spawn(int64_t error) {
    return error == -ENOENT || error == -EACCES || error == -ENOEXEC || error == -ENOTDIR;
}
