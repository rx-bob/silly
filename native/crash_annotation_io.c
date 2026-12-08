#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif

#include "crash_fd.h"
#include <inttypes.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>

#define SILLY_CRASH_IMAGE_LIMIT 4096
#define SILLY_CRASH_SYMBOL_LIMIT 1024

struct crash_bytes {
    const uint8_t *data;
    int64_t len;
};

struct crash_buffer {
    uint8_t *data;
    int64_t len;
};

extern char **environ;

int64_t silly_crash_read_line(struct crash_buffer output) {
    if (output.data == NULL || output.len < 2 || output.len > 4096) {
        return -EINVAL;
    }
    size_t used = 0;
    for (;;) {
        uint8_t byte = 0;
        ssize_t amount = read(STDIN_FILENO, &byte, 1U);
        if (amount == 0) {
            return (int64_t)used;
        }
        if (amount < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -(int64_t)errno;
        }
        if (used == (size_t)output.len) {
            return -EOVERFLOW;
        }
        output.data[used++] = byte;
        if (byte == '\n') {
            return (int64_t)used;
        }
    }
}

int64_t silly_crash_symbolize(
    struct crash_bytes image, uint64_t base, uint64_t address, struct crash_buffer output) {
    if (image.data == NULL || image.len <= 0 || image.len >= SILLY_CRASH_IMAGE_LIMIT ||
        memchr(image.data, '\0', (size_t)image.len) != NULL || output.data == NULL ||
        output.len <= 1 || output.len > SILLY_CRASH_SYMBOL_LIMIT) {
        return -EINVAL;
    }
    char executable[SILLY_CRASH_IMAGE_LIMIT];
    memcpy(executable, image.data, (size_t)image.len);
    executable[image.len] = '\0';
    char address_argument[2U * sizeof(uintptr_t) + 3U];
    char base_argument[2U * sizeof(uintptr_t) + 3U];
    (void)snprintf(base_argument, sizeof(base_argument), "0x%" PRIx64, base);
#if defined(__APPLE__)
    (void)snprintf(address_argument, sizeof(address_argument), "0x%" PRIx64, address);
#else
    uint64_t relative = address;
    if (address >= base) {
        relative = address - base;
    }
    (void)snprintf(address_argument, sizeof(address_argument), "0x%" PRIx64, relative);
#endif
    int pipe_fds[2] = { -1, -1 };
    if (pipe(pipe_fds) < 0) {
        return -(int64_t)errno;
    }
    int error = 0;
    if (crash_fd_cloexec(pipe_fds[0]) < 0 || crash_fd_cloexec(pipe_fds[1]) < 0) {
        error = errno;
        crash_fd_close_pair(pipe_fds);
        return -(int64_t)error;
    }
    posix_spawn_file_actions_t actions;
    error = posix_spawn_file_actions_init(&actions);
    if (error != 0) {
        crash_fd_close_pair(pipe_fds);
        return -(int64_t)error;
    }
    error = posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    if (error == 0) {
        error = posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    }
    if (error == 0) {
        error = posix_spawn_file_actions_adddup2(&actions, pipe_fds[1], STDOUT_FILENO);
    }
    if (error == 0) {
        error = posix_spawn_file_actions_addclose(&actions, pipe_fds[0]);
    }
    if (error == 0) {
        error = posix_spawn_file_actions_addclose(&actions, pipe_fds[1]);
    }
    pid_t child = -1;
    if (error == 0) {
#if defined(__APPLE__)
        char *arguments[] = { (char *)"atos", (char *)"-o", executable, (char *)"-l", base_argument,
            address_argument, NULL };
        error = posix_spawnp(&child, "atos", &actions, NULL, arguments, environ);
#else
        char *arguments[] = { (char *)"addr2line", (char *)"-f", (char *)"-C", (char *)"-e",
            executable, address_argument, NULL };
        error = posix_spawnp(&child, "addr2line", &actions, NULL, arguments, environ);
#endif
    }
    (void)posix_spawn_file_actions_destroy(&actions);
    (void)close(pipe_fds[1]);
    if (error != 0) {
        (void)close(pipe_fds[0]);
        return -(int64_t)error;
    }
    size_t used = 0;
    while (used < (size_t)output.len - 1U) {
        ssize_t amount = read(pipe_fds[0], output.data + used, (size_t)output.len - used - 1U);
        if (amount > 0) {
            used += (size_t)amount;
            continue;
        }
        if (amount < 0 && errno == EINTR) {
            continue;
        }
        if (amount < 0) {
            error = errno;
        }
        break;
    }
    (void)close(pipe_fds[0]);
    while (waitpid(child, NULL, 0) < 0) {
        if (errno != EINTR) {
            return -(int64_t)errno;
        }
    }
    if (error != 0) {
        return -(int64_t)error;
    }
    output.data[used] = 0;
    return (int64_t)used;
}
