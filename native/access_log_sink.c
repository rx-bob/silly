#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#elif defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <spawn.h>
#include <stdio.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

typedef struct {
    const uint8_t *data;
    int64_t len;
} AccessBytes;

#define ACCESS_SINKS_MAX 64
#define ACCESS_QUEUE_RECORDS 128
#define ACCESS_QUEUE_BYTES (1024UL * 1024UL)
#define ACCESS_RECORD_MAX (64UL * 1024UL)
#define ACCESS_PATH_MAX 1024

typedef struct {
    size_t len;
    size_t start;
} AccessRecord;

typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t available;
    pthread_t thread;
    int64_t close_deadline_ms;
    int64_t dropped;
    size_t queued_bytes;
    size_t queued_records;
    size_t record_head;
    size_t byte_head;
#ifdef SILLY_ACCESS_TEST
    size_t inject_write_short;
#endif
    int closing;
    int fd;
    int kind;
    int failed;
    int error;
    pid_t child;
#ifdef SILLY_ACCESS_TEST
    int inject_write_eintr;
    int observed_write_eintr;
    int observed_write_short;
#endif
    char key[ACCESS_PATH_MAX];
    AccessRecord records[ACCESS_QUEUE_RECORDS];
    uint8_t bytes[ACCESS_QUEUE_BYTES];
} AccessSink;

typedef struct {
    pthread_mutex_t mutex;
    int error;
    int count;
    AccessSink *sinks[ACCESS_SINKS_MAX];
#ifdef SILLY_ACCESS_TEST
    int fail_next_spawn;
#endif
} AccessRegistry;

enum { ACCESS_FILE = 1, ACCESS_UNIX = 2, ACCESS_PIPE = 3 };
enum {
    ACCESS_CONNECT_TIMEOUT_MS = 500,
    ACCESS_WAIT_WRITE_MS = 100,
    ACCESS_DRAIN_TIMEOUT_MS = 250,
    ACCESS_CHILD_POLL_NS = 10000000,
    ACCESS_CHILD_EOF_POLLS = 20,
    ACCESS_CHILD_TERM_POLLS = 10,
};

static int64_t monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return 0;
    }
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void best_effort_stderr(const char *data, size_t length) {
    struct pollfd ready = {.fd = STDERR_FILENO, .events = POLLOUT};
    if (poll(&ready, 1, 0) <= 0 || !((unsigned int)ready.revents & (unsigned int)POLLOUT)) {
        return;
    }
    sigset_t blocked;
    sigset_t previous;
    sigset_t pending;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &blocked, &previous);
    sigpending(&pending);
    int was_pending = sigismember(&pending, SIGPIPE);
    ssize_t written = write(STDERR_FILENO, data, length);
    if (written < 0 && errno == EPIPE && !was_pending) {
        sigpending(&pending);
        if (sigismember(&pending, SIGPIPE)) {
            int delivered;
            sigwait(&blocked, &delivered);
        }
    }
    pthread_sigmask(SIG_SETMASK, &previous, NULL);
}

static int close_deadline_passed(AccessSink *sink) {
    pthread_mutex_lock(&sink->mutex);
    int expired =
        sink->closing && sink->close_deadline_ms > 0 && monotonic_ms() >= sink->close_deadline_ms;
    pthread_mutex_unlock(&sink->mutex);
    return expired;
}

static int set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD, 0);
    return flags >= 0 &&
           fcntl(fd, F_SETFD, (int)((unsigned int)flags | (unsigned int)FD_CLOEXEC)) >= 0;
}

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    return flags >= 0 &&
           fcntl(fd, F_SETFL, (int)((unsigned int)flags | (unsigned int)O_NONBLOCK)) >= 0;
}

static void record_failure(AccessSink *sink, int error) {
    pthread_mutex_lock(&sink->mutex);
    sink->failed = 1;
    if (!sink->error) {
        sink->error = EIO;
        if (error) {
            sink->error = error;
        }
    }
    pthread_mutex_unlock(&sink->mutex);
}

static int close_with_error(int fd, int error) {
    close(fd);
    errno = error;
    return -1;
}

static int close_pipe_with_error(const int fds[2], int error) {
    close(fds[0]);
    return close_with_error(fds[1], error);
}

static int open_pipe(int fds[2]) {
#if defined(__linux__)
    if (pipe2(fds, O_CLOEXEC) < 0) {
        return -1;
    }
#else
    if (pipe(fds) < 0) {
        return -1;
    }
    if (!set_cloexec(fds[0]) || !set_cloexec(fds[1])) {
        return close_pipe_with_error(fds, errno);
    }
#endif
#ifdef F_SETNOSIGPIPE
    if (fcntl(fds[1], F_SETNOSIGPIPE, 1) < 0) {
        return close_pipe_with_error(fds, errno);
    }
#endif
    if (!set_nonblocking(fds[1])) {
        return close_pipe_with_error(fds, errno);
    }
    return 0;
}

static int spawn_pipe_child(const char *command, const int fds[2], pid_t *child) {
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
    int error = posix_spawn_file_actions_init(&actions);
    if (error != 0) {
        return error;
    }
    error = posix_spawn_file_actions_adddup2(&actions, fds[0], STDIN_FILENO);
    if (!error) {
        error = posix_spawn_file_actions_addclose(&actions, fds[0]);
    }
    if (!error) {
        error = posix_spawn_file_actions_addclose(&actions, fds[1]);
    }
    if (!error) {
        error = posix_spawnattr_init(&attributes);
    }
    if (error) {
        posix_spawn_file_actions_destroy(&actions);
        return error;
    }
#ifdef POSIX_SPAWN_SETPGROUP
    error = posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP);
    if (!error) {
        error = posix_spawnattr_setpgroup(&attributes, 0);
    }
#endif
    char *const argv[] = {(char *)"sh", (char *)"-c", (char *)command, NULL};
    if (!error) {
        error = posix_spawn(child, "/bin/sh", &actions, &attributes, argv, environ);
    }
    posix_spawnattr_destroy(&attributes);
    posix_spawn_file_actions_destroy(&actions);
    return error;
}

static int open_command(AccessSink *sink) {
    if (sink->key[1] == '\0') {
        errno = EINVAL;
        return -1;
    }
    int fds[2];
    if (open_pipe(fds) != 0) {
        return -1;
    }
    int error = spawn_pipe_child(sink->key + 1, fds, &sink->child);
    if (error) {
        return close_pipe_with_error(fds, error);
    }
    close(fds[0]);
    sink->kind = ACCESS_PIPE;
    return fds[1];
}

static int wait_writable(int fd) {
    struct pollfd ready = {.fd = fd, .events = POLLOUT};
    int result;
    do {
        result = poll(&ready, 1, ACCESS_WAIT_WRITE_MS);
    } while (result < 0 && errno == EINTR);
    if (result > 0 && ((unsigned int)ready.revents &
                       ((unsigned int)POLLERR | (unsigned int)POLLHUP | (unsigned int)POLLNVAL))) {
        errno = EPIPE;
        return -1;
    }
    return result;
}

static int connect_unix(int fd, const struct sockaddr_un *address) {
    if (connect(fd, (const struct sockaddr *)address, sizeof *address) == 0) {
        return 0;
    }
    if (errno != EINPROGRESS && errno != EAGAIN) {
        return errno;
    }
    struct pollfd wait = {.fd = fd, .events = POLLOUT};
    int ready;
    do {
        ready = poll(&wait, 1, ACCESS_CONNECT_TIMEOUT_MS);
    } while (ready < 0 && errno == EINTR);
    if (ready < 0) {
        return errno;
    }
    if (ready == 0) {
        return ETIMEDOUT;
    }
    int socket_error = 0;
    socklen_t error_size = sizeof socket_error;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &error_size) < 0) {
        return errno;
    }
    return socket_error;
}

static int open_unix(AccessSink *sink) {
    size_t length = strlen(sink->key);
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (length >= sizeof address.sun_path) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    if (!set_cloexec(fd) || !set_nonblocking(fd)) {
        return close_with_error(fd, errno);
    }
#ifdef SO_NOSIGPIPE
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one) < 0) {
        return close_with_error(fd, errno);
    }
#endif
    memcpy(address.sun_path, sink->key, length + 1);
    int error = connect_unix(fd, &address);
    if (error) {
        return close_with_error(fd, error);
    }
    sink->kind = ACCESS_UNIX;
    return fd;
}

static int open_file(AccessSink *sink) {
    struct stat status;
    int fd = open(sink->key, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NONBLOCK, 0644);
    if (fd < 0) {
        return -1;
    }
    if (fstat(fd, &status) < 0) {
        return close_with_error(fd, errno);
    }
    if (!S_ISREG(status.st_mode)) {
        return close_with_error(fd, EINVAL);
    }
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 ||
        fcntl(fd, F_SETFL, (int)((unsigned int)flags & ~(unsigned int)O_NONBLOCK)) < 0) {
        return close_with_error(fd, errno);
    }
    sink->kind = ACCESS_FILE;
    return fd;
}

static int open_destination(AccessSink *sink) {
    if (sink->key[0] == '|') {
        return open_command(sink);
    }
    struct stat status;
    if (stat(sink->key, &status) == 0) {
        if (S_ISSOCK(status.st_mode)) {
            return open_unix(sink);
        }
        if (!S_ISREG(status.st_mode)) {
            errno = EINVAL;
            if (S_ISDIR(status.st_mode)) {
                errno = EISDIR;
            }
            return -1;
        }
    }
    return open_file(sink);
}

static ssize_t sink_file_write(AccessSink *sink, const uint8_t *data, size_t length) {
#ifdef SILLY_ACCESS_TEST
    pthread_mutex_lock(&sink->mutex);
    if (sink->inject_write_eintr > 0) {
        sink->inject_write_eintr--;
        sink->observed_write_eintr++;
        pthread_mutex_unlock(&sink->mutex);
        errno = EINTR;
        return -1;
    }
    if (sink->inject_write_short > 0 && length > sink->inject_write_short) {
        length = sink->inject_write_short;
        sink->inject_write_short = 0;
        sink->observed_write_short++;
    }
    pthread_mutex_unlock(&sink->mutex);
#endif
    return write(sink->fd, data, length);
}

static ssize_t write_span(AccessSink *sink, const uint8_t *data, size_t length) {
    if (sink->kind == ACCESS_UNIX) {
#ifdef MSG_NOSIGNAL
        return send(sink->fd, data, length, MSG_NOSIGNAL);
#else
        return send(sink->fd, data, length, 0);
#endif
    }
    if (sink->kind == ACCESS_FILE) {
        return sink_file_write(sink, data, length);
    }
    return write(sink->fd, data, length);
}

static int retry_write(AccessSink *sink, int error) {
    if (error == EINTR) {
        return 1;
    }
    if (sink->kind == ACCESS_FILE || (error != EAGAIN && error != EWOULDBLOCK)) {
        return 0;
    }
    if (close_deadline_passed(sink)) {
        errno = ETIMEDOUT;
        return 0;
    }
    return wait_writable(sink->fd) >= 0;
}

static int write_record(AccessSink *sink, AccessRecord record) {
    size_t offset = 0;
    while (offset < record.len) {
        size_t start = (record.start + offset) % ACCESS_QUEUE_BYTES;
        size_t span = record.len - offset;
        if (span > ACCESS_QUEUE_BYTES - start) {
            span = ACCESS_QUEUE_BYTES - start;
        }
        ssize_t written = write_span(sink, sink->bytes + start, span);
        if (written > 0) {
            offset += (size_t)written;
            continue;
        }
        if (written < 0 && retry_write(sink, errno)) {
            continue;
        }
        record_failure(sink, errno);
        return 0;
    }
    return 1;
}

static void *sink_worker(void *arg) {
    AccessSink *sink = arg;
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &blocked, NULL);
    for (;;) {
        pthread_mutex_lock(&sink->mutex);
        while (sink->queued_records == 0 && !sink->closing) {
            pthread_cond_wait(&sink->available, &sink->mutex);
        }
        if (sink->closing && sink->close_deadline_ms > 0 &&
            monotonic_ms() >= sink->close_deadline_ms) {
            pthread_mutex_unlock(&sink->mutex);
            break;
        }
        if (sink->queued_records == 0 && sink->closing) {
            pthread_mutex_unlock(&sink->mutex);
            break;
        }
        AccessRecord record = sink->records[sink->record_head];
        int failed = sink->failed;
        pthread_mutex_unlock(&sink->mutex);
        if (!failed) {
            write_record(sink, record);
        }
        pthread_mutex_lock(&sink->mutex);
        sink->queued_bytes -= record.len;
        sink->byte_head = (sink->byte_head + record.len) % ACCESS_QUEUE_BYTES;
        sink->record_head = (sink->record_head + 1) % ACCESS_QUEUE_RECORDS;
        sink->queued_records--;
        if (sink->failed) {
            sink->dropped++;
        }
        pthread_mutex_unlock(&sink->mutex);
    }
    return NULL;
}

int64_t silly_access_log_registry_create(void) {
    AccessRegistry *registry = calloc(1, sizeof *registry);
    if (!registry) {
        return 0;
    }
    if (pthread_mutex_init(&registry->mutex, NULL) != 0) {
        free(registry);
        return 0;
    }
    return (int64_t)(uintptr_t)registry;
}

static pid_t wait_child(pid_t child, int attempts) {
    const struct timespec interval = {0, ACCESS_CHILD_POLL_NS};
    for (int i = 0; i < attempts; i++) {
        pid_t result = waitpid(child, NULL, WNOHANG);
        if (result > 0 || (result < 0 && errno != EINTR)) {
            return result;
        }
        nanosleep(&interval, NULL);
    }
    return 0;
}

static void reap_child(pid_t child) {
    if (child <= 0 || wait_child(child, ACCESS_CHILD_EOF_POLLS) != 0) {
        return;
    }
    kill(-child, SIGTERM);
    if (wait_child(child, ACCESS_CHILD_TERM_POLLS) != 0) {
        return;
    }
    kill(-child, SIGKILL);
    while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {
    }
}

static AccessSink *sink_create(AccessRegistry *registry, const char *key) {
    AccessSink *sink = calloc(1, sizeof *sink);
    if (!sink) {
        registry->error = ENOMEM;
        return NULL;
    }
    sink->fd = -1;
    sink->child = -1;
    strcpy(sink->key, key);
    int error = pthread_mutex_init(&sink->mutex, NULL);
    if (error) {
        goto release;
    }
    error = pthread_cond_init(&sink->available, NULL);
    if (error) {
        goto destroy_mutex;
    }
#ifdef SILLY_ACCESS_TEST
    if (key[0] == '|' && registry->fail_next_spawn) {
        registry->fail_next_spawn = 0;
        error = EIO;
        goto destroy_condition;
    }
#endif
    sink->fd = open_destination(sink);
    if (sink->fd < 0) {
        error = errno;
        goto destroy_condition;
    }
    error = pthread_create(&sink->thread, NULL, sink_worker, sink);
    if (error) {
        close(sink->fd);
        reap_child(sink->child);
        goto destroy_condition;
    }
    return sink;

destroy_condition:
    pthread_cond_destroy(&sink->available);
destroy_mutex:
    pthread_mutex_destroy(&sink->mutex);
release:
    free(sink);
    registry->error = error;
    return NULL;
}

int64_t silly_access_log_sink_open(int64_t raw, AccessBytes path) {
    AccessRegistry *registry = (AccessRegistry *)(uintptr_t)raw;
    if (!registry || !path.data || path.len <= 0 || path.len >= ACCESS_PATH_MAX ||
        memchr(path.data, 0, (size_t)path.len)) {
        if (registry) {
            pthread_mutex_lock(&registry->mutex);
            registry->error = EINVAL;
            pthread_mutex_unlock(&registry->mutex);
        }
        errno = EINVAL;
        return 0;
    }
    char key[ACCESS_PATH_MAX];
    memcpy(key, path.data, (size_t)path.len);
    key[path.len] = 0;
    pthread_mutex_lock(&registry->mutex);
    for (int i = 0; i < registry->count; i++) {
        if (strcmp(registry->sinks[i]->key, key) == 0) {
            pthread_mutex_unlock(&registry->mutex);
            return i + 1;
        }
    }
    if (registry->count >= ACCESS_SINKS_MAX) {
        registry->error = ENOSPC;
        pthread_mutex_unlock(&registry->mutex);
        errno = ENOSPC;
        return 0;
    }
    AccessSink *sink = sink_create(registry, key);
    if (!sink) {
        pthread_mutex_unlock(&registry->mutex);
        return 0;
    }
    registry->sinks[registry->count++] = sink;
    int64_t id = registry->count;
    pthread_mutex_unlock(&registry->mutex);
    return id;
}

int32_t silly_access_log_registry_error(int64_t raw) {
    AccessRegistry *registry = (AccessRegistry *)(uintptr_t)raw;
    if (!registry) {
        return EINVAL;
    }
    pthread_mutex_lock(&registry->mutex);
    int error = registry->error;
    pthread_mutex_unlock(&registry->mutex);
    return error;
}

int32_t silly_access_log_sink_enqueue(int64_t raw, int64_t id, AccessBytes bytes) {
    AccessRegistry *registry = (AccessRegistry *)(uintptr_t)raw;
    if (!registry || id <= 0 || id > ACCESS_SINKS_MAX) {
        return 0;
    }
    pthread_mutex_lock(&registry->mutex);
    AccessSink *sink = NULL;
    if (id <= registry->count) {
        sink = registry->sinks[id - 1];
    }
    pthread_mutex_unlock(&registry->mutex);
    if (!sink) {
        return 0;
    }
    if (!bytes.data || bytes.len <= 0 || (uint64_t)bytes.len > ACCESS_RECORD_MAX) {
        pthread_mutex_lock(&sink->mutex);
        sink->dropped++;
        pthread_mutex_unlock(&sink->mutex);
        return 0;
    }
    pthread_mutex_lock(&sink->mutex);
    if (sink->closing || sink->failed || sink->queued_records >= ACCESS_QUEUE_RECORDS ||
        sink->queued_bytes > ACCESS_QUEUE_BYTES - (size_t)bytes.len) {
        sink->dropped++;
        pthread_mutex_unlock(&sink->mutex);
        return 0;
    }
    size_t length = (size_t)bytes.len;
    size_t start = (sink->byte_head + sink->queued_bytes) % ACCESS_QUEUE_BYTES;
    size_t first = length;
    if (first > ACCESS_QUEUE_BYTES - start) {
        first = ACCESS_QUEUE_BYTES - start;
    }
    memcpy(sink->bytes + start, bytes.data, first);
    memcpy(sink->bytes, bytes.data + first, length - first);
    size_t index = (sink->record_head + sink->queued_records) % ACCESS_QUEUE_RECORDS;
    sink->records[index] = (AccessRecord){.len = length, .start = start};
    sink->queued_records++;
    sink->queued_bytes += length;
    pthread_cond_signal(&sink->available);
    pthread_mutex_unlock(&sink->mutex);
    return 1;
}

#ifdef SILLY_ACCESS_TEST
void silly_access_log_test_fail_next_spawn(int64_t raw) {
    AccessRegistry *registry = (AccessRegistry *)(uintptr_t)raw;
    registry->fail_next_spawn = 1;
}

void silly_access_log_test_inject_file_writes(int64_t raw, int64_t id, int eintr_count,
                                              size_t short_count) {
    AccessRegistry *registry = (AccessRegistry *)(uintptr_t)raw;
    AccessSink *sink = registry->sinks[id - 1];
    pthread_mutex_lock(&sink->mutex);
    sink->inject_write_eintr = eintr_count;
    sink->inject_write_short = short_count;
    pthread_mutex_unlock(&sink->mutex);
}

int silly_access_log_test_write_faults_seen(int64_t raw, int64_t id) {
    AccessRegistry *registry = (AccessRegistry *)(uintptr_t)raw;
    AccessSink *sink = registry->sinks[id - 1];
    pthread_mutex_lock(&sink->mutex);
    int seen = 0;
    if (sink->observed_write_eintr) {
        seen += 1;
    }
    if (sink->observed_write_short) {
        seen += 2;
    }
    pthread_mutex_unlock(&sink->mutex);
    return seen;
}
#endif

static void sink_close(AccessSink *sink) {
    pthread_mutex_lock(&sink->mutex);
    sink->closing = 1;
    sink->close_deadline_ms = monotonic_ms() + ACCESS_DRAIN_TIMEOUT_MS;
    pthread_cond_broadcast(&sink->available);
    pthread_mutex_unlock(&sink->mutex);
    pthread_join(sink->thread, NULL);
    if (sink->fd >= 0) {
        close(sink->fd);
    }
    reap_child(sink->child);
    sink->dropped += (int64_t)sink->queued_records;
    if (sink->dropped > 0) {
        char notice[160];
        const char *suffix = "";
        if (sink->error) {
            suffix = " after write failure";
        }
        int length = snprintf(notice, sizeof notice,
                              "silly: access log sink dropped %lld complete records%s\n",
                              (long long)sink->dropped, suffix);
        if (length > 0 && length < (int)sizeof notice) {
            best_effort_stderr(notice, (size_t)length);
        }
    }
    pthread_cond_destroy(&sink->available);
    pthread_mutex_destroy(&sink->mutex);
    free(sink);
}

void silly_access_log_registry_close(int64_t raw) {
    AccessRegistry *registry = (AccessRegistry *)(uintptr_t)raw;
    if (!registry) {
        return;
    }
    for (int i = 0; i < registry->count; i++) {
        sink_close(registry->sinks[i]);
    }
    pthread_mutex_destroy(&registry->mutex);
    free(registry);
}
