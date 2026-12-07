#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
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

#ifdef SILLY_ACCESS_TEST
static int fail_next_spawn;
static int inject_write_eintr;
static size_t inject_write_short;
static int observed_write_eintr;
static int observed_write_short;
void silly_access_log_test_fail_next_spawn(void) { fail_next_spawn = 1; }
void silly_access_log_test_inject_file_writes(int eintr_count, size_t short_count) {
    inject_write_eintr = eintr_count;
    inject_write_short = short_count;
    observed_write_eintr = 0;
    observed_write_short = 0;
}
int silly_access_log_test_write_faults_seen(void) {
    return (observed_write_eintr ? 1 : 0) | (observed_write_short ? 2 : 0);
}
static ssize_t test_file_write(int fd, const void *data, size_t length) {
    if (inject_write_eintr > 0) {
        inject_write_eintr--;
        observed_write_eintr++;
        errno = EINTR;
        return -1;
    }
    if (inject_write_short > 0 && length > inject_write_short) {
        length = inject_write_short;
        inject_write_short = 0;
        observed_write_short++;
    }
    return write(fd, data, length);
}
#define SINK_FILE_WRITE(fd, data, length) test_file_write(fd, data, length)
#else
#define SINK_FILE_WRITE(fd, data, length) write(fd, data, length)
#endif

typedef struct { const uint8_t *data; int64_t len; } access_bytes;

#define ACCESS_SINKS_MAX 64
#define ACCESS_QUEUE_RECORDS 128
#define ACCESS_QUEUE_BYTES (1024u * 1024u)
#define ACCESS_RECORD_MAX (64u * 1024u)
#define ACCESS_PATH_MAX 1024

typedef struct access_record {
    struct access_record *next;
    size_t len;
    size_t offset;
    uint8_t data[];
} access_record;

typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t available;
    pthread_t thread;
    int thread_started;
    int closing;
    int fd;
    int kind;
    int failed;
    int error;
    int64_t close_deadline_ms;
    int64_t dropped;
    pid_t child;
    size_t queued_bytes;
    size_t queued_records;
    access_record *head;
    access_record *tail;
    char key[ACCESS_PATH_MAX];
} access_sink;

typedef struct {
    pthread_mutex_t mutex;
    int error;
    int count;
    access_sink *sinks[ACCESS_SINKS_MAX];
} access_registry;

enum { ACCESS_FILE = 1, ACCESS_UNIX = 2, ACCESS_PIPE = 3 };

static int64_t monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void best_effort_stderr(const char *data, size_t length) {
    struct pollfd ready = { .fd = STDERR_FILENO, .events = POLLOUT };
    if (poll(&ready, 1, 0) <= 0 || !(ready.revents & POLLOUT)) return;
    sigset_t blocked, previous, pending;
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

static int close_deadline_passed(access_sink *sink) {
    pthread_mutex_lock(&sink->mutex);
    int expired = sink->closing && sink->close_deadline_ms > 0 && monotonic_ms() >= sink->close_deadline_ms;
    pthread_mutex_unlock(&sink->mutex);
    return expired;
}

static int set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD, 0);
    return flags >= 0 && fcntl(fd, F_SETFD, flags | FD_CLOEXEC) >= 0;
}

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) >= 0;
}

static void record_failure(access_sink *sink, int error) {
    pthread_mutex_lock(&sink->mutex);
    sink->failed = 1;
    if (!sink->error) sink->error = error ? error : EIO;
    pthread_mutex_unlock(&sink->mutex);
}

static int open_destination(const char *key, int *kind, pid_t *child) {
    struct stat status;
    *child = -1;
    if (key[0] == '|') {
        int fds[2];
        if (key[1] == '\0') { errno = EINVAL; return -1; }
#ifdef SILLY_ACCESS_TEST
        if (fail_next_spawn) { fail_next_spawn = 0; errno = EIO; return -1; }
#endif
#if defined(__linux__)
        if (pipe2(fds, O_CLOEXEC) < 0) return -1;
#else
        if (pipe(fds) < 0) return -1;
        if (!set_cloexec(fds[0]) || !set_cloexec(fds[1])) {
            int e = errno; close(fds[0]); close(fds[1]); errno = e; return -1;
        }
#endif
        // On Darwin, suppress SIGPIPE on the pipe descriptor itself: the
        // runtime's other threads need not inherit the sink worker's mask.
#ifdef F_SETNOSIGPIPE
        if (fcntl(fds[1], F_SETNOSIGPIPE, 1) < 0) {
            int e = errno; close(fds[0]); close(fds[1]); errno = e; return -1;
        }
#endif
        if (!set_nonblocking(fds[1])) {
            int e = errno; close(fds[0]); close(fds[1]); errno = e; return -1;
        }
        posix_spawn_file_actions_t actions;
        posix_spawnattr_t attributes;
        int spawn_error = posix_spawn_file_actions_init(&actions);
        int actions_ready = spawn_error == 0;
        if (!spawn_error) spawn_error = posix_spawn_file_actions_adddup2(&actions, fds[0], STDIN_FILENO);
        if (!spawn_error) spawn_error = posix_spawn_file_actions_addclose(&actions, fds[0]);
        if (!spawn_error) spawn_error = posix_spawn_file_actions_addclose(&actions, fds[1]);
        if (!spawn_error) spawn_error = posix_spawnattr_init(&attributes);
        int attributes_ready = spawn_error == 0;
#ifdef POSIX_SPAWN_SETPGROUP
        if (!spawn_error) spawn_error = posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP);
        if (!spawn_error) spawn_error = posix_spawnattr_setpgroup(&attributes, 0);
#endif
        pid_t pid = -1;
        char *const argv[] = { (char *)"sh", (char *)"-c", (char *)(key + 1), NULL };
        if (!spawn_error) spawn_error = posix_spawn(&pid, "/bin/sh", &actions, &attributes, argv, environ);
        if (actions_ready) posix_spawn_file_actions_destroy(&actions);
        if (attributes_ready) posix_spawnattr_destroy(&attributes);
        if (spawn_error) { close(fds[0]); close(fds[1]); errno = spawn_error; return -1; }
        close(fds[0]);
        *kind = ACCESS_PIPE;
        *child = pid;
        return fds[1];
    }
    if (stat(key, &status) == 0 && S_ISSOCK(status.st_mode)) {
        if (strlen(key) >= sizeof(((struct sockaddr_un *)0)->sun_path)) { errno = ENAMETOOLONG; return -1; }
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        if (!set_cloexec(fd)) { int e = errno; close(fd); errno = e; return -1; }
#ifdef SO_NOSIGPIPE
        int one = 1;
        if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one) < 0) { int e = errno; close(fd); errno = e; return -1; }
#endif
        struct sockaddr_un address;
        memset(&address, 0, sizeof address);
        address.sun_family = AF_UNIX;
        memcpy(address.sun_path, key, strlen(key) + 1);
        if (!set_nonblocking(fd)) { int e = errno; close(fd); errno = e; return -1; }
        if (connect(fd, (struct sockaddr *)&address, sizeof address) < 0) {
            if (errno != EINPROGRESS && errno != EAGAIN) {
                int e = errno; close(fd); errno = e; return -1;
            }
            struct pollfd wait = { .fd = fd, .events = POLLOUT };
            int ready;
            do { ready = poll(&wait, 1, 500); } while (ready < 0 && errno == EINTR);
            if (ready <= 0) { int e = ready == 0 ? ETIMEDOUT : errno; close(fd); errno = e; return -1; }
            int socket_error = 0;
            socklen_t error_size = sizeof socket_error;
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &error_size) < 0 || socket_error) {
                int e = socket_error ? socket_error : errno; close(fd); errno = e; return -1;
            }
        }
        *kind = ACCESS_UNIX;
        return fd;
    }
    if (stat(key, &status) == 0 && !S_ISREG(status.st_mode)) {
        errno = S_ISDIR(status.st_mode) ? EISDIR : EINVAL; return -1;
    }
    int fd = open(key, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NONBLOCK, 0644);
    if (fd < 0) return -1;
    if (fstat(fd, &status) < 0 || !S_ISREG(status.st_mode)) {
        int e = errno ? errno : EINVAL; close(fd); errno = e; return -1;
    }
    int flags = fcntl(fd, F_GETFL);
    if (flags >= 0) fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    *kind = ACCESS_FILE;
    return fd;
}

static int write_record(access_sink *sink, access_record *record) {
    while (record->offset < record->len) {
        ssize_t written;
        if (sink->kind == ACCESS_UNIX) {
#ifdef MSG_NOSIGNAL
            written = send(sink->fd, record->data + record->offset, record->len - record->offset, MSG_NOSIGNAL);
#else
            written = send(sink->fd, record->data + record->offset, record->len - record->offset, 0);
#endif
        } else if (sink->kind == ACCESS_FILE) {
            // The sink thread keeps SIGPIPE blocked for its entire lifetime.
            written = SINK_FILE_WRITE(sink->fd, record->data + record->offset,
                record->len - record->offset);
        } else {
            // The sink thread keeps SIGPIPE blocked for its entire lifetime.
            written = write(sink->fd, record->data + record->offset, record->len - record->offset);
        }
        if (written > 0) { record->offset += (size_t)written; continue; }
        if (written < 0 && errno == EINTR) continue;
        if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && sink->kind != ACCESS_FILE) {
            if (close_deadline_passed(sink)) { record_failure(sink, ETIMEDOUT); return 0; }
            struct pollfd pfd = { .fd = sink->fd, .events = POLLOUT };
            int ready;
            do { ready = poll(&pfd, 1, 100); } while (ready < 0 && errno == EINTR);
            if (ready > 0 && !(pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) continue;
            if (ready == 0) continue;
            errno = EPIPE;
        }
        record_failure(sink, errno);
        return 0;
    }
    return 1;
}

static void *sink_worker(void *arg) {
    access_sink *sink = arg;
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &blocked, NULL);
    for (;;) {
        pthread_mutex_lock(&sink->mutex);
        while (!sink->head && !sink->closing) pthread_cond_wait(&sink->available, &sink->mutex);
        if (sink->closing && sink->close_deadline_ms > 0 && monotonic_ms() >= sink->close_deadline_ms) {
            pthread_mutex_unlock(&sink->mutex);
            break;
        }
        if (!sink->head && sink->closing) { pthread_mutex_unlock(&sink->mutex); break; }
        access_record *record = sink->head;
        sink->head = record->next;
        if (!sink->head) sink->tail = NULL;
        int failed = sink->failed;
        pthread_mutex_unlock(&sink->mutex);
        if (!failed) write_record(sink, record);
        pthread_mutex_lock(&sink->mutex);
        sink->queued_bytes -= record->len;
        sink->queued_records--;
        if (sink->failed) sink->dropped++;
        pthread_mutex_unlock(&sink->mutex);
        free(record);
    }
    return NULL;
}

int64_t silly_access_log_registry_create(void) {
    access_registry *registry = calloc(1, sizeof *registry);
    if (!registry) return 0;
    if (pthread_mutex_init(&registry->mutex, NULL) != 0) { free(registry); return 0; }
    return (int64_t)(uintptr_t)registry;
}

int64_t silly_access_log_sink_open(int64_t raw, access_bytes path) {
    access_registry *registry = (access_registry *)(uintptr_t)raw;
    if (!registry || !path.data || path.len <= 0 || path.len >= ACCESS_PATH_MAX || memchr(path.data, 0, (size_t)path.len)) {
        if (registry) { pthread_mutex_lock(&registry->mutex); registry->error = EINVAL; pthread_mutex_unlock(&registry->mutex); }
        errno = EINVAL; return 0;
    }
    char key[ACCESS_PATH_MAX];
    memcpy(key, path.data, (size_t)path.len); key[path.len] = 0;
    pthread_mutex_lock(&registry->mutex);
    for (int i = 0; i < registry->count; i++) {
        if (strcmp(registry->sinks[i]->key, key) == 0) { pthread_mutex_unlock(&registry->mutex); return i + 1; }
    }
    if (registry->count >= ACCESS_SINKS_MAX) { registry->error = ENOSPC; pthread_mutex_unlock(&registry->mutex); errno = ENOSPC; return 0; }
    access_sink *sink = calloc(1, sizeof *sink);
    if (!sink) { registry->error = ENOMEM; pthread_mutex_unlock(&registry->mutex); return 0; }
    sink->fd = -1;
    sink->child = -1;
    strcpy(sink->key, key);
    int init_error = pthread_mutex_init(&sink->mutex, NULL);
    if (init_error != 0) {
        registry->error = init_error; free(sink); pthread_mutex_unlock(&registry->mutex); return 0;
    }
    init_error = pthread_cond_init(&sink->available, NULL);
    if (init_error != 0) {
        registry->error = init_error; pthread_mutex_destroy(&sink->mutex); free(sink);
        pthread_mutex_unlock(&registry->mutex); return 0;
    }
    sink->fd = open_destination(key, &sink->kind, &sink->child);
    if (sink->fd < 0) { registry->error = errno; pthread_cond_destroy(&sink->available); pthread_mutex_destroy(&sink->mutex); free(sink); pthread_mutex_unlock(&registry->mutex); return 0; }
    int rc = pthread_create(&sink->thread, NULL, sink_worker, sink);
    if (rc != 0) { registry->error = rc; close(sink->fd); if (sink->child > 0) { kill(-sink->child, SIGTERM); waitpid(sink->child, NULL, 0); } pthread_cond_destroy(&sink->available); pthread_mutex_destroy(&sink->mutex); free(sink); pthread_mutex_unlock(&registry->mutex); return 0; }
    sink->thread_started = 1;
    registry->sinks[registry->count++] = sink;
    int64_t id = registry->count;
    pthread_mutex_unlock(&registry->mutex);
    return id;
}

int32_t silly_access_log_registry_error(int64_t raw) {
    access_registry *registry = (access_registry *)(uintptr_t)raw;
    if (!registry) return EINVAL;
    pthread_mutex_lock(&registry->mutex);
    int error = registry->error;
    pthread_mutex_unlock(&registry->mutex);
    return error;
}

int32_t silly_access_log_sink_enqueue(int64_t raw, int64_t id, access_bytes bytes) {
    access_registry *registry = (access_registry *)(uintptr_t)raw;
    if (!registry || id <= 0 || id > ACCESS_SINKS_MAX) return 0;
    pthread_mutex_lock(&registry->mutex);
    access_sink *sink = id <= registry->count ? registry->sinks[id - 1] : NULL;
    pthread_mutex_unlock(&registry->mutex);
    if (!sink) return 0;
    if (!bytes.data || bytes.len <= 0 || (uint64_t)bytes.len > ACCESS_RECORD_MAX) {
        pthread_mutex_lock(&sink->mutex);
        sink->dropped++;
        pthread_mutex_unlock(&sink->mutex);
        return 0;
    }
    access_record *record = malloc(sizeof *record + (size_t)bytes.len);
    if (!record) {
        pthread_mutex_lock(&sink->mutex);
        sink->dropped++;
        pthread_mutex_unlock(&sink->mutex);
        return 0;
    }
    record->next = NULL; record->len = (size_t)bytes.len; record->offset = 0;
    memcpy(record->data, bytes.data, (size_t)bytes.len);
    pthread_mutex_lock(&sink->mutex);
    if (sink->closing || sink->failed || sink->queued_records >= ACCESS_QUEUE_RECORDS ||
        sink->queued_bytes > ACCESS_QUEUE_BYTES - (size_t)bytes.len) {
        sink->dropped++;
        pthread_mutex_unlock(&sink->mutex); free(record); return 0;
    }
    if (sink->tail) sink->tail->next = record; else sink->head = record;
    sink->tail = record;
    sink->queued_records++; sink->queued_bytes += (size_t)bytes.len;
    pthread_cond_signal(&sink->available);
    pthread_mutex_unlock(&sink->mutex);
    return 1;
}

static void sink_close(access_sink *sink) {
    pthread_mutex_lock(&sink->mutex);
    sink->closing = 1;
    sink->close_deadline_ms = monotonic_ms() + 250;
    pthread_cond_broadcast(&sink->available);
    pthread_mutex_unlock(&sink->mutex);
    if (sink->thread_started) pthread_join(sink->thread, NULL);
    if (sink->fd >= 0) close(sink->fd);
    if (sink->child > 0) {
        int status;
        pid_t result = waitpid(sink->child, &status, WNOHANG);
        if (result == 0) {
            const struct timespec interval = {0, 10000000};
            for (int i = 0; i < 20 && (result = waitpid(sink->child, &status, WNOHANG)) == 0; i++) nanosleep(&interval, NULL);
            if (result == 0) {
                kill(-sink->child, SIGTERM);
                for (int i = 0; i < 10 && (result = waitpid(sink->child, &status, WNOHANG)) == 0; i++) nanosleep(&interval, NULL);
                if (result == 0) { kill(-sink->child, SIGKILL); waitpid(sink->child, &status, 0); }
            }
        }
    }
    access_record *record = sink->head;
    while (record) { access_record *next = record->next; sink->dropped++; free(record); record = next; }
    if (sink->dropped > 0) {
        char notice[160];
        int length = snprintf(notice, sizeof notice,
            "silly: access log sink dropped %lld complete records%s\n",
            (long long)sink->dropped, sink->error ? " after write failure" : "");
        if (length > 0 && length < (int)sizeof notice) {
            best_effort_stderr(notice, (size_t)length);
        }
    }
    pthread_cond_destroy(&sink->available);
    pthread_mutex_destroy(&sink->mutex);
    free(sink);
}

void silly_access_log_registry_close(int64_t raw) {
    access_registry *registry = (access_registry *)(uintptr_t)raw;
    if (!registry) return;
    for (int i = 0; i < registry->count; i++) sink_close(registry->sinks[i]);
    pthread_mutex_destroy(&registry->mutex);
    free(registry);
}
