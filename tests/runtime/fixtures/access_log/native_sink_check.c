#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    const uint8_t *data;
    int64_t len;
} AccessBytes;
int64_t silly_access_log_registry_create(void);
int64_t silly_access_log_sink_open(int64_t, AccessBytes);
int32_t silly_access_log_registry_error(int64_t);
int32_t silly_access_log_sink_enqueue(int64_t, int64_t, AccessBytes);
void silly_access_log_registry_close(int64_t);
void silly_access_log_test_fail_next_spawn(int64_t);
void silly_access_log_test_inject_file_writes(int64_t, int64_t, int, size_t);
int silly_access_log_test_write_faults_seen(int64_t, int64_t);

typedef struct {
    char path[108];
    size_t received;
    int stall;
} PeerFixture;

static void check(int condition, const char *message) {
    if (!condition) {
        fputs("native sink check failed: ", stderr);
        fputs(message, stderr);
        fputc('\n', stderr);
        exit(1);
    }
}

static void pause_ms(long milliseconds) {
    struct timespec remaining = {milliseconds / 1000, (milliseconds % 1000) * 1000000};
    while (nanosleep(&remaining, &remaining) < 0 && errno == EINTR) {
    }
}

static int open_fd_count(void) {
    int count = 0;
    for (int fd = 0; fd < 1024; ++fd) {
        if (fcntl(fd, F_GETFD) >= 0) {
            count++;
        }
    }
    return count;
}

static void *accept_peer(void *arg) {
    PeerFixture *fixture = arg;
    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0) {
        return (void *)1;
    }
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    strcpy(address.sun_path, fixture->path);
    unlink(fixture->path);
    if (bind(listener, (struct sockaddr *)&address, sizeof address) || listen(listener, 1)) {
        close(listener);
        return (void *)1;
    }
    int peer = accept(listener, NULL, NULL);
    close(listener);
    if (peer < 0) {
        return (void *)1;
    }
    if (!fixture->stall) {
        close(peer);
        return NULL;
    }
    pause_ms(1500);
    uint8_t bytes[4096];
    for (;;) {
        ssize_t count = read(peer, bytes, sizeof bytes);
        if (count > 0) {
            fixture->received += (size_t)count;
        } else if (count == 0) {
            break;
        } else if (errno != EINTR) {
            close(peer);
            return (void *)1;
        }
    }
    close(peer);
    return NULL;
}

static int count_text(const char *file, const char *needle) {
    FILE *stream = fopen(file, "rb");
    if (!stream) {
        return 0;
    }
    char data[4096] = {0};
    size_t count = fread(data, 1, sizeof(data) - 1, stream);
    fclose(stream);
    int matches = 0;
    for (size_t offset = 0; offset + strlen(needle) <= count;) {
        char *found = strstr(data + offset, needle);
        if (!found) {
            break;
        }
        matches++;
        offset = (size_t)(found - data) + strlen(needle);
    }
    return matches;
}

static void test_open_errors(const char *directory) {
    int64_t registry = silly_access_log_registry_create();
    check(registry != 0, "registry allocation");
    int64_t id = silly_access_log_sink_open(
        registry, (AccessBytes){(const uint8_t *)directory, (int64_t)strlen(directory)});
    check(id == 0 && silly_access_log_registry_error(registry) == EISDIR,
          "directory rejected with EISDIR");

    char socket_path[108];
    snprintf(socket_path, sizeof socket_path, "%s/stale.sock", directory);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        check(0, "create Unix listener descriptor");
        return;
    }
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    strcpy(address.sun_path, socket_path);
    check(bind(fd, (struct sockaddr *)&address, sizeof address) == 0, "create stale socket");
    close(fd);
    id = silly_access_log_sink_open(
        registry, (AccessBytes){(const uint8_t *)socket_path, (int64_t)strlen(socket_path)});
    check(id == 0 && silly_access_log_registry_error(registry) == ECONNREFUSED,
          "stale socket rejected");
    char too_long[1024];
    size_t used = strlen(directory);
    memcpy(too_long, directory, used);
    while (used + 3 + strlen("/stale.sock") < 150) {
        memcpy(too_long + used, "/./", 3);
        used += 3;
    }
    memcpy(too_long + used, "/stale.sock", strlen("/stale.sock"));
    used += strlen("/stale.sock");
    too_long[used] = '\0';
    id = silly_access_log_sink_open(registry,
                                    (AccessBytes){(const uint8_t *)too_long, (int64_t)used});
    check(id == 0 && silly_access_log_registry_error(registry) == ENAMETOOLONG,
          "overlong path rejected");
    unlink(socket_path);
    silly_access_log_registry_close(registry);
}

enum { WRAP_RECORD_BYTES = 60000, WRAP_RECORDS = 140 };

static void test_ring_wrap(const char *directory) {
    char path[256];
    snprintf(path, sizeof path, "%s/wrap", directory);
    int64_t registry = silly_access_log_registry_create();
    check(registry != 0, "wrap registry allocation");
    int64_t sink = silly_access_log_sink_open(
        registry, (AccessBytes){(const uint8_t *)path, (int64_t)strlen(path)});
    check(sink > 0, "wrap sink open");
    uint8_t record[WRAP_RECORD_BYTES];
    struct stat state;
    for (int i = 0; i < WRAP_RECORDS; ++i) {
        memset(record, i, sizeof record);
        check(silly_access_log_sink_enqueue(registry, sink, (AccessBytes){record, sizeof record}),
              "enqueue wrap record");
        off_t expected = (off_t)(i + 1) * WRAP_RECORD_BYTES;
        for (int attempt = 0; attempt < 100; ++attempt) {
            if (stat(path, &state) == 0 && state.st_size == expected) {
                break;
            }
            pause_ms(10);
        }
        check(stat(path, &state) == 0 && state.st_size == expected, "drain wrap record");
    }
    silly_access_log_registry_close(registry);
    FILE *stream = fopen(path, "rb");
    check(stream != NULL, "read wrap records");
    for (int i = 0; i < WRAP_RECORDS; ++i) {
        check(fread(record, 1, sizeof record, stream) == sizeof record, "read full wrap record");
        for (size_t j = 0; j < sizeof record; ++j) {
            check(record[j] == (uint8_t)i, "wrapped record bytes remain in enqueue order");
        }
    }
    check(fgetc(stream) == EOF, "no duplicate wrap records");
    fclose(stream);
    unlink(path);
}

static void test_spawn_rollback(const char *file) {
    int before_failure = open_fd_count();
    int64_t failed_registry = silly_access_log_registry_create();
    check(failed_registry != 0, "failed registry allocation");
    silly_access_log_test_fail_next_spawn(failed_registry);
    int64_t failed_sink =
        silly_access_log_sink_open(failed_registry, (AccessBytes){(const uint8_t *)"|true", 5});
    check(failed_sink == 0 && silly_access_log_registry_error(failed_registry) == EIO,
          "spawn failure preserves errno");
    int64_t recovered_sink = silly_access_log_sink_open(
        failed_registry, (AccessBytes){(const uint8_t *)file, (int64_t)strlen(file)});
    check(recovered_sink == 1, "spawn failure rolls back registry slot");
    silly_access_log_registry_close(failed_registry);
    check(open_fd_count() == before_failure, "spawn failure rolls back descriptors");
}

static void test_broken_peer(const char *directory) {
    PeerFixture dead_peer = {0};
    snprintf(dead_peer.path, sizeof dead_peer.path, "%s/dead.sock", directory);
    unlink(dead_peer.path);
    pthread_t dead_server;
    check(pthread_create(&dead_server, NULL, accept_peer, &dead_peer) == 0, "start broken peer");
    for (int i = 0; i < 100 && access(dead_peer.path, F_OK); ++i) {
        pause_ms(10);
    }
    int64_t dead_registry = silly_access_log_registry_create();
    check(dead_registry != 0, "dead registry allocation");
    int64_t dead_sink =
        silly_access_log_sink_open(dead_registry, (AccessBytes){(const uint8_t *)dead_peer.path,
                                                                (int64_t)strlen(dead_peer.path)});
    check(dead_sink > 0, "connect broken peer");
    pthread_join(dead_server, NULL);
    pause_ms(50);
    silly_access_log_sink_enqueue(dead_registry, dead_sink,
                                  (AccessBytes){(const uint8_t *)"broken-peer\n", 12});
    silly_access_log_registry_close(dead_registry);

    unlink(dead_peer.path);
}

static void test_stalled_peer(const char *directory, int64_t registry, int64_t file_sink) {
    PeerFixture stalled_peer = {.stall = 1};
    snprintf(stalled_peer.path, sizeof stalled_peer.path, "%s/stall.sock", directory);
    pthread_t stalled_server;
    check(pthread_create(&stalled_server, NULL, accept_peer, &stalled_peer) == 0,
          "start stalled peer");
    for (int i = 0; i < 100 && access(stalled_peer.path, F_OK); ++i) {
        pause_ms(10);
    }
    int64_t stalled_sink =
        silly_access_log_sink_open(registry, (AccessBytes){(const uint8_t *)stalled_peer.path,
                                                           (int64_t)strlen(stalled_peer.path)});
    check(stalled_sink > 0, "connect stalled peer");
    uint8_t large[WRAP_RECORD_BYTES];
    memset(large, 'x', 60000);
    for (int i = 0; i < 128; ++i) {
        silly_access_log_sink_enqueue(registry, stalled_sink, (AccessBytes){large, 60000});
    }
    check(silly_access_log_sink_enqueue(registry, file_sink,
                                        (AccessBytes){(const uint8_t *)"healthy\n", 8}),
          "healthy sink survives stalled peer");

    struct timespec begin;
    struct timespec end;
    clock_gettime(CLOCK_MONOTONIC, &begin);
    for (int i = 0; i < 100 && silly_access_log_test_write_faults_seen(registry, file_sink) != 3;
         ++i) {
        pause_ms(10);
    }
    check(silly_access_log_test_write_faults_seen(registry, file_sink) == 3,
          "file sink retries EINTR and completes a forced short write");
    silly_access_log_registry_close(registry);
    clock_gettime(CLOCK_MONOTONIC, &end);
    double elapsed =
        (double)(end.tv_sec - begin.tv_sec) + (double)(end.tv_nsec - begin.tv_nsec) / 1e9;
    check(elapsed < 1.0, "stalled sink shutdown remains bounded");
    void *peer_error = NULL;
    pthread_join(stalled_server, &peer_error);
    check(peer_error == NULL, "stalled receiver drains after shutdown");
    check(stalled_peer.received <= 128UL * 60000UL, "stalled peer received no duplicate bytes");
    size_t expected_stalled_drops = 128u - stalled_peer.received / 60000u;
    check(expected_stalled_drops > 0, "stalled peer causes bounded loss");
    printf("expected_stalled_drops=%zu\n", expected_stalled_drops);
    unlink(stalled_peer.path);
}

static int64_t test_file_enqueue(int64_t registry, const char *file) {
    FILE *stream = fopen(file, "wb");
    check(stream != NULL, "create append fixture");
    fputs("sentinel\n", stream);
    fclose(stream);

    int64_t file_sink = silly_access_log_sink_open(
        registry, (AccessBytes){(const uint8_t *)file, (int64_t)strlen(file)});
    int64_t same_file = silly_access_log_sink_open(
        registry, (AccessBytes){(const uint8_t *)file, (int64_t)strlen(file)});
    check(file_sink > 0 && file_sink == same_file, "same destination interned");
    const char append[] = "append-record\n";
    silly_access_log_test_inject_file_writes(registry, file_sink, 1, 3);
    check(silly_access_log_sink_enqueue(registry, file_sink,
                                        (AccessBytes){(const uint8_t *)append, sizeof append - 1}),
          "enqueue append record");

    return file_sink;
}

static void test_pipe_enqueue(int64_t registry, const char *launch_file, const char *pipe_file) {
    char command[512];
    snprintf(command, sizeof command, "|echo $$ >> %s; cat > %s", launch_file, pipe_file);
    int64_t pipe_sink = silly_access_log_sink_open(
        registry, (AccessBytes){(const uint8_t *)command, (int64_t)strlen(command)});
    int64_t same_pipe = silly_access_log_sink_open(
        registry, (AccessBytes){(const uint8_t *)command, (int64_t)strlen(command)});
    check(pipe_sink > 0 && pipe_sink == same_pipe, "same command interned");
    check(silly_access_log_sink_enqueue(registry, pipe_sink,
                                        (AccessBytes){(const uint8_t *)"pipe-record\n", 12}),
          "enqueue pipe record");
}

int main(void) {
    char directory[128];
    snprintf(directory, sizeof directory, "/tmp/silly-access-sink-%ld", (long)getpid());
    check(mkdir(directory, 0700) == 0, "create temporary directory");
    test_ring_wrap(directory);
    char file[256];
    char pipe_file[256];
    char launch_file[256];
    snprintf(file, sizeof file, "%s/file", directory);
    snprintf(pipe_file, sizeof pipe_file, "%s/pipe", directory);
    snprintf(launch_file, sizeof launch_file, "%s/launches", directory);
    int initial_fds = open_fd_count();
    int64_t registry = silly_access_log_registry_create();
    check(registry != 0, "registry allocation");
    int64_t file_sink = test_file_enqueue(registry, file);
    test_pipe_enqueue(registry, launch_file, pipe_file);
    test_open_errors(directory);
    test_spawn_rollback(file);
    test_broken_peer(directory);
    test_stalled_peer(directory, registry, file_sink);

    check(count_text(file, "sentinel") == 1 && count_text(file, "healthy") == 1 &&
              count_text(file, "append-record\n") == 1,
          "append file preserves records");
    check(count_text(pipe_file, "pipe-record") == 1, "pipe child receives complete record and EOF");
    FILE *launches = fopen(launch_file, "rb");
    check(launches != NULL, "read pipe launches");
    char pid[64];
    check(fgets(pid, sizeof pid, launches) != NULL && fgets(pid, sizeof pid, launches) == NULL,
          "one command starts per physical pipe");
    fclose(launches);
    check(open_fd_count() == initial_fds, "no sink descriptors remain");

    test_open_errors(directory);
    unlink(file);
    unlink(pipe_file);
    unlink(launch_file);
    rmdir(directory);
    printf("native sinks: append, intern, pipe EOF, typed open errors, broken peer, bounded "
           "stalled shutdown\n");
    return 0;
}
