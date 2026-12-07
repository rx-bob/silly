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

typedef struct { const uint8_t *data; int64_t len; } access_bytes;
int64_t silly_access_log_registry_create(void);
int64_t silly_access_log_sink_open(int64_t, access_bytes);
int32_t silly_access_log_registry_error(int64_t);
int32_t silly_access_log_sink_enqueue(int64_t, int64_t, access_bytes);
void silly_access_log_registry_close(int64_t);
void silly_access_log_test_fail_next_spawn(void);
void silly_access_log_test_inject_file_writes(int, size_t);
int silly_access_log_test_write_faults_seen(void);

static char socket_path[108];
static int accepted_fd = -1;
static size_t stalled_received = 0;

static void check(int condition, const char *message) {
    if (!condition) { fprintf(stderr, "native sink check failed: %s\n", message); exit(1); }
}

static void pause_ms(long milliseconds) {
    struct timespec remaining = {milliseconds / 1000, (milliseconds % 1000) * 1000000};
    while (nanosleep(&remaining, &remaining) < 0 && errno == EINTR) {}
}

static int open_fd_count(void) {
    int count = 0;
    for (int fd = 0; fd < 1024; ++fd) if (fcntl(fd, F_GETFD) >= 0) count++;
    return count;
}

static void *accept_and_close(void *unused) {
    (void)unused;
    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    strcpy(address.sun_path, socket_path);
    unlink(socket_path);
    if (bind(listener, (struct sockaddr *)&address, sizeof address) || listen(listener, 1)) return (void *)1;
    int peer = accept(listener, NULL, NULL);
    close(listener);
    if (peer < 0) return (void *)1;
    close(peer);
    return NULL;
}

static void *accept_and_stall(void *unused) {
    (void)unused;
    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    strcpy(address.sun_path, socket_path);
    unlink(socket_path);
    if (bind(listener, (struct sockaddr *)&address, sizeof address) || listen(listener, 1)) return (void *)1;
    accepted_fd = accept(listener, NULL, NULL);
    close(listener);
    if (accepted_fd < 0) return (void *)1;
    pause_ms(1500);
    // Drain only after the measured shutdown. Count complete records delivered
    // into this peer independently of host socket-buffer capacity.
    uint8_t bytes[4096];
    for (;;) {
        ssize_t count = read(accepted_fd, bytes, sizeof bytes);
        if (count > 0) stalled_received += (size_t)count;
        else if (count == 0) break;
        else if (errno != EINTR) return (void *)1;
    }
    close(accepted_fd);
    accepted_fd = -1;
    return NULL;
}

static int contains(const char *file, const char *needle) {
    FILE *stream = fopen(file, "rb");
    if (!stream) return 0;
    char data[4096] = {0};
    fread(data, 1, sizeof(data) - 1, stream);
    fclose(stream);
    return strstr(data, needle) != NULL;
}

static int count_text(const char *file, const char *needle) {
    FILE *stream = fopen(file, "rb");
    if (!stream) return 0;
    char data[4096] = {0};
    size_t count = fread(data, 1, sizeof(data) - 1, stream);
    fclose(stream);
    int matches = 0;
    for (size_t offset = 0; offset + strlen(needle) <= count;) {
        char *found = strstr(data + offset, needle);
        if (!found) break;
        matches++;
        offset = (size_t)(found - data) + strlen(needle);
    }
    return matches;
}

static void test_open_errors(const char *directory) {
    int64_t registry = silly_access_log_registry_create();
    check(registry != 0, "registry allocation");
    int64_t id = silly_access_log_sink_open(registry,
        (access_bytes){(const uint8_t *)directory, (int64_t)strlen(directory)});
    check(id == 0 && silly_access_log_registry_error(registry) == EISDIR, "directory rejected with EISDIR");

    snprintf(socket_path, sizeof socket_path, "%s/stale.sock", directory);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    strcpy(address.sun_path, socket_path);
    check(bind(fd, (struct sockaddr *)&address, sizeof address) == 0, "create stale socket");
    close(fd);
    id = silly_access_log_sink_open(registry,
        (access_bytes){(const uint8_t *)socket_path, (int64_t)strlen(socket_path)});
    check(id == 0 && silly_access_log_registry_error(registry) == ECONNREFUSED, "stale socket rejected");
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
    id = silly_access_log_sink_open(registry, (access_bytes){(const uint8_t *)too_long, (int64_t)used});
    check(id == 0 && silly_access_log_registry_error(registry) == ENAMETOOLONG, "overlong path rejected");
    unlink(socket_path);
    silly_access_log_registry_close(registry);
}

int main(void) {
    char directory[128];
    snprintf(directory, sizeof directory, "/tmp/silly-access-sink-%ld", (long)getpid());
    check(mkdir(directory, 0700) == 0, "create temporary directory");
    char file[256], pipe_file[256], launch_file[256];
    snprintf(file, sizeof file, "%s/file", directory);
    snprintf(pipe_file, sizeof pipe_file, "%s/pipe", directory);
    snprintf(launch_file, sizeof launch_file, "%s/launches", directory);
    FILE *stream = fopen(file, "wb");
    check(stream != NULL, "create append fixture");
    fputs("sentinel\n", stream);
    fclose(stream);

    int initial_fds = open_fd_count();
    int64_t registry = silly_access_log_registry_create();
    check(registry != 0, "registry allocation");
    int64_t file_sink = silly_access_log_sink_open(registry,
        (access_bytes){(const uint8_t *)file, (int64_t)strlen(file)});
    int64_t same_file = silly_access_log_sink_open(registry,
        (access_bytes){(const uint8_t *)file, (int64_t)strlen(file)});
    check(file_sink > 0 && file_sink == same_file, "same destination interned");
    const char append[] = "append-record\n";
    silly_access_log_test_inject_file_writes(1, 3);
    check(silly_access_log_sink_enqueue(registry, file_sink,
        (access_bytes){(const uint8_t *)append, sizeof append - 1}), "enqueue append record");

    char command[512];
    snprintf(command, sizeof command, "|echo $$ >> %s; cat > %s", launch_file, pipe_file);
    int64_t pipe_sink = silly_access_log_sink_open(registry,
        (access_bytes){(const uint8_t *)command, (int64_t)strlen(command)});
    int64_t same_pipe = silly_access_log_sink_open(registry,
        (access_bytes){(const uint8_t *)command, (int64_t)strlen(command)});
    check(pipe_sink > 0 && pipe_sink == same_pipe, "same command interned");
    check(silly_access_log_sink_enqueue(registry, pipe_sink,
        (access_bytes){(const uint8_t *)"pipe-record\n", 12}), "enqueue pipe record");

    test_open_errors(directory);

    int before_failure = open_fd_count();
    int64_t failed_registry = silly_access_log_registry_create();
    silly_access_log_test_fail_next_spawn();
    int64_t failed_sink = silly_access_log_sink_open(failed_registry,
        (access_bytes){(const uint8_t *)"|true", 5});
    check(failed_sink == 0 && silly_access_log_registry_error(failed_registry) == EIO,
        "spawn failure preserves errno");
    int64_t recovered_sink = silly_access_log_sink_open(failed_registry,
        (access_bytes){(const uint8_t *)file, (int64_t)strlen(file)});
    check(recovered_sink == 1, "spawn failure rolls back registry slot");
    silly_access_log_registry_close(failed_registry);
    check(open_fd_count() == before_failure, "spawn failure rolls back descriptors");

    snprintf(socket_path, sizeof socket_path, "%s/dead.sock", directory);
    unlink(socket_path);
    pthread_t dead_server;
    check(pthread_create(&dead_server, NULL, accept_and_close, NULL) == 0, "start broken peer");
    for (int i = 0; i < 100 && access(socket_path, F_OK); ++i) pause_ms(10);
    int64_t dead_registry = silly_access_log_registry_create();
    int64_t dead_sink = silly_access_log_sink_open(dead_registry,
        (access_bytes){(const uint8_t *)socket_path, (int64_t)strlen(socket_path)});
    check(dead_sink > 0, "connect broken peer");
    pthread_join(dead_server, NULL);
    pause_ms(50);
    silly_access_log_sink_enqueue(dead_registry, dead_sink,
        (access_bytes){(const uint8_t *)"broken-peer\n", 12});
    silly_access_log_registry_close(dead_registry);

    snprintf(socket_path, sizeof socket_path, "%s/stall.sock", directory);
    pthread_t stalled_server;
    check(pthread_create(&stalled_server, NULL, accept_and_stall, NULL) == 0, "start stalled peer");
    for (int i = 0; i < 100 && access(socket_path, F_OK); ++i) pause_ms(10);
    int64_t stalled_sink = silly_access_log_sink_open(registry,
        (access_bytes){(const uint8_t *)socket_path, (int64_t)strlen(socket_path)});
    check(stalled_sink > 0, "connect stalled peer");
    uint8_t *large = malloc(60000);
    check(large != NULL, "allocate saturation record");
    memset(large, 'x', 60000);
    for (int i = 0; i < 128; ++i)
        silly_access_log_sink_enqueue(registry, stalled_sink, (access_bytes){large, 60000});
    check(silly_access_log_sink_enqueue(registry, file_sink,
        (access_bytes){(const uint8_t *)"healthy\n", 8}), "healthy sink survives stalled peer");

    struct timespec begin, end;
    clock_gettime(CLOCK_MONOTONIC, &begin);
    silly_access_log_registry_close(registry);
    check(silly_access_log_test_write_faults_seen() == 3,
        "file sink retries EINTR and completes a forced short write");
    clock_gettime(CLOCK_MONOTONIC, &end);
    double elapsed = (end.tv_sec - begin.tv_sec) + (end.tv_nsec - begin.tv_nsec) / 1e9;
    check(elapsed < 1.0, "stalled sink shutdown remains bounded");
    void *peer_error = NULL;
    pthread_join(stalled_server, &peer_error);
    check(peer_error == NULL, "stalled receiver drains after shutdown");
    check(stalled_received <= 128u * 60000u, "stalled peer received no duplicate bytes");
    size_t expected_stalled_drops = 128u - stalled_received / 60000u;
    check(expected_stalled_drops > 0, "stalled peer causes bounded loss");
    printf("expected_stalled_drops=%zu\n", expected_stalled_drops);
    free(large);

    check(contains(file, "sentinel") && contains(file, "append-record") && contains(file, "healthy")
        && count_text(file, "append-record\n") == 1,
        "append file preserves records");
    check(contains(pipe_file, "pipe-record"), "pipe child receives complete record and EOF");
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
    unlink(socket_path);
    rmdir(directory);
    printf("native sinks: append, intern, pipe EOF, typed open errors, broken peer, bounded stalled shutdown\n");
    return 0;
}
