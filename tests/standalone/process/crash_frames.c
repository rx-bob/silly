#include <signal.h>
#include <stdint.h>
#include <string.h>

struct crash_bytes {
    const uint8_t *data;
    int64_t len;
};

struct crash_output {
    int64_t *data;
    int64_t len;
};

int32_t silly_crash_spawn(struct crash_bytes path, int32_t internal, struct crash_output output);
int32_t silly_crash_signal_install(int32_t fd, int32_t wait_pipe_close);

__attribute__((noinline)) static void crash_frame_bottom(void) {
    (void)raise(SIGABRT);
}

__attribute__((noinline)) static void crash_frame_middle(void) {
    crash_frame_bottom();
}

__attribute__((noinline)) static void crash_frame_top(void) {
    crash_frame_middle();
}

int main(int argc, char **argv) {
    if (argc != 2) {
        return 2;
    }
    const struct crash_bytes path = { (const uint8_t *)argv[1], (int64_t)strlen(argv[1]) };
    int64_t reporter[2] = { 0, 0 };
    const struct crash_output output = { reporter, 2 };
    if (silly_crash_spawn(path, 1, output) != 0) {
        return 3;
    }
    if (silly_crash_signal_install((int32_t)reporter[0], 0) != 0) {
        return 4;
    }
    crash_frame_top();
    return 5;
}
