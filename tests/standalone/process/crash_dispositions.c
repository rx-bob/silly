#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>

int32_t silly_crash_signal_install(int32_t fd, int32_t wait_pipe_close);
int32_t silly_crash_signal_uninstall(void);

static const int signals[] = { SIGABRT, SIGBUS, SIGFPE, SIGILL, SIGSEGV };

static void prior_handler(int number) {
    (void)number;
}

static int open_descriptors(void) {
    int count = 0;
    for (int fd = 0; fd < 128; ++fd) {
        if (fcntl(fd, F_GETFD) >= 0 || errno != EBADF) {
            ++count;
        }
    }
    return count;
}

static int restored_actions(void) {
    for (size_t index = 0; index < sizeof(signals) / sizeof(signals[0]); ++index) {
        struct sigaction action;
        if (sigaction(signals[index], NULL, &action) != 0 || action.sa_handler != prior_handler) {
            return 0;
        }
    }
    return 1;
}

int main(int argc, char **argv) {
    const int fail_install = argc == 2 && strcmp(argv[1], "fail") == 0;
    struct sigaction old[sizeof(signals) / sizeof(signals[0])];
    struct sigaction action = { 0 };
    action.sa_handler = prior_handler;
    sigemptyset(&action.sa_mask);
    for (size_t index = 0; index < sizeof(signals) / sizeof(signals[0]); ++index) {
        if (sigaction(signals[index], &action, &old[index]) != 0) {
            return 2;
        }
    }
    const int before = open_descriptors();
    const int installed = silly_crash_signal_install(-1, 0);
    if (fail_install) {
        if (installed == 0) {
            return 3;
        }
    } else {
        if (installed != 0 || restored_actions() || silly_crash_signal_uninstall() != 0) {
            return 4;
        }
    }
    if (!restored_actions() || open_descriptors() != before) {
        return 5;
    }
    for (size_t index = 0; index < sizeof(signals) / sizeof(signals[0]); ++index) {
        if (sigaction(signals[index], &old[index], NULL) != 0) {
            return 6;
        }
    }
    return 0;
}
