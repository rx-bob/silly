#include <signal.h>
#include <unistd.h>
static volatile sig_atomic_t wake_fd = -1;
static struct sigaction old_term;

static void wake_on_term(int signo) {
    (void)signo;
    int fd = wake_fd;
    if (fd >= 0) {
        wake_fd = -1;
        close(fd);
    }
}

int benchmark_install_signal(int fd) {
    struct sigaction action = { 0 };
    action.sa_handler = wake_on_term;
    sigemptyset(&action.sa_mask);
    wake_fd = fd;
    return sigaction(SIGTERM, &action, &old_term);
}

int benchmark_restore_signal(void) {
    return sigaction(SIGTERM, &old_term, 0);
}
