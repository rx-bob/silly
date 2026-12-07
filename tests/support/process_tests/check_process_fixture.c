#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>

int32_t silly_check_test_reaped(int64_t pid) {
    int status;
    return waitpid((pid_t)pid, &status, WNOHANG) == -1 && errno == ECHILD;
}

int32_t silly_check_test_path(int32_t restore) {
    static char *saved;
    if (!restore) {
        const char *current = getenv("PATH");
        if (current) {
            saved = strdup(current);
        }
        return setenv("PATH", ".", 1) == 0;
    }
    int result;
    if (saved) {
        result = setenv("PATH", saved, 1);
    } else {
        result = unsetenv("PATH");
    }
    free(saved);
    saved = NULL;
    return result == 0;
}
