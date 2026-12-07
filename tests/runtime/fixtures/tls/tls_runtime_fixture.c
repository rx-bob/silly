#include <unistd.h>
#include <stdint.h>

int64_t tls_runtime_wait_stop(void) {
    char c;
    return read(0, &c, 1);
}
