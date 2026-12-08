#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <sys/resource.h>

typedef struct {
    uint64_t *data;
    int64_t len;
} DescriptorLimitValues;

_Static_assert(sizeof(rlim_t) <= sizeof(uint64_t), "rlim_t must fit in the limit ABI");
_Static_assert(INT_MAX == INT32_MAX, "descriptor ABI requires 32-bit int");

int64_t silly_descriptor_get(DescriptorLimitValues output) {
    struct rlimit limits;
    if (output.len != 4) {
        return EINVAL;
    }
    if (getrlimit(RLIMIT_NOFILE, &limits) != 0) {
        return errno;
    }
    output.data[0] = (uint64_t)limits.rlim_cur;
    output.data[1] = (uint64_t)limits.rlim_max;
    output.data[2] = limits.rlim_cur == RLIM_INFINITY;
    output.data[3] = limits.rlim_max == RLIM_INFINITY;
    return 0;
}

int64_t silly_descriptor_set(uint64_t soft, uint64_t hard) {
    const rlim_t converted_soft = (rlim_t)soft;
    const rlim_t converted_hard = (rlim_t)hard;
    if ((uint64_t)converted_soft != soft || (uint64_t)converted_hard != hard ||
        converted_soft == RLIM_INFINITY) {
        return EINVAL;
    }
    const struct rlimit limits = { .rlim_cur = converted_soft, .rlim_max = converted_hard };
    if (setrlimit(RLIMIT_NOFILE, &limits) != 0) {
        return errno;
    }
    return 0;
}

int64_t silly_descriptor_slot(int32_t fd) {
    int result;
    do {
        result = fcntl(fd, F_GETFD);
    } while (result < 0 && errno == EINTR);
    if (result >= 0) {
        return 1;
    }
    if (errno == EBADF) {
        return 0;
    }
    return -(int64_t)errno;
}
