#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#elif defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <string.h>
#include <time.h>

#if defined(__linux__)
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#endif

typedef struct {
    const uint8_t *data;
    int64_t len;
} AccessConstBytes;

typedef struct {
    uint8_t *data;
    int64_t len;
} AccessBytes;

typedef struct {
    int64_t *data;
    int64_t len;
} AccessI64Slice;

int64_t silly_native_access_wall_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return -1;
    }
    return (int64_t)ts.tv_sec * 1000000LL + (int64_t)(ts.tv_nsec / 1000L);
}

int64_t silly_native_access_strftime(int64_t wall_sec, AccessConstBytes fmt, AccessBytes out) {
    char fmt_buf[128];
    struct tm tm_val;
    time_t t;
    size_t n;

    if (fmt.data == NULL || fmt.len <= 0 || fmt.len >= (int64_t)sizeof(fmt_buf)) {
        return -1;
    }
    if (out.data == NULL || out.len <= 0) {
        return -1;
    }
    if (memchr(fmt.data, '\0', (size_t)fmt.len) != NULL) {
        return -1;
    }

    memcpy(fmt_buf, fmt.data, (size_t)fmt.len);
    fmt_buf[fmt.len] = '\0';

    t = (time_t)wall_sec;
    if (localtime_r(&t, &tm_val) == NULL) {
        return -1;
    }

    n = strftime((char *)out.data, (size_t)out.len, fmt_buf, &tm_val);
    if (n == 0) {
        return -1;
    }
    return (int64_t)n;
}

int64_t silly_native_access_tcp_info(int32_t fd, AccessBytes cc_out, AccessI64Slice stats) {
    int64_t cc_len = 0;

    if (stats.data != NULL && stats.len > 0) {
        stats.data[0] = -1;
    }

#if defined(__linux__)
    if (fd < 0) {
        return 0;
    }

    if (cc_out.data != NULL && cc_out.len > 0) {
        char cc_buf[64];
        socklen_t opt_len = (socklen_t)sizeof(cc_buf);
        if (getsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, cc_buf, &opt_len) == 0 && opt_len > 0) {
            size_t copy_len = strnlen(cc_buf, (size_t)opt_len);
            if (copy_len > (size_t)cc_out.len) {
                copy_len = (size_t)cc_out.len;
            }
            memcpy(cc_out.data, cc_buf, copy_len);
            cc_len = (int64_t)copy_len;
        }
    }

    if (stats.data != NULL && stats.len > 0) {
        struct tcp_info info;
        socklen_t info_len = (socklen_t)sizeof(info);
        if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &info_len) == 0 &&
            info_len >= (socklen_t)sizeof(info)) {
            stats.data[0] = (int64_t)info.tcpi_delivery_rate;
        }
    }
#else
    (void)fd;
    (void)cc_out;
#endif

    return cc_len;
}
