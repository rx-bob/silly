#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include "transport_internal.h"

int32_t silly_native_valid_numeric_address(silly_bytes address);

typedef struct {
    int32_t *data;
    int64_t len;
} silly_ints;

int64_t silly_native_access_clock(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) {
        return -1;
    }
    return (int64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000;
}

int64_t silly_native_access_timestamp(silly_bytes output) {
    time_t now = time(NULL);
    struct tm local;
    if (now == (time_t)-1 || !localtime_r(&now, &local) || output.len < 1) {
        return 0;
    }
    return (int64_t)strftime(
        (char *)output.data, (size_t)output.len, "[%d/%b/%Y:%H:%M:%S %z]", &local);
}

int64_t silly_native_access_peer(int32_t fd, silly_bytes output) {
    struct sockaddr_storage addr;
    socklen_t len = sizeof addr;
    if (getpeername(fd, (struct sockaddr *)&addr, &len) || output.len < 1) {
        return 0;
    }
    const void *source;
    if (addr.ss_family == AF_INET) {
        source = &((struct sockaddr_in *)&addr)->sin_addr;
    } else if (addr.ss_family == AF_INET6) {
        source = &((struct sockaddr_in6 *)&addr)->sin6_addr;
    } else {
        return 0;
    }
    if (!inet_ntop(addr.ss_family, source, (char *)output.data, (socklen_t)output.len)) {
        return 0;
    }
    return (int64_t)strlen((char *)output.data);
}

enum {
    SILLY_ENDPOINT_IPV4 = 4,
    SILLY_ENDPOINT_IPV6 = 6,
    SILLY_ENDPOINT_SETUP = 1,
    SILLY_ENDPOINT_BIND = 2,
    SILLY_HOST_MAX = 255,
    SILLY_SERVICE_MAX = 5,
    SILLY_ENDPOINT_ADDRESS_BYTES = 16
};

int64_t silly_native_resolve(silly_bytes host, int32_t port, silly_ints errors) {
    if (errors.len != 2) {
        return 0;
    }
    errors.data[0] = 0;
    errors.data[1] = 0;
    if (host.len < 0 || host.len > SILLY_HOST_MAX) {
        errors.data[0] = EAI_NONAME;
        return 0;
    }
    if (port < 1 || port > UINT16_MAX) {
        errors.data[0] = EAI_SERVICE;
        return 0;
    }
    char name[SILLY_HOST_MAX + 1];
    char service[SILLY_SERVICE_MAX + 1];
    const char *node = NULL;
    if (host.len) {
        memcpy(name, host.data, (size_t)host.len);
        if (memchr(name, 0, (size_t)host.len)) {
            errors.data[0] = EAI_NONAME;
            return 0;
        }
        name[host.len] = 0;
        node = name;
    }
    int service_length = snprintf(service, sizeof service, "%d", port);
    if (service_length < 1 || service_length > SILLY_SERVICE_MAX) {
        errors.data[0] = EAI_SERVICE;
        return 0;
    }
    struct addrinfo hints = { 0 };
    struct addrinfo *results = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_PASSIVE | AI_NUMERICSERV;
    if (node) {
        if (silly_native_valid_numeric_address(host)) {
            hints.ai_flags = (int)((unsigned)hints.ai_flags | (unsigned)AI_NUMERICHOST);
        } else {
            hints.ai_flags = (int)((unsigned)hints.ai_flags | (unsigned)AI_ADDRCONFIG);
        }
    }
    int rc = getaddrinfo(node, service, &hints, &results);
    errors.data[0] = rc;
    if (rc == EAI_SYSTEM) {
        errors.data[1] = errno;
    }
    if (rc) {
        return 0;
    }
    return (int64_t)(intptr_t)results;
}

void silly_native_resolve_free(int64_t handle) {
    if (handle) {
        freeaddrinfo((struct addrinfo *)(intptr_t)handle);
    }
}

int64_t silly_native_resolve_next(int64_t handle, silly_ints fields, silly_bytes bytes) {
    const struct addrinfo *row = (const struct addrinfo *)(intptr_t)handle;
    if (!row || fields.len != 3 || bytes.len != SILLY_ENDPOINT_ADDRESS_BYTES) {
        return 0;
    }
    fields.data[0] = 0;
    memset(bytes.data, 0, SILLY_ENDPOINT_ADDRESS_BYTES);
    if (row->ai_family == AF_INET && row->ai_addrlen >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)row->ai_addr;
        fields.data[0] = SILLY_ENDPOINT_IPV4;
        fields.data[1] = ntohs(a->sin_port);
        fields.data[2] = 0;
        memcpy(bytes.data, &a->sin_addr, sizeof a->sin_addr);
    } else if (row->ai_family == AF_INET6 && row->ai_addrlen >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)row->ai_addr;
        fields.data[0] = SILLY_ENDPOINT_IPV6;
        fields.data[1] = ntohs(a->sin6_port);
        fields.data[2] = (int32_t)a->sin6_scope_id;
        memcpy(bytes.data, &a->sin6_addr, sizeof a->sin6_addr);
    }
    return (int64_t)(intptr_t)row->ai_next;
}

static int silly_endpoint_domain(int32_t family) {
    if (family == SILLY_ENDPOINT_IPV4) {
        return AF_INET;
    }
    if (family == SILLY_ENDPOINT_IPV6) {
        return AF_INET6;
    }
    return AF_UNSPEC;
}

int64_t silly_native_family_probe(int32_t family) {
    int domain = silly_endpoint_domain(family);
    if (domain == AF_UNSPEC) {
        return silly_failure(EINVAL);
    }
    int fd = socket(domain, SOCK_STREAM, IPPROTO_TCP);
    if (fd >= 0) {
        if (close(fd)) {
            return silly_failure(errno);
        }
        return 1;
    }
    if (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT) {
        return 0;
    }
    return silly_failure(errno);
}

int64_t silly_native_endpoint_open(
    silly_ints fields, silly_bytes bytes, int32_t backlog, silly_ints stage) {
    if (fields.len != 3 || bytes.len != SILLY_ENDPOINT_ADDRESS_BYTES || stage.len != 1 ||
        backlog <= 0 || fields.data[1] < 1 || fields.data[1] > UINT16_MAX) {
        return silly_failure(EINVAL);
    }
    struct sockaddr_storage storage = { 0 };
    socklen_t len;
    int family;
    if (fields.data[0] == SILLY_ENDPOINT_IPV4) {
        struct sockaddr_in *a = (struct sockaddr_in *)&storage;
        family = AF_INET;
        a->sin_family = AF_INET;
        a->sin_port = htons((uint16_t)fields.data[1]);
        memcpy(&a->sin_addr, bytes.data, sizeof a->sin_addr);
        len = sizeof *a;
    } else if (fields.data[0] == SILLY_ENDPOINT_IPV6) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&storage;
        family = AF_INET6;
        a->sin6_family = AF_INET6;
        a->sin6_port = htons((uint16_t)fields.data[1]);
        a->sin6_scope_id = (uint32_t)fields.data[2];
        memcpy(&a->sin6_addr, bytes.data, sizeof a->sin6_addr);
        len = sizeof *a;
    } else {
        return silly_failure(EINVAL);
    }
    stage.data[0] = SILLY_ENDPOINT_SETUP;
    int fd = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) {
        return silly_failure(errno);
    }
    int one = 1;
    if (silly_configure(fd) || setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) ||
        (family == AF_INET6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one))) {
        return silly_discard(fd, errno);
    }
    stage.data[0] = SILLY_ENDPOINT_BIND;
    if (bind(fd, (struct sockaddr *)&storage, len) || listen(fd, backlog)) {
        return silly_discard(fd, errno);
    }
    return fd;
}

int64_t silly_native_endpoint_text(int32_t family, silly_bytes bytes, silly_bytes output) {
    if (bytes.len != SILLY_ENDPOINT_ADDRESS_BYTES || output.len < INET6_ADDRSTRLEN) {
        return 0;
    }
    int domain = silly_endpoint_domain(family);
    if (domain == AF_UNSPEC) {
        return 0;
    }
    if (!inet_ntop(domain, bytes.data, (char *)output.data, (socklen_t)output.len)) {
        return 0;
    }
    return (int64_t)strlen((char *)output.data);
}

static int64_t silly_sockaddr_to_fields(
    const struct sockaddr_storage *addr, socklen_t len, silly_ints fields, silly_bytes bytes) {
    fields.data[0] = 0;
    fields.data[1] = 0;
    fields.data[2] = 0;
    if (addr->ss_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)addr;
        fields.data[0] = SILLY_ENDPOINT_IPV4;
        fields.data[1] = (int32_t)ntohs(a->sin_port);
        fields.data[2] = 4;
        memcpy(bytes.data, &a->sin_addr, 4);
        return 0;
    }
    if (addr->ss_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)addr;
        fields.data[0] = SILLY_ENDPOINT_IPV6;
        fields.data[1] = (int32_t)ntohs(a->sin6_port);
        fields.data[2] = 16;
        memcpy(bytes.data, &a->sin6_addr, 16);
        return 0;
    }
    if (addr->ss_family == AF_UNIX) {
        fields.data[0] = 1;
        size_t offset = offsetof(struct sockaddr_un, sun_path);
        if (len > offset) {
            const struct sockaddr_un *u = (const struct sockaddr_un *)addr;
            size_t avail = (size_t)len - offset;
            if (avail > sizeof(u->sun_path)) {
                avail = sizeof(u->sun_path);
            }
            if (avail > (size_t)bytes.len) {
                avail = (size_t)bytes.len;
            }
            size_t path_len = strnlen(u->sun_path, avail);
            if (path_len > 0) {
                memcpy(bytes.data, u->sun_path, path_len);
                fields.data[2] = (int32_t)path_len;
            }
        }
        return 0;
    }
    return 0;
}

int64_t silly_native_peer_endpoint(int32_t fd, silly_ints fields, silly_bytes bytes) {
    if (fields.len < 3 || bytes.len < 16) {
        return silly_failure(EINVAL);
    }
    struct sockaddr_storage addr;
    socklen_t len = sizeof addr;
    if (getpeername(fd, (struct sockaddr *)&addr, &len) < 0) {
        return silly_failure(errno);
    }
    return silly_sockaddr_to_fields(&addr, len, fields, bytes);
}

int64_t silly_native_local_endpoint(int32_t fd, silly_ints fields, silly_bytes bytes) {
    if (fields.len < 3 || bytes.len < 16) {
        return silly_failure(EINVAL);
    }
    struct sockaddr_storage addr;
    socklen_t len = sizeof addr;
    if (getsockname(fd, (struct sockaddr *)&addr, &len) < 0) {
        return silly_failure(errno);
    }
    return silly_sockaddr_to_fields(&addr, len, fields, bytes);
}
