#ifdef __APPLE__
#define __APPLE_USE_RFC_3542
#endif
#ifdef __linux__
#define _GNU_SOURCE
#endif

#include "quic_internal.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int silly_quic_encode_addr(const struct sockaddr *sa, uint8_t *out, int64_t len) {
    if (!sa || !out || len < QUIC_ADDR_BUF_SIZE) {
        return QUIC_ERR_INVAL;
    }
    memset(out, 0, QUIC_ADDR_BUF_SIZE);
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        out[0] = 4;
        memcpy(out + 1, &sin->sin_port, 2);
        memcpy(out + 4, &sin->sin_addr, 4);
        return QUIC_OK;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        out[0] = 6;
        memcpy(out + 1, &sin6->sin6_port, 2);
        memcpy(out + 4, &sin6->sin6_addr, 16);
        return QUIC_OK;
    }
    return QUIC_ERR_INVAL;
}

static int quic_decode_addr(const uint8_t *in, int64_t len, QuicSockAddr *out) {
    if (!in || !out || len < QUIC_ADDR_BUF_SIZE) {
        return QUIC_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    if (in[0] == 4) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&out->ss;
        sin->sin_family = AF_INET;
        memcpy(&sin->sin_port, in + 1, 2);
        memcpy(&sin->sin_addr, in + 4, 4);
        out->len = sizeof(struct sockaddr_in);
        return QUIC_OK;
    }
    if (in[0] == 6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&out->ss;
        sin6->sin6_family = AF_INET6;
        memcpy(&sin6->sin6_port, in + 1, 2);
        memcpy(&sin6->sin6_addr, in + 4, 16);
        out->len = sizeof(struct sockaddr_in6);
        return QUIC_OK;
    }
    return QUIC_ERR_INVAL;
}

static int quic_configure_udp_fd(int fd, int family) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return QUIC_ERR_SYS;
    }
    int fd_flags = fcntl(fd, F_GETFD, 0);
    if (fd_flags >= 0) {
        (void)fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC);
    }
    int on = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0) {
        return QUIC_ERR_SYS;
    }
    if (family == AF_INET6) {
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on)) < 0 ||
            setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on)) < 0) {
            return QUIC_ERR_SYS;
        }
    } else if (setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &on, sizeof(on)) < 0) {
        return QUIC_ERR_SYS;
    }
    int buf_sz = 1024 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    return QUIC_OK;
}

static int quic_enable_reuseport_lb(int fd) {
#if defined(SO_REUSEPORT_LB)
    int on = 1;
    return setsockopt(fd, SOL_SOCKET, SO_REUSEPORT_LB, &on, sizeof(on)) < 0 ? QUIC_ERR_SYS
                                                                            : QUIC_OK;
#elif defined(__linux__) && defined(SO_REUSEPORT)
    int on = 1;
    return setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) < 0 ? QUIC_ERR_SYS : QUIC_OK;
#else
    (void)fd;
    return QUIC_ERR_SYS;
#endif
}

static int64_t quic_udp_open_impl(QuicConstBytes addr_buf, int reuseport) {
    QuicSockAddr sa;
    if (quic_decode_addr(addr_buf.data, addr_buf.len, &sa) != QUIC_OK) {
        return QUIC_ERR_INVAL;
    }
    int fd = socket(sa.ss.ss_family, SOCK_DGRAM, 0);
    if (fd < 0) {
        return QUIC_ERR_SYS;
    }
    if (quic_configure_udp_fd(fd, sa.ss.ss_family) != QUIC_OK ||
        (reuseport && quic_enable_reuseport_lb(fd) != QUIC_OK) ||
        bind(fd, (struct sockaddr *)&sa.ss, sa.len) < 0) {
        close(fd);
        return QUIC_ERR_SYS;
    }
    return (int64_t)fd;
}

int64_t silly_quic_reuseport_lb_supported(void) {
#if defined(__linux__) || defined(SO_REUSEPORT_LB)
    return 1;
#else
    return 0;
#endif
}

int64_t silly_quic_udp_open(QuicConstBytes addr_buf) {
    return quic_udp_open_impl(addr_buf, 0);
}

int64_t silly_quic_udp_open_reuseport(QuicConstBytes addr_buf) {
    return quic_udp_open_impl(addr_buf, 1);
}

int64_t silly_quic_udp_port(int64_t fd) {
    if (fd < 0) {
        return QUIC_ERR_INVAL;
    }
    struct sockaddr_storage ss;
    socklen_t len = sizeof(ss);
    if (getsockname((int)fd, (struct sockaddr *)&ss, &len) < 0) {
        return QUIC_ERR_SYS;
    }
    if (ss.ss_family == AF_INET) {
        return (int64_t)ntohs(((struct sockaddr_in *)&ss)->sin_port);
    }
    if (ss.ss_family == AF_INET6) {
        return (int64_t)ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
    }
    return QUIC_ERR_INVAL;
}

static void quic_extract_pktinfo(struct msghdr *msg, uint8_t *local_out, int64_t len) {
    if (!local_out || len < QUIC_ADDR_BUF_SIZE) {
        return;
    }
    memset(local_out, 0, QUIC_ADDR_BUF_SIZE);
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(msg); cmsg != NULL; cmsg = CMSG_NXTHDR(msg, cmsg)) {
        if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_PKTINFO &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))) {
            struct in_pktinfo *pi = (struct in_pktinfo *)CMSG_DATA(cmsg);
            local_out[0] = 4;
            memcpy(local_out + 4, &pi->ipi_addr, 4);
            return;
        }
        if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_PKTINFO &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo))) {
            struct in6_pktinfo *pi6 = (struct in6_pktinfo *)CMSG_DATA(cmsg);
            local_out[0] = 6;
            memcpy(local_out + 4, &pi6->ipi6_addr, 16);
            return;
        }
    }
}

int64_t silly_quic_udp_recv(int64_t fd, QuicBytes buf, QuicBytes peer_buf, QuicBytes local_buf) {
    if (fd < 0 || !buf.data || buf.len <= 0) {
        return QUIC_ERR_INVAL;
    }
    struct sockaddr_storage peer_ss;
    struct iovec iov = { .iov_base = buf.data, .iov_len = (size_t)buf.len };
    uint8_t cbuf[128];
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &peer_ss;
    msg.msg_namelen = sizeof(peer_ss);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    ssize_t n = recvmsg((int)fd, &msg, 0);
    if (n < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? QUIC_ERR_WOULDBLOCK : QUIC_ERR_SYS;
    }
    (void)silly_quic_encode_addr((struct sockaddr *)&peer_ss, peer_buf.data, peer_buf.len);
    quic_extract_pktinfo(&msg, local_buf.data, local_buf.len);
    return (int64_t)n;
}

int64_t silly_quic_udp_send(
    int64_t fd, QuicConstBytes buf, QuicConstBytes peer_buf, QuicConstBytes local_buf) {
    if (fd < 0 || !buf.data || buf.len < 0) {
        return QUIC_ERR_INVAL;
    }
    QuicSockAddr peer_sa;
    if (quic_decode_addr(peer_buf.data, peer_buf.len, &peer_sa) != QUIC_OK) {
        return QUIC_ERR_INVAL;
    }
    struct iovec iov = { .iov_base = (void *)buf.data, .iov_len = (size_t)buf.len };
    uint8_t cbuf[128];
    memset(cbuf, 0, sizeof(cbuf));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &peer_sa.ss;
    msg.msg_namelen = peer_sa.len;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    if (local_buf.data && local_buf.len >= QUIC_ADDR_BUF_SIZE &&
        local_buf.data[0] == peer_buf.data[0]) {
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        if (local_buf.data[0] == 4) {
            cmsg->cmsg_level = IPPROTO_IP;
            cmsg->cmsg_type = IP_PKTINFO;
            cmsg->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
            struct in_pktinfo *pi = (struct in_pktinfo *)CMSG_DATA(cmsg);
            memcpy(&pi->ipi_spec_dst, local_buf.data + 4, 4);
            msg.msg_controllen = CMSG_SPACE(sizeof(struct in_pktinfo));
        } else if (local_buf.data[0] == 6) {
            cmsg->cmsg_level = IPPROTO_IPV6;
            cmsg->cmsg_type = IPV6_PKTINFO;
            cmsg->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
            struct in6_pktinfo *pi6 = (struct in6_pktinfo *)CMSG_DATA(cmsg);
            memcpy(&pi6->ipi6_addr, local_buf.data + 4, 16);
            msg.msg_controllen = CMSG_SPACE(sizeof(struct in6_pktinfo));
        }
    }

    ssize_t n = sendmsg((int)fd, &msg, 0);
    if (n < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? QUIC_ERR_WOULDBLOCK : QUIC_ERR_SYS;
    }
    return (int64_t)n;
}

int64_t silly_quic_udp_close(int64_t fd) {
    if (fd < 0) {
        return QUIC_ERR_INVAL;
    }
    return close((int)fd) == 0 ? QUIC_OK : QUIC_ERR_SYS;
}

int64_t silly_quic_udp_open_client(QuicConstBytes peer_addr20, int64_t ecn_enabled) {
    QuicSockAddr peer;
    if (quic_decode_addr(peer_addr20.data, peer_addr20.len, &peer) != QUIC_OK) {
        return QUIC_ERR_INVAL;
    }
    int family = peer.ss.ss_family;
    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0) {
        return QUIC_ERR_SYS;
    }
    if (quic_configure_udp_fd(fd, family) != QUIC_OK) {
        close(fd);
        return QUIC_ERR_SYS;
    }
    if (ecn_enabled != 0) {
        int on = 1;
        int rc = (family == AF_INET6)
                     ? setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, &on, sizeof(on))
                     : setsockopt(fd, IPPROTO_IP, IP_RECVTOS, &on, sizeof(on));
        if (rc < 0) {
            close(fd);
            return QUIC_ERR_SYS;
        }
    }
    QuicSockAddr bind_sa;
    memset(&bind_sa, 0, sizeof(bind_sa));
    bind_sa.ss.ss_family = (sa_family_t)family;
    bind_sa.len = (family == AF_INET6) ? (socklen_t)sizeof(struct sockaddr_in6)
                                       : (socklen_t)sizeof(struct sockaddr_in);
    if (bind(fd, (struct sockaddr *)&bind_sa.ss, bind_sa.len) < 0) {
        close(fd);
        return QUIC_ERR_SYS;
    }
    return (int64_t)fd;
}

static int64_t quic_extract_ecn(const struct msghdr *msg) {
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR((struct msghdr *)msg); cmsg != NULL;
        cmsg = CMSG_NXTHDR((struct msghdr *)msg, cmsg)) {
        if ((cmsg->cmsg_level == IPPROTO_IP &&
                (cmsg->cmsg_type == IP_RECVTOS || cmsg->cmsg_type == IP_TOS)) ||
            (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_TCLASS)) {
            if (cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
                int val = 0;
                memcpy(&val, CMSG_DATA(cmsg), sizeof(int));
                return (int64_t)(val & 0x03);
            }
            if (cmsg->cmsg_len >= CMSG_LEN(1)) {
                return (int64_t)(*(const uint8_t *)CMSG_DATA(cmsg) & 0x03);
            }
        }
    }
    return 0;
}

int64_t silly_quic_udp_recv_ecn(
    int64_t fd, QuicBytes buf, QuicBytes peer20, QuicBytes local20, QuicI64Slice out_ecn) {
    if (fd < 0 || !buf.data || buf.len <= 0) {
        return QUIC_ERR_INVAL;
    }
    struct sockaddr_storage peer_ss;
    struct iovec iov = { .iov_base = buf.data, .iov_len = (size_t)buf.len };
    uint8_t cbuf[128];
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &peer_ss;
    msg.msg_namelen = sizeof(peer_ss);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    ssize_t n = recvmsg((int)fd, &msg, 0);
    if (n < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? QUIC_ERR_WOULDBLOCK : QUIC_ERR_SYS;
    }
    (void)silly_quic_encode_addr((struct sockaddr *)&peer_ss, peer20.data, peer20.len);
    quic_extract_pktinfo(&msg, local20.data, local20.len);
    if (out_ecn.data && out_ecn.len >= 1) {
        out_ecn.data[0] = quic_extract_ecn(&msg);
    }
    return (int64_t)n;
}

int64_t silly_quic_udp_send_ecn(
    int64_t fd, QuicConstBytes buf, QuicConstBytes peer20, int64_t ecn, QuicI64Slice last_ecn_io) {
    if (fd < 0 || !buf.data || buf.len < 0) {
        return QUIC_ERR_INVAL;
    }
    QuicSockAddr peer_sa;
    if (quic_decode_addr(peer20.data, peer20.len, &peer_sa) != QUIC_OK) {
        return QUIC_ERR_INVAL;
    }
    int64_t masked = ecn & 0x03;
    if (last_ecn_io.data && last_ecn_io.len >= 1 && last_ecn_io.data[0] != masked) {
        int tos = (int)masked;
        int rc = (peer_sa.ss.ss_family == AF_INET6)
                     ? setsockopt((int)fd, IPPROTO_IPV6, IPV6_TCLASS, &tos, sizeof(tos))
                     : setsockopt((int)fd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
        if (rc < 0) {
            return QUIC_ERR_SYS;
        }
        last_ecn_io.data[0] = masked;
    }
    ssize_t n =
        sendto((int)fd, buf.data, (size_t)buf.len, 0, (struct sockaddr *)&peer_sa.ss, peer_sa.len);
    if (n < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? QUIC_ERR_WOULDBLOCK : QUIC_ERR_SYS;
    }
    return (int64_t)n;
}
