#ifndef SILLY_QUIC_INTERNAL_H
#define SILLY_QUIC_INTERNAL_H

#include <stdint.h>
#include <sys/socket.h>

#define QUIC_MAX_UDP_PAYLOAD 1452
#define QUIC_EVENT_RING_CAP 256
#define QUIC_MAX_CONNS 128
#define QUIC_ADDR_BUF_SIZE 20

#define QUIC_OK 0
#define QUIC_ERR_SYS -1
#define QUIC_ERR_WOULDBLOCK -11
#define QUIC_ERR_INVAL -22

typedef struct {
    uint8_t *data;
    int64_t len;
} QuicBytes;

typedef struct {
    const uint8_t *data;
    int64_t len;
} QuicConstBytes;

typedef struct {
    struct sockaddr_storage ss;
    socklen_t len;
} QuicSockAddr;

#endif /* SILLY_QUIC_INTERNAL_H */
