#ifndef SILLY_QUIC_INTERNAL_H
#define SILLY_QUIC_INTERNAL_H

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/ssl.h>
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
#define QUIC_RECV_NEW_INITIAL -30
#define QUIC_RECV_DROPPED -31
#define QUIC_ERR_HANDSHAKE_TIMEOUT -236

#define QUIC_EV_CONN_OPEN 1
#define QUIC_EV_STREAM_DATA 2
#define QUIC_EV_STREAM_FIN 3
#define QUIC_EV_STREAM_RESET 4
#define QUIC_EV_STOP_SENDING 5
#define QUIC_EV_CONN_CLOSE 6
#define QUIC_EV_ERR_OVERFLOW 7

typedef struct {
    uint8_t *data;
    int64_t len;
} QuicBytes;

typedef struct {
    const uint8_t *data;
    int64_t len;
} QuicConstBytes;

typedef struct {
    int64_t *data;
    int64_t len;
} QuicI64Slice;

typedef struct {
    struct sockaddr_storage ss;
    socklen_t len;
} QuicSockAddr;

typedef struct {
    int64_t type;
    int64_t conn_id;
    int64_t stream_id;
    uint64_t error_code;
    int64_t data_len;
    uint8_t data[2048];
} QuicEvent;

typedef struct QuicEngine QuicEngine;

typedef struct {
    int in_use;
    int64_t conn_id;
    QuicEngine *engine;
    ngtcp2_conn *conn;
    SSL *ssl;
    ngtcp2_crypto_ossl_ctx *ossl_ctx;
    ngtcp2_crypto_conn_ref conn_ref;
    ngtcp2_cid scid;
    QuicSockAddr peer_addr;
    QuicSockAddr local_addr;
    int handshake_completed;
    int closing;
    int addr_validated;
    uint64_t bytes_recv;
    uint64_t bytes_sent;
    uint64_t initial_pkts_recv;
    uint64_t initial_pkts_sent;
    uint64_t amp_limit;
    uint64_t max_initial_pkts;
    uint64_t rtt_mult;
    uint64_t idle_cap_ns;
    ngtcp2_tstamp created_ns;
    ngtcp2_tstamp handshake_deadline_ns;
} QuicConn;

struct QuicEngine {
    SSL_CTX *ssl_ctx;
    QuicConn conns[QUIC_MAX_CONNS];
    size_t max_conns;
    size_t active_handshakes;
    QuicEvent events[QUIC_EVENT_RING_CAP];
    size_t ev_head;
    size_t ev_tail;
    size_t ev_count;
    int64_t next_conn_id;
    uint64_t initial_max_streams_bidi;
    uint64_t initial_max_stream_data_bidi_remote;
    uint64_t initial_max_data;
    uint64_t max_idle_timeout_ns;
    int ev_overflow;
};

ngtcp2_tstamp silly_quic_timestamp(void);
void silly_quic_push_event(QuicEngine *eng, int64_t type, int64_t conn_id,
                           int64_t stream_id, uint64_t error_code,
                           const uint8_t *data, size_t len);
void silly_quic_conn_cleanup(QuicConn *qc);
QuicConn *silly_quic_find_conn_by_id(QuicEngine *eng, int64_t conn_id);
void silly_quic_fill_callbacks(ngtcp2_callbacks *cb);
int silly_quic_decode_addr(QuicConstBytes addr, QuicSockAddr *out);
int silly_quic_encode_addr(const struct sockaddr *sa, uint8_t *out, int64_t len);
void silly_quic_apply_transport_params(const QuicEngine *eng,
                                       ngtcp2_transport_params *params);

static inline size_t silly_quic_amp_clamp(const QuicConn *qc, size_t len) {
    if (qc->addr_validated) {
        return len;
    }
    uint64_t limit = qc->amp_limit * qc->bytes_recv;
    uint64_t budget = limit > qc->bytes_sent ? (limit - qc->bytes_sent) : 0;
    return (uint64_t)len > budget ? (size_t)budget : len;
}

#endif
