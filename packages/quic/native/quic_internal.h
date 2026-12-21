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
#define QUIC_ERR_SYS (-1)
#define QUIC_ERR_WOULDBLOCK (-11)
#define QUIC_ERR_INVAL (-22)
#define QUIC_RECV_NEW_INITIAL (-30)
#define QUIC_RECV_DROPPED (-31)
#define QUIC_ERR_KEY_UPDATE_BUSY (-32)
#define QUIC_ERR_HANDSHAKE_TIMEOUT (-236)

#define QUIC_EV_CONN_OPEN 1
#define QUIC_EV_STREAM_DATA 2
#define QUIC_EV_STREAM_FIN 3
#define QUIC_EV_STREAM_RESET 4
#define QUIC_EV_STOP_SENDING 5
#define QUIC_EV_CONN_CLOSE 6
#define QUIC_EV_ERR_OVERFLOW 7
#define QUIC_EV_EARLY_CONN_OPEN 8
#define QUIC_EV_PATH_VALIDATED 9
#define QUIC_EV_PATH_FAILED 10
#define QUIC_EV_KEY_UPDATED 11
#define QUIC_EV_MAX_STREAMS_BIDI 12
#define QUIC_EV_ECN_CE 13

#define QUIC_TICKET_KEY_CAP 8
/* Packed ticket key slot: 16B name + 32B cipher + 32B mac + 3x8B LE ms timestamps. */
#define QUIC_TICKET_SLOT_BYTES 104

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
    ngtcp2_cid odcid;
    QuicSockAddr peer_addr;
    QuicSockAddr local_addr;
    int handshake_completed;
    int early_opened;
    int resumed;
    int early_data_accepted;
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
    int probing_active;
    QuicSockAddr probing_peer_addr;
    uint64_t probing_bytes_recv;
    uint64_t probing_bytes_sent;
    int key_phase;
    uint64_t key_updates;
} QuicConn;

typedef struct {
    uint8_t name[16];
    uint8_t cipher[32];
    uint8_t mac[32];
    uint64_t start_ms;
    uint64_t issue_end_ms;
    uint64_t accept_end_ms;
} QuicTicketKey;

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
    int resumption_enabled;
    int allow_early_data;
    int64_t max_tickets;
    int64_t ticket_lifetime_s;
    QuicTicketKey ticket_keys[QUIC_TICKET_KEY_CAP];
    size_t ticket_key_count;
    uint8_t scope_digest[32];
    int disable_active_migration;
    uint64_t active_connection_id_limit;
};

ngtcp2_tstamp silly_quic_timestamp(void);
void silly_quic_push_event(QuicEngine *eng, int64_t type, int64_t conn_id, int64_t stream_id,
    uint64_t error_code, const uint8_t *data, size_t len);
void silly_quic_conn_cleanup(QuicConn *qc);
QuicConn *silly_quic_find_conn_by_id(QuicEngine *eng, int64_t conn_id);
void silly_quic_fill_callbacks(ngtcp2_callbacks *cb);
int silly_quic_decode_addr(QuicConstBytes addr, QuicSockAddr *out);
int silly_quic_encode_addr(const struct sockaddr *sa, uint8_t *out, int64_t len);
void silly_quic_apply_transport_params(const QuicEngine *eng, ngtcp2_transport_params *params);
void silly_quic_setup_conn_resumption(QuicEngine *eng, QuicConn *qc);
int64_t silly_quic_engine_set_resumption_policy(int64_t handle, int64_t enabled,
    int64_t allow_early_data, int64_t max_tickets, int64_t lifetime_s);
int64_t silly_quic_engine_set_ticket_keys(
    int64_t handle, QuicConstBytes keys_bytes, int64_t key_count, QuicConstBytes scope_digest);
int silly_quic_sockaddr_eq(const struct sockaddr *a, const struct sockaddr *b);
size_t silly_quic_path_amp_clamp(const QuicConn *qc, const struct sockaddr *dest_peer, size_t len);
int silly_quic_begin_path_validation_cb(ngtcp2_conn *conn, uint32_t flags, const ngtcp2_path *path,
    const ngtcp2_path *fallback_path, void *user_data);
int silly_quic_path_validation_cb(ngtcp2_conn *conn, uint32_t flags, const ngtcp2_path *path,
    const ngtcp2_path *old_path, ngtcp2_path_validation_result res, void *user_data);
int silly_quic_remove_connection_id_cb(ngtcp2_conn *conn, const ngtcp2_cid *cid, void *user_data);
int silly_quic_update_key_cb(ngtcp2_conn *conn, uint8_t *rx_secret, uint8_t *tx_secret,
    ngtcp2_crypto_aead_ctx *rx_aead_ctx, uint8_t *rx_iv, ngtcp2_crypto_aead_ctx *tx_aead_ctx,
    uint8_t *tx_iv, const uint8_t *current_rx_secret, const uint8_t *current_tx_secret,
    size_t secretlen, void *user_data);

static inline size_t silly_quic_amp_clamp(const QuicConn *qc, size_t len) {
    if (qc->addr_validated) {
        return len;
    }
    uint64_t limit = qc->amp_limit * qc->bytes_recv;
    uint64_t budget = limit > qc->bytes_sent ? (limit - qc->bytes_sent) : 0;
    return (uint64_t)len > budget ? (size_t)budget : len;
}

#define SILLY_QUIC_CLIENT_OPS_VERSION 1

typedef struct {
    int64_t version;
    int64_t (*engine_new)(int64_t verify_peer, QuicConstBytes ca_file, int64_t max_conns);
    void (*engine_free)(int64_t eng);
    int64_t (*conn_open)(int64_t eng, QuicConstBytes sni_host, QuicConstBytes peer20,
        QuicConstBytes local20, QuicI64Slice meta_i64);
    int64_t (*conn_recv)(int64_t eng, int64_t conn_id, QuicConstBytes pkt, QuicConstBytes peer20,
        QuicConstBytes local20, int64_t ecn, int64_t ecn_enabled);
    int64_t (*conn_write_pkt)(
        int64_t eng, int64_t conn_id, QuicBytes out_pkt, QuicI64Slice out_meta);
    int64_t (*open_bidi_stream)(int64_t eng, int64_t conn_id);
    int64_t (*open_uni_stream)(int64_t eng, int64_t conn_id);
    int64_t (*write_stream)(int64_t eng, int64_t conn_id, int64_t stream_id, QuicConstBytes data,
        int64_t fin, QuicBytes out_pkt, QuicI64Slice out_meta);
    int64_t (*shutdown_stream)(int64_t eng, int64_t conn_id, int64_t stream_id, int64_t app_err);
    int64_t (*close_conn)(int64_t eng, int64_t conn_id, int64_t app_err, QuicBytes out_pkt);
    int64_t (*handle_expiry)(int64_t eng);
    int64_t (*poll_event)(int64_t eng, QuicI64Slice meta_i64, QuicBytes out_data);
    int64_t (*udp_open_client)(QuicConstBytes peer_addr20, int64_t ecn_enabled);
    int64_t (*udp_recv_ecn)(
        int64_t fd, QuicBytes buf, QuicBytes peer20, QuicBytes local20, QuicI64Slice out_ecn);
    int64_t (*udp_send_ecn)(int64_t fd, QuicConstBytes buf, QuicConstBytes peer20, int64_t ecn,
        QuicI64Slice last_ecn_io);
    int64_t (*udp_close)(int64_t fd);
} SillyQuicClientOps;

typedef struct {
    QuicEngine base;
    int verify_peer;
} QuicClientEngine;

int64_t silly_quic_client_conn_recv(int64_t handle, int64_t conn_id, QuicConstBytes pkt,
    QuicConstBytes peer20, QuicConstBytes local20, int64_t ecn, int64_t ecn_enabled);
int64_t silly_quic_client_conn_write_pkt(
    int64_t handle, int64_t conn_id, QuicBytes out_pkt, QuicI64Slice out_meta);
int64_t silly_quic_client_open_bidi_stream(int64_t handle, int64_t conn_id);
int64_t silly_quic_client_open_uni_stream(int64_t handle, int64_t conn_id);
int64_t silly_quic_client_write_stream(int64_t handle, int64_t conn_id, int64_t stream_id,
    QuicConstBytes data, int64_t fin, QuicBytes out_pkt, QuicI64Slice out_meta);
int64_t silly_quic_client_shutdown_stream(
    int64_t handle, int64_t conn_id, int64_t stream_id, int64_t app_err);
int64_t silly_quic_client_close_conn(
    int64_t handle, int64_t conn_id, int64_t app_err, QuicBytes out_pkt);
int64_t silly_quic_client_handle_expiry(int64_t handle);
int64_t silly_quic_client_poll_event(int64_t handle, QuicI64Slice meta_i64, QuicBytes out_data);

int64_t silly_quic_udp_close(int64_t fd);

int64_t silly_quic_udp_open_client(QuicConstBytes peer_addr20, int64_t ecn_enabled);
int64_t silly_quic_udp_recv_ecn(
    int64_t fd, QuicBytes buf, QuicBytes peer20, QuicBytes local20, QuicI64Slice out_ecn);
int64_t silly_quic_udp_send_ecn(
    int64_t fd, QuicConstBytes buf, QuicConstBytes peer20, int64_t ecn, QuicI64Slice last_ecn_io);

#endif
