#include <pthread.h>

typedef struct {
    int64_t version;
    int64_t (*engine_new)(int64_t verify_peer, client_bytes ca_file, int64_t max_conns);
    void (*engine_free)(int64_t eng);
    int64_t (*conn_open)(int64_t eng, client_bytes sni_host, client_bytes peer20,
        client_bytes local20, client_ints meta_i64);
    int64_t (*conn_recv)(int64_t eng, int64_t conn_id, client_bytes pkt, client_bytes peer20,
        client_bytes local20, int64_t ecn, int64_t ecn_enabled);
    int64_t (*conn_write_pkt)(
        int64_t eng, int64_t conn_id, client_bytes out_pkt, client_ints out_meta);
    int64_t (*open_bidi_stream)(int64_t eng, int64_t conn_id);
    int64_t (*open_uni_stream)(int64_t eng, int64_t conn_id);
    int64_t (*write_stream)(int64_t eng, int64_t conn_id, int64_t stream_id, client_bytes data,
        int64_t fin, client_bytes out_pkt, client_ints out_meta);
    int64_t (*shutdown_stream)(int64_t eng, int64_t conn_id, int64_t stream_id, int64_t app_err);
    int64_t (*close_conn)(int64_t eng, int64_t conn_id, int64_t app_err, client_bytes out_pkt);
    int64_t (*handle_expiry)(int64_t eng);
    int64_t (*poll_event)(int64_t eng, client_ints meta_i64, client_bytes out_data);
    int64_t (*udp_open_client)(client_bytes peer_addr20, int64_t ecn_enabled);
    int64_t (*udp_recv_ecn)(int64_t fd, client_bytes buf, client_bytes peer20, client_bytes local20,
        client_ints out_ecn);
    int64_t (*udp_send_ecn)(
        int64_t fd, client_bytes buf, client_bytes peer20, int64_t ecn, client_ints last_ecn_io);
    int64_t (*udp_close)(int64_t fd);
} SillyClientQuicOps;

static const SillyClientQuicOps *g_quic_ops = NULL;

static void *quic_dlsym(const char *name) {
#ifdef __APPLE__
    void *scope = (void *)-2;
#else
    void *scope = RTLD_DEFAULT;
#endif
    return dlsym(scope, name);
}

int64_t silly_client_quic_register(int64_t ops_ptr) {
    if (ops_ptr == 0) {
        return 0;
    }
    const SillyClientQuicOps *ops = (const SillyClientQuicOps *)(intptr_t)ops_ptr;
    if (ops->version != 1) {
        return 0;
    }
    __atomic_store_n(&g_quic_ops, ops, __ATOMIC_RELEASE);
    return 1;
}

static const SillyClientQuicOps *quic_ops(void) {
    const SillyClientQuicOps *ops = __atomic_load_n(&g_quic_ops, __ATOMIC_ACQUIRE);
    if (ops) {
        return ops;
    }
    typedef int64_t (*dispatch_fn)(void);
    dispatch_fn fn = (dispatch_fn)quic_dlsym("silly_quic_client_dispatch");
    if (!fn) {
        return NULL;
    }
    silly_client_quic_register(fn());
    return __atomic_load_n(&g_quic_ops, __ATOMIC_ACQUIRE);
}

int64_t silly_client_http3_supported(void) {
    return quic_ops() != NULL ? 1 : 0;
}

int64_t silly_client_quic_engine_new(int64_t verify_peer, client_bytes ca_file, int64_t max_conns) {
    const SillyClientQuicOps *o = quic_ops();
    return o ? o->engine_new(verify_peer, ca_file, max_conns) : -C_INVALID;
}

void silly_client_quic_engine_free(int64_t eng) {
    const SillyClientQuicOps *o = quic_ops();
    if (o) {
        o->engine_free(eng);
    }
}

int64_t silly_client_quic_conn_open(int64_t eng, client_bytes sni_host, client_bytes peer20,
    client_bytes local20, client_ints meta_i64) {
    const SillyClientQuicOps *o = quic_ops();
    return o ? o->conn_open(eng, sni_host, peer20, local20, meta_i64) : -C_INVALID;
}

int64_t silly_client_quic_conn_recv(int64_t eng, int64_t conn_id, client_bytes pkt,
    client_bytes peer20, client_bytes local20, client_ints ecn_meta) {
    const SillyClientQuicOps *o = quic_ops();
    int64_t ecn = ecn_meta.len > 0 ? ecn_meta.data[0] : 0;
    int64_t ecn_enabled = ecn_meta.len > 1 ? ecn_meta.data[1] : 0;
    return o ? o->conn_recv(eng, conn_id, pkt, peer20, local20, ecn, ecn_enabled) : -C_INVALID;
}

int64_t silly_client_quic_conn_write_pkt(
    int64_t eng, int64_t conn_id, client_bytes out_pkt, client_ints out_meta) {
    const SillyClientQuicOps *o = quic_ops();
    return o ? o->conn_write_pkt(eng, conn_id, out_pkt, out_meta) : -C_INVALID;
}

int64_t silly_client_quic_open_bidi_stream(int64_t eng, int64_t conn_id) {
    const SillyClientQuicOps *o = quic_ops();
    return o ? o->open_bidi_stream(eng, conn_id) : -C_INVALID;
}

int64_t silly_client_quic_open_uni_stream(int64_t eng, int64_t conn_id) {
    const SillyClientQuicOps *o = quic_ops();
    return o ? o->open_uni_stream(eng, conn_id) : -C_INVALID;
}

int64_t silly_client_quic_write_stream(int64_t eng, int64_t conn_id, client_bytes data,
    client_bytes out_pkt, client_ints stream_meta, client_ints out_meta) {
    const SillyClientQuicOps *o = quic_ops();
    int64_t stream_id = stream_meta.len > 0 ? stream_meta.data[0] : -1;
    int64_t fin = stream_meta.len > 1 ? stream_meta.data[1] : 0;
    return o ? o->write_stream(eng, conn_id, stream_id, data, fin, out_pkt, out_meta) : -C_INVALID;
}

int64_t silly_client_quic_shutdown_stream(
    int64_t eng, int64_t conn_id, int64_t stream_id, int64_t app_err) {
    const SillyClientQuicOps *o = quic_ops();
    return o ? o->shutdown_stream(eng, conn_id, stream_id, app_err) : -C_INVALID;
}

int64_t silly_client_quic_close_conn(
    int64_t eng, int64_t conn_id, int64_t app_err, client_bytes out_pkt) {
    const SillyClientQuicOps *o = quic_ops();
    return o ? o->close_conn(eng, conn_id, app_err, out_pkt) : -C_INVALID;
}

int64_t silly_client_quic_handle_expiry(int64_t eng) {
    const SillyClientQuicOps *o = quic_ops();
    return o ? o->handle_expiry(eng) : -C_INVALID;
}

int64_t silly_client_quic_poll_event(int64_t eng, client_ints meta_i64, client_bytes out_data) {
    const SillyClientQuicOps *o = quic_ops();
    return o ? o->poll_event(eng, meta_i64, out_data) : -C_INVALID;
}

int64_t silly_client_quic_udp_open_client(client_bytes peer_addr20, int64_t ecn_enabled) {
    const SillyClientQuicOps *o = quic_ops();
    return (o && o->udp_open_client) ? o->udp_open_client(peer_addr20, ecn_enabled) : -C_INVALID;
}

int64_t silly_client_quic_udp_recv_ecn(
    int64_t fd, client_bytes buf, client_bytes peer20, client_bytes local20, client_ints out_ecn) {
    const SillyClientQuicOps *o = quic_ops();
    return (o && o->udp_recv_ecn) ? o->udp_recv_ecn(fd, buf, peer20, local20, out_ecn) : -C_INVALID;
}

int64_t silly_client_quic_udp_send_ecn(
    int64_t fd, client_bytes buf, client_bytes peer20, int64_t ecn, client_ints last_ecn_io) {
    const SillyClientQuicOps *o = quic_ops();
    return (o && o->udp_send_ecn) ? o->udp_send_ecn(fd, buf, peer20, ecn, last_ecn_io) : -C_INVALID;
}

int64_t silly_client_quic_udp_close(int64_t fd) {
    const SillyClientQuicOps *o = quic_ops();
    return (o && o->udp_close) ? o->udp_close(fd) : -C_INVALID;
}

typedef int64_t (*silly_quic_conn_telemetry_fn)(
    int64_t eng, int64_t conn_id, client_ints out_i64, client_bytes out_text);

int64_t silly_client_quic_conn_telemetry(
    int64_t eng, int64_t conn_id, client_ints out_i64, client_bytes out_text) {
    static silly_quic_conn_telemetry_fn cached = NULL;
    silly_quic_conn_telemetry_fn fn = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = (silly_quic_conn_telemetry_fn)quic_dlsym("silly_quic_client_conn_telemetry");
        if (fn) {
            __atomic_store_n(&cached, fn, __ATOMIC_RELEASE);
        }
    }
    return fn ? fn(eng, conn_id, out_i64, out_text) : -C_INVALID;
}

static pthread_mutex_t g_h3_client_lock = PTHREAD_MUTEX_INITIALIZER;

void silly_client_quic_lock(void) {
    pthread_mutex_lock(&g_h3_client_lock);
}

void silly_client_quic_unlock(void) {
    pthread_mutex_unlock(&g_h3_client_lock);
}
