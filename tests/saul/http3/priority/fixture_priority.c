#include "../session/fixture.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_CHUNKS 4096

typedef struct {
    h3_cli_t base;
    int seq;
    int chunk_seq;
    int64_t chunk_sids[MAX_CHUNKS];
    size_t nchunks;
    int first_chunk[MAX_STREAMS];
    int done_seq[MAX_STREAMS];
    ngtcp2_tstamp start_ns;
    ngtcp2_tstamp done_ns[MAX_STREAMS];
    int64_t ctrl_sid;
} prio_cli_t;

static int prio_slot(prio_cli_t *p, int64_t sid) {
    for (size_t i = 0; i < p->base.nstreams; i++) {
        if (p->base.streams[i].id == sid) return (int)i;
    }
    return -1;
}

static int on_recv_data(
    nghttp3_conn *conn, int64_t sid, const uint8_t *data, size_t datalen,
    void *user_data, void *stream_user_data) {
    (void)conn;
    (void)data;
    (void)stream_user_data;
    prio_cli_t *p = (prio_cli_t *)user_data;
    h3_stream_res_t *r = find_stream(&p->base, sid);
    if (r) r->body_len += datalen;
    int idx = prio_slot(p, sid);
    if (idx >= 0 && datalen > 0) {
        p->chunk_seq++;
        if (p->first_chunk[idx] == 0) p->first_chunk[idx] = p->chunk_seq;
        if (p->nchunks < MAX_CHUNKS) p->chunk_sids[p->nchunks++] = sid;
    }
    if (datalen > 0 && p->base.conn) {
        ngtcp2_conn_extend_max_stream_offset(p->base.conn, sid, datalen);
        ngtcp2_conn_extend_max_offset(p->base.conn, datalen);
    }
    return 0;
}

static int on_end_stream(
    nghttp3_conn *conn, int64_t sid, void *user_data, void *stream_user_data) {
    (void)conn;
    (void)stream_user_data;
    prio_cli_t *p = (prio_cli_t *)user_data;
    h3_stream_res_t *r = find_stream(&p->base, sid);
    if (r) r->done = 1;
    int idx = prio_slot(p, sid);
    if (idx >= 0 && p->done_seq[idx] == 0) {
        p->done_seq[idx] = ++p->seq;
        p->done_ns[idx] = now_ns();
    }
    return 0;
}

static int on_recv_header(
    nghttp3_conn *conn, int64_t sid, int32_t token, nghttp3_rcbuf *name,
    nghttp3_rcbuf *value, uint8_t flags, void *user_data, void *stream_user_data) {
    (void)conn;
    (void)token;
    (void)flags;
    (void)stream_user_data;
    prio_cli_t *p = (prio_cli_t *)user_data;
    nghttp3_vec nv = nghttp3_rcbuf_get_buf(name);
    nghttp3_vec vv = nghttp3_rcbuf_get_buf(value);
    if (nv.len == 7 && memcmp(nv.base, ":status", 7) == 0 && vv.len >= 3) {
        h3_stream_res_t *r = find_stream(&p->base, sid);
        if (r) r->status = atoi((const char *)vv.base);
    }
    return 0;
}

static int on_stream_close(
    nghttp3_conn *conn, int64_t sid, uint64_t app_err, void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)stream_user_data;
    prio_cli_t *p = (prio_cli_t *)user_data;
    h3_stream_res_t *r = find_stream(&p->base, sid);
    if (r) {
        r->app_err = app_err;
        r->done = 1;
    }
    return 0;
}

static int setup_prio_h3(prio_cli_t *p) {
    nghttp3_callbacks cb = {0};
    cb.recv_header = on_recv_header;
    cb.recv_data = on_recv_data;
    cb.end_stream = on_end_stream;
    cb.stream_close = on_stream_close;
    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    if (nghttp3_conn_client_new(&p->base.h3, &cb, &settings, nghttp3_mem_default(), p) != 0) {
        return -1;
    }
    int64_t ctrl = -1, qenc = -1, qdec = -1;
    if (ngtcp2_conn_open_uni_stream(p->base.conn, &ctrl, NULL) != 0) return -1;
    if (ngtcp2_conn_open_uni_stream(p->base.conn, &qenc, NULL) != 0) return -1;
    if (ngtcp2_conn_open_uni_stream(p->base.conn, &qdec, NULL) != 0) return -1;
    p->ctrl_sid = ctrl;
    return nghttp3_conn_bind_control_stream(p->base.h3, ctrl) == 0 &&
           nghttp3_conn_bind_qpack_streams(p->base.h3, qenc, qdec) == 0 ? 0 : -1;
}

static int submit_prio(prio_cli_t *p, const char *path, const char *prio, int64_t *out_sid) {
    int64_t sid = -1;
    if (ngtcp2_conn_open_bidi_stream(p->base.conn, &sid, NULL) != 0) return -1;
    if (p->base.nstreams >= MAX_STREAMS) return -1;
    h3_stream_res_t *r = &p->base.streams[p->base.nstreams++];
    memset(r, 0, sizeof(*r));
    r->id = sid;
    nghttp3_nv nvs[5];
    size_t nnv = 4;
    nvs[0] = (nghttp3_nv){(uint8_t *)":method", (uint8_t *)"GET", 7, 3, NGHTTP3_NV_FLAG_NONE};
    nvs[1] = (nghttp3_nv){(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, NGHTTP3_NV_FLAG_NONE};
    nvs[2] = (nghttp3_nv){(uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, NGHTTP3_NV_FLAG_NONE};
    nvs[3] = (nghttp3_nv){(uint8_t *)":path", (uint8_t *)path, 5, strlen(path), NGHTTP3_NV_FLAG_NONE};
    if (prio != NULL) {
        nvs[4] = (nghttp3_nv){(uint8_t *)"priority", (uint8_t *)prio, 8, strlen(prio), NGHTTP3_NV_FLAG_NONE};
        nnv = 5;
    }
    if (nghttp3_conn_submit_request(p->base.h3, sid, nvs, nnv, NULL, NULL) != 0) return -1;
    *out_sid = sid;
    return 0;
}

static size_t encode_varint(uint8_t *buf, uint64_t v) {
    if (v < 64) { buf[0] = (uint8_t)v; return 1; }
    if (v < 16384) {
        buf[0] = (uint8_t)(0x40 | (v >> 8));
        buf[1] = (uint8_t)(v & 0xff);
        return 2;
    }
    buf[0] = (uint8_t)(0x80 | (v >> 24));
    buf[1] = (uint8_t)((v >> 16) & 0xff);
    buf[2] = (uint8_t)((v >> 8) & 0xff);
    buf[3] = (uint8_t)(v & 0xff);
    return 4;
}

static int send_priority_update(prio_cli_t *p, int64_t on_sid, uint64_t elem_id, const char *val, int fin) {
    uint8_t frame[128], payload[112];
    size_t plen = encode_varint(payload, elem_id);
    size_t vlen = strlen(val);
    if (plen + vlen > sizeof(payload)) return -1;
    memcpy(payload + plen, val, vlen);
    plen += vlen;
    size_t flen = encode_varint(frame, 0x0f0700ULL);
    flen += encode_varint(frame + flen, plen);
    memcpy(frame + flen, payload, plen);
    flen += plen;
    return send_raw_stream(&p->base, on_sid, frame, flen, fin);
}

static int wait_done(prio_cli_t *p, size_t count, int timeout_ms) {
    ngtcp2_tstamp dl = now_ns() + (ngtcp2_tstamp)timeout_ms * 1000000ULL;
    while (now_ns() < dl) {
        if (step_io(&p->base, 20) != 0) return -1;
        size_t done = 0;
        for (size_t i = 0; i < count; i++) {
            if (p->base.streams[i].done) done++;
        }
        if (done == count) return 0;
    }
    return -1;
}

static int wait_close(prio_cli_t *p, int timeout_ms) {
    ngtcp2_tstamp dl = now_ns() + (ngtcp2_tstamp)timeout_ms * 1000000ULL;
    while (now_ns() < dl && !p->base.closed) {
        if (step_io(&p->base, 20) != 0) break;
    }
    return p->base.closed ? 0 : -1;
}

static int run_urgency_preempt(const char *host, const char *port) {
    prio_cli_t p = {0};
    if (cli_connect(&p.base, host, port) != 0) { fprintf(stderr, "connect fail\n"); return 1; }
    if (wait_handshake(&p.base) != 0) { fprintf(stderr, "hs fail\n"); return 1; }
    if (setup_prio_h3(&p) != 0) { fprintf(stderr, "h3 fail\n"); return 1; }
    p.start_ns = now_ns();
    int64_t s_low = -1, s_high = -1;
    if (submit_prio(&p, "/large_a.bin", "u=6", &s_low) != 0) { fprintf(stderr, "sub0 fail\n"); return 1; }
    if (submit_prio(&p, "/urgent.bin", "u=0", &s_high) != 0) { fprintf(stderr, "sub1 fail\n"); return 1; }
    if (wait_done(&p, 2, 5000) != 0) {
        fprintf(stderr, "wait_done fail: s0=(done=%d st=%d len=%zu) s1=(done=%d st=%d len=%zu)\n",
                p.base.streams[0].done, p.base.streams[0].status, p.base.streams[0].body_len,
                p.base.streams[1].done, p.base.streams[1].status, p.base.streams[1].body_len);
        return 1;
    }
    int ok = p.base.streams[0].status == 200 && p.base.streams[1].status == 200 &&
             p.base.streams[0].body_len == 32768 && p.base.streams[1].body_len == 4096 &&
             p.done_seq[1] < p.done_seq[0];
    if (!ok) {
        fprintf(stderr, "urgency_preempt: s0=(st=%d len=%zu seq=%d) s1=(st=%d len=%zu seq=%d)\n",
                p.base.streams[0].status, p.base.streams[0].body_len, p.done_seq[0],
                p.base.streams[1].status, p.base.streams[1].body_len, p.done_seq[1]);
    }
    cli_free(&p.base);
    return ok ? 0 : 1;
}

static int run_non_inc_fifo(const char *host, const char *port) {
    prio_cli_t p = {0};
    if (cli_connect(&p.base, host, port) != 0 || wait_handshake(&p.base) != 0 || setup_prio_h3(&p) != 0) return 1;
    int64_t s1 = -1, s2 = -1;
    if (submit_prio(&p, "/large_a.bin", "u=3", &s1) != 0) return 1;
    if (submit_prio(&p, "/large_b.bin", "u=3", &s2) != 0) return 1;
    if (wait_done(&p, 2, 5000) != 0) return 1;
    int ok = p.base.streams[0].status == 200 && p.base.streams[1].status == 200 &&
             p.base.streams[0].body_len == 32768 && p.base.streams[1].body_len == 32768 &&
             p.done_seq[0] < p.done_seq[1];
    cli_free(&p.base);
    return ok ? 0 : 1;
}

static int run_inc_fairness(const char *host, const char *port) {
    prio_cli_t p = {0};
    if (cli_connect(&p.base, host, port) != 0 || wait_handshake(&p.base) != 0 || setup_prio_h3(&p) != 0) return 1;
    p.start_ns = now_ns();
    int64_t s1 = -1, s2 = -1;
    if (submit_prio(&p, "/large_a.bin", "u=3, i", &s1) != 0) return 1;
    if (submit_prio(&p, "/large_b.bin", "u=3, i", &s2) != 0) return 1;
    if (wait_done(&p, 2, 5000) != 0) return 1;
    double d0 = (double)(p.done_ns[0] - p.start_ns);
    double d1 = (double)(p.done_ns[1] - p.start_ns);
    double ratio = d0 > d1 ? d0 / d1 : d1 / d0;
    int switches = 0;
    for (size_t i = 1; i < p.nchunks; i++) {
        if (p.chunk_sids[i] != p.chunk_sids[i - 1]) switches++;
    }
    int ok = p.base.streams[0].status == 200 && p.base.streams[1].status == 200 &&
             p.base.streams[0].body_len == 32768 && p.base.streams[1].body_len == 32768 &&
             switches >= 1 && ratio < 3.0;
    cli_free(&p.base);
    return ok ? 0 : 1;
}

static int run_priority_update_dynamic(const char *host, const char *port) {
    prio_cli_t p = {0};
    if (cli_connect(&p.base, host, port) != 0 || wait_handshake(&p.base) != 0 || setup_prio_h3(&p) != 0) return 1;
    if (step_io(&p.base, 20) != 0) return 1;
    int64_t sa = -1, sb = -1, sc = -1;
    if (submit_prio(&p, "/large_a.bin", "u=2", &sa) != 0) return 1;
    if (submit_prio(&p, "/large_b.bin", "u=6", &sb) != 0) return 1;
    if (send_priority_update(&p, p.ctrl_sid, (uint64_t)sb, "u=0", 0) != 0) return 1;
    if (send_priority_update(&p, p.ctrl_sid, 8, "u=1", 0) != 0) return 1;
    if (submit_prio(&p, "/urgent.bin", NULL, &sc) != 0) return 1;
    if (wait_done(&p, 3, 5000) != 0) return 1;
    int ok = p.base.streams[0].body_len == 32768 && p.base.streams[1].body_len == 32768 &&
             p.base.streams[2].body_len == 4096 && p.done_seq[1] < p.done_seq[0];
    cli_free(&p.base);
    return ok ? 0 : 1;
}

static int run_priority_errors(const char *host, const char *port) {
    prio_cli_t p1 = {0};
    if (cli_connect(&p1.base, host, port) != 0 || wait_handshake(&p1.base) != 0 || setup_prio_h3(&p1) != 0) return 1;
    if (step_io(&p1.base, 20) != 0) return 1;
    if (send_priority_update(&p1, p1.ctrl_sid, 1, "u=0", 0) != 0) return 1;
    if (wait_close(&p1, 2000) != 0 || p1.base.app_err != 0x0108ULL) return 1;
    cli_free(&p1.base);

    prio_cli_t p2 = {0};
    if (cli_connect(&p2.base, host, port) != 0 || wait_handshake(&p2.base) != 0 || setup_prio_h3(&p2) != 0) return 1;
    int64_t sid = -1;
    if (ngtcp2_conn_open_bidi_stream(p2.base.conn, &sid, NULL) != 0) return 1;
    if (send_priority_update(&p2, sid, 0, "u=0", 1) != 0) return 1;
    if (wait_close(&p2, 2000) != 0 || p2.base.app_err != 0x0105ULL) return 1;
    cli_free(&p2.base);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <mode> <host> <port>\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1], *host = argv[2], *port = argv[3];
    if (strcmp(mode, "urgency_preempt") == 0) return run_urgency_preempt(host, port);
    if (strcmp(mode, "non_inc_fifo") == 0) return run_non_inc_fifo(host, port);
    if (strcmp(mode, "inc_fairness") == 0) return run_inc_fairness(host, port);
    if (strcmp(mode, "priority_update_dynamic") == 0) return run_priority_update_dynamic(host, port);
    if (strcmp(mode, "priority_errors") == 0) return run_priority_errors(host, port);
    fprintf(stderr, "unknown mode: %s\n", mode);
    return 2;
}
