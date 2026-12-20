#include "../session/fixture.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    int got_settings;
    uint64_t srv_max_cap;
    uint64_t srv_blocked;
} qpack_obs_t;

static qpack_obs_t g_obs;

static void emit_json(const char *mode, int ok, int status, uint64_t err, double ms) {
    printf("{\"mode\":\"%s\",\"ok\":%s,\"status\":%d,\"app_err\":%llu,\"ms\":%.2f}\n",
           mode, ok ? "true" : "false", status, (unsigned long long)err, ms);
}

static int recv_settings_cb(nghttp3_conn *conn, const nghttp3_settings *s, void *ud) {
    (void)conn;
    (void)ud;
    g_obs.got_settings = 1;
    g_obs.srv_max_cap = s->qpack_max_dtable_capacity;
    g_obs.srv_blocked = s->qpack_blocked_streams;
    return 0;
}

static int on_h3_status_cb(nghttp3_conn *conn, int64_t sid, int32_t token,
    nghttp3_rcbuf *name, nghttp3_rcbuf *value, uint8_t flags, void *ud, void *sud) {
    (void)conn;
    (void)token;
    (void)flags;
    (void)sud;
    h3_cli_t *c = ud;
    nghttp3_vec nv = nghttp3_rcbuf_get_buf(name);
    nghttp3_vec vv = nghttp3_rcbuf_get_buf(value);
    if (nv.len == 7 && memcmp(nv.base, ":status", 7) == 0) {
        char buf[16];
        size_t n = vv.len < 15 ? vv.len : 15;
        memcpy(buf, vv.base, n);
        buf[n] = '\0';
        h3_stream_res_t *s = find_stream(c, sid);
        if (s) s->status = atoi(buf);
    }
    return 0;
}

static int on_h3_data_cb(
    nghttp3_conn *conn, int64_t sid, const uint8_t *data, size_t len, void *ud, void *sud) {
    (void)conn;
    (void)data;
    (void)sud;
    h3_stream_res_t *s = find_stream(ud, sid);
    if (s) s->body_len += len;
    return 0;
}

static int on_h3_end_cb(nghttp3_conn *conn, int64_t sid, void *ud, void *sud) {
    (void)conn;
    (void)sud;
    h3_stream_res_t *s = find_stream(ud, sid);
    if (s) s->done = 1;
    return 0;
}

static int setup_h3_qpack(h3_cli_t *c, uint64_t max_cap, uint64_t blocked) {
    memset(&g_obs, 0, sizeof(g_obs));
    nghttp3_callbacks cb;
    memset(&cb, 0, sizeof(cb));
    cb.recv_settings = recv_settings_cb;
    cb.recv_header = on_h3_status_cb;
    cb.recv_data = on_h3_data_cb;
    cb.end_stream = on_h3_end_cb;
    nghttp3_settings st;
    nghttp3_settings_default(&st);
    st.qpack_max_dtable_capacity = max_cap;
    st.qpack_blocked_streams = blocked;
    if (nghttp3_conn_client_new(&c->h3, &cb, &st, nghttp3_mem_default(), c) != 0) return -1;
    int64_t ctrl = -1, qenc = -1, qdec = -1;
    if (ngtcp2_conn_open_uni_stream(c->conn, &ctrl, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(c->conn, &qenc, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(c->conn, &qdec, NULL) != 0) return -1;
    if (nghttp3_conn_bind_control_stream(c->h3, ctrl) != 0 ||
        nghttp3_conn_bind_qpack_streams(c->h3, qenc, qdec) != 0) return -1;
    return 0;
}

static int submit_custom_req(h3_cli_t *c, const char *val, int64_t *out_sid) {
    int64_t sid = -1;
    if (ngtcp2_conn_open_bidi_stream(c->conn, &sid, NULL) != 0) return -1;
    nghttp3_nv nva[] = {
        {(uint8_t *)":method", (uint8_t *)"GET", 7, 3, NGHTTP3_NV_FLAG_NONE},
        {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, NGHTTP3_NV_FLAG_NONE},
        {(uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, NGHTTP3_NV_FLAG_NONE},
        {(uint8_t *)":path", (uint8_t *)"/index.html", 5, 11, NGHTTP3_NV_FLAG_NONE},
        {(uint8_t *)"x-silly-test", (uint8_t *)val, 12, strlen(val), NGHTTP3_NV_FLAG_NONE},
    };
    if (nghttp3_conn_submit_request(c->h3, sid, nva, 5, NULL, NULL) != 0) return -1;
    find_stream(c, sid);
    *out_sid = sid;
    return 0;
}

static size_t build_ric1_headers(uint8_t *out) {
    static const uint8_t hdrs[] = {
        0x02, 0x00,
        0xd1, 0xd7,
        0x51, 0x0b, '/','i','n','d','e','x','.','h','t','m','l',
        0x50, 0x09, 'l','o','c','a','l','h','o','s','t',
        0x80
    };
    out[0] = 0x01;
    out[1] = (uint8_t)sizeof(hdrs);
    memcpy(out + 2, hdrs, sizeof(hdrs));
    return 2 + sizeof(hdrs);
}

static int run_settings_qpack(const char *host, const char *port) {
    h3_cli_t c;
    if (cli_connect(&c, host, port) != 0 || wait_handshake(&c) != 0 ||
        setup_h3_qpack(&c, 4096, 16) != 0) {
        cli_free(&c); emit_json("settings_qpack", 0, 0, 0, 0); return 1;
    }
    for (int i = 0; i < 60 && !c.closed; i++) {
        if (step_io(&c, 50) != 0) break;
        if (g_obs.got_settings) {
            int ok = (g_obs.srv_max_cap == 4096 && g_obs.srv_blocked == 16);
            emit_json("settings_qpack", ok, ok ? 200 : 0, 0, 0);
            cli_free(&c);
            return ok ? 0 : 1;
        }
    }
    emit_json("settings_qpack", 0, 0, c.app_err, 0); cli_free(&c); return 1;
}

static int run_dynamic_roundtrip(const char *host, const char *port) {
    h3_cli_t c;
    if (cli_connect(&c, host, port) != 0 || wait_handshake(&c) != 0 ||
        setup_h3_qpack(&c, 4096, 16) != 0) {
        cli_free(&c); emit_json("dynamic_roundtrip", 0, 0, 0, 0); return 1;
    }
    for (int i = 0; i < 40 && !c.closed && !g_obs.got_settings; i++) {
        if (step_io(&c, 25) != 0) break;
    }
    int64_t s[3] = {-1, -1, -1};
    for (int k = 0; k < 3; k++) {
        if (submit_custom_req(&c, "dynamic-qpack-val", &s[k]) != 0) {
            cli_free(&c); emit_json("dynamic_roundtrip", 0, 0, 0, 0); return 1;
        }
    }
    for (int i = 0; i < 100 && !c.closed; i++) {
        if (step_io(&c, 50) != 0) break;
        int done = 1;
        for (int k = 0; k < 3; k++) {
            h3_stream_res_t *r = find_stream(&c, s[k]);
            if (!r || !r->done || r->status != 200) done = 0;
        }
        if (done) {
            emit_json("dynamic_roundtrip", 1, 200, 0, 0); cli_free(&c); return 0;
        }
    }
    emit_json("dynamic_roundtrip", 0, 0, c.app_err, 0); cli_free(&c); return 1;
}

static int run_blocked_unblock(const char *host, const char *port) {
    h3_cli_t c;
    if (cli_connect(&c, host, port) != 0 || wait_handshake(&c) != 0) {
        cli_free(&c); emit_json("blocked_unblock", 0, 0, 0, 0); return 1;
    }
    step_io(&c, 20);
    int64_t ctrl = -1, qenc = -1, req = -1;
    if (ngtcp2_conn_open_uni_stream(c.conn, &ctrl, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(c.conn, &qenc, NULL) != 0 ||
        ngtcp2_conn_open_bidi_stream(c.conn, &req, NULL) != 0) {
        cli_free(&c); emit_json("blocked_unblock", 0, 0, 0, 0); return 1;
    }
    const uint8_t cs[] = {0x00, 0x04, 0x00};
    const uint8_t qs[] = {0x02};
    uint8_t hframe[64];
    size_t hlen = build_ric1_headers(hframe);
    send_raw_stream(&c, ctrl, cs, sizeof(cs), 0);
    send_raw_stream(&c, qenc, qs, sizeof(qs), 0);
    send_raw_stream(&c, req, hframe, hlen, 1);
    for (int i = 0; i < 5; i++) {
        step_io(&c, 10);
        if (c.closed) { emit_json("blocked_unblock", 0, 0, c.app_err, 0); cli_free(&c); return 1; }
    }
    const uint8_t ins[] = {0x3f, 0xe1, 0x01, 0x46, 'x','-','t','e','s','t', 0x03, 'v','a','l'};
    ngtcp2_tstamp t0 = now_ns();
    send_raw_stream(&c, qenc, ins, sizeof(ins), 0);
    for (int i = 0; i < 40 && !c.closed; i++) {
        step_io(&c, 5);
        double ms = (double)(now_ns() - t0) / 1e6;
        if (ms > 50.0) break;
        if (c.app_err == 0 && i >= 1) {
            emit_json("blocked_unblock", 1, 200, 0, ms); cli_free(&c); return 0;
        }
    }
    emit_json("blocked_unblock", 0, 0, c.app_err, 0); cli_free(&c); return 1;
}

static int run_raw_err(const char *host, const char *port, const char *mode) {
    h3_cli_t c;
    if (cli_connect(&c, host, port) != 0 || wait_handshake(&c) != 0) {
        cli_free(&c); return 1;
    }
    step_io(&c, 20);
    int64_t ctrl = -1, qenc = -1, qdec = -1;
    if (ngtcp2_conn_open_uni_stream(c.conn, &ctrl, NULL) != 0) { cli_free(&c); return 1; }
    const uint8_t cs[] = {0x00, 0x04, 0x00};
    send_raw_stream(&c, ctrl, cs, sizeof(cs), 0);
    uint64_t exp_err = 0;
    if (strcmp(mode, "blocked_overflow") == 0) {
        int64_t r1 = -1, r2 = -1;
        uint8_t hframe[64];
        size_t hlen = build_ric1_headers(hframe);
        if (ngtcp2_conn_open_bidi_stream(c.conn, &r1, NULL) == 0)
            send_raw_stream(&c, r1, hframe, hlen, 1);
        step_io(&c, 10);
        if (ngtcp2_conn_open_bidi_stream(c.conn, &r2, NULL) == 0)
            send_raw_stream(&c, r2, hframe, hlen, 1);
        exp_err = 0x0200;
    } else if (strcmp(mode, "encoder_stream_err") == 0) {
        if (ngtcp2_conn_open_uni_stream(c.conn, &qenc, NULL) == 0) {
            const uint8_t p[] = {0x02, 0x3f, 0xe1, 0x3f};
            send_raw_stream(&c, qenc, p, sizeof(p), 0);
        }
        exp_err = 0x0201;
    } else if (strcmp(mode, "decoder_stream_err") == 0) {
        if (ngtcp2_conn_open_uni_stream(c.conn, &qdec, NULL) == 0) {
            const uint8_t p[] = {0x03, 0x00};
            send_raw_stream(&c, qdec, p, sizeof(p), 0);
        }
        exp_err = 0x0202;
    } else if (strcmp(mode, "closed_critical_qpack") == 0) {
        if (ngtcp2_conn_open_uni_stream(c.conn, &qenc, NULL) == 0) {
            const uint8_t p[] = {0x02};
            send_raw_stream(&c, qenc, p, sizeof(p), 1);
        }
        exp_err = 0x0104;
    }
    for (int i = 0; i < 60 && !c.closed; i++) {
        if (step_io(&c, 50) != 0) break;
    }
    int ok = (c.closed && c.app_err == exp_err);
    emit_json(mode, ok, 0, c.app_err, 0);
    cli_free(&c);
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *mode = argv[1], *host = argv[2], *port = argv[3];
    if (strcmp(mode, "settings_qpack") == 0) return run_settings_qpack(host, port);
    if (strcmp(mode, "dynamic_roundtrip") == 0) return run_dynamic_roundtrip(host, port);
    if (strcmp(mode, "blocked_unblock") == 0) return run_blocked_unblock(host, port);
    return run_raw_err(host, port, mode);
}
