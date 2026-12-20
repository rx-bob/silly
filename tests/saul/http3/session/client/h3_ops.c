#include "../fixture.h"
#include <string.h>

static int h3_recv_header_cb(nghttp3_conn *h3, int64_t sid, int32_t tok, nghttp3_rcbuf *name,
    nghttp3_rcbuf *val, uint8_t flags, void *ud, void *sud) {
    (void)h3;
    (void)tok;
    (void)flags;
    (void)sud;
    nghttp3_vec nv = nghttp3_rcbuf_get_buf(name);
    nghttp3_vec vv = nghttp3_rcbuf_get_buf(val);
    if (nv.len == 7 && memcmp(nv.base, ":status", 7) == 0) {
        h3_stream_res_t *s = find_stream(ud, sid);
        if (s) {
            s->status = atoi((const char *)vv.base);
        }
    }
    return 0;
}

static int h3_recv_data_cb(
    nghttp3_conn *h3, int64_t sid, const uint8_t *data, size_t len, void *ud, void *sud) {
    (void)h3;
    (void)data;
    (void)sud;
    h3_stream_res_t *s = find_stream(ud, sid);
    if (s) {
        s->body_len += len;
    }
    return 0;
}

static int h3_stream_close_cb(nghttp3_conn *h3, int64_t sid, uint64_t err, void *ud, void *sud) {
    (void)h3;
    (void)sud;
    h3_stream_res_t *s = find_stream(ud, sid);
    if (s) {
        s->done = 1;
        s->app_err = err;
    }
    return 0;
}

static int h3_shutdown_cb(nghttp3_conn *h3, int64_t id, void *ud) {
    (void)h3;
    (void)id;
    ((h3_cli_t *)ud)->got_goaway = 1;
    return 0;
}

static nghttp3_ssize post_read_cb(nghttp3_conn *h3, int64_t sid, nghttp3_vec *vec, size_t veccnt,
    uint32_t *pflags, void *ud, void *sud) {
    (void)h3;
    (void)sid;
    (void)sud;
    h3_cli_t *c = ud;
    if (veccnt == 0) {
        return 0;
    }
    size_t rem = c->post_len - c->post_off;
    *pflags = NGHTTP3_DATA_FLAG_EOF;
    if (rem == 0) {
        return 0;
    }
    vec[0].base = (uint8_t *)(c->post_body + c->post_off);
    vec[0].len = rem;
    c->post_off += rem;
    return 1;
}

int setup_h3(h3_cli_t *c) {
    nghttp3_callbacks hcb = {
        .recv_header = h3_recv_header_cb,
        .recv_data = h3_recv_data_cb,
        .stream_close = h3_stream_close_cb,
        .shutdown = h3_shutdown_cb,
    };
    nghttp3_settings hset;
    nghttp3_settings_default(&hset);
    if (nghttp3_conn_client_new(&c->h3, &hcb, &hset, NULL, c) != 0) {
        return -1;
    }
    int64_t ctrl = -1;
    int64_t qenc = -1;
    int64_t qdec = -1;
    if (ngtcp2_conn_open_uni_stream(c->conn, &ctrl, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(c->conn, &qenc, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(c->conn, &qdec, NULL) != 0 ||
        nghttp3_conn_bind_control_stream(c->h3, ctrl) != 0 ||
        nghttp3_conn_bind_qpack_streams(c->h3, qenc, qdec) != 0) {
        return -1;
    }
    return 0;
}

int send_raw_stream(h3_cli_t *c, int64_t sid, const uint8_t *data, size_t len, int fin) {
    uint8_t buf[1452];
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi;
    ngtcp2_vec v = { .base = (uint8_t *)data, .len = len };
    uint32_t fl = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
    for (int i = 0; i < 40 && !c->closed; i++) {
        ngtcp2_ssize dl = 0;
        ngtcp2_ssize n = ngtcp2_conn_writev_stream(
            c->conn, &ps.path, &pi, buf, sizeof(buf), &dl, fl, sid, &v, 1, now_ns());
        if (dl > 0) {
            v.base += dl;
            v.len -= (size_t)dl;
        }
        if (n == NGTCP2_ERR_WRITE_MORE) {
            continue;
        }
        if (n < 0) {
            return -1;
        }
        if (n > 0) {
            send(c->fd, buf, (size_t)n, 0);
            if (v.len == 0) {
                return 0;
            }
            continue;
        }
        if (step_io(c, 10) != 0) {
            return -1;
        }
    }
    return -1;
}

int submit_req(
    h3_cli_t *c, const char *method, const char *path, const char *body, int64_t *out_sid) {
    int64_t sid = -1;
    if (ngtcp2_conn_open_bidi_stream(c->conn, &sid, NULL) != 0) {
        return -1;
    }
    nghttp3_nv nva[] = {
        { (uint8_t *)":method", (uint8_t *)method, 7, strlen(method), NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":scheme", (uint8_t *)"https", 7, 5, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":path", (uint8_t *)path, 5, strlen(path), NGHTTP3_NV_FLAG_NONE },
    };
    nghttp3_data_reader dr = { .read_data = post_read_cb };
    nghttp3_data_reader *pdr = NULL;
    if (body) {
        c->post_body = body;
        c->post_len = strlen(body);
        c->post_off = 0;
        pdr = &dr;
    }
    if (nghttp3_conn_submit_request(c->h3, sid, nva, 4, pdr, NULL) != 0) {
        return -1;
    }
    *out_sid = sid;
    return 0;
}
