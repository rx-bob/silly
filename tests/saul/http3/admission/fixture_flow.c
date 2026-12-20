#include "../session/fixture.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_defer_fin = 0;
static const uint8_t *g_chunk_buf = NULL;
static size_t g_chunk_len = 0;
static size_t g_chunk_off = 0;
static int g_chunk_yielded = 0;

static nghttp3_ssize on_chunk_read(nghttp3_conn *conn, int64_t stream_id, nghttp3_vec *vec,
    size_t veccnt, uint32_t *pflags, void *conn_user_data, void *stream_user_data) {
    (void)conn;
    (void)stream_id;
    (void)conn_user_data;
    (void)stream_user_data;
    if (g_chunk_yielded) {
        return NGHTTP3_ERR_WOULDBLOCK;
    }
    size_t rem = g_chunk_len - g_chunk_off;
    size_t n = rem > 8192 ? 8192 : rem;
    if (veccnt > 0 && n > 0) {
        vec[0].base = (uint8_t *)(g_chunk_buf + g_chunk_off);
        vec[0].len = n;
        g_chunk_off += n;
        g_chunk_yielded = 1;
    }
    if (g_chunk_off == g_chunk_len) {
        *pflags |= NGHTTP3_DATA_FLAG_EOF;
    }
    return n > 0 ? 1 : 0;
}

static int submit_chunked_post(h3_cli_t *c, const uint8_t *buf, size_t len, int64_t *out_sid) {
    char cl[32];
    snprintf(cl, sizeof(cl), "%zu", len);
    const nghttp3_nv nvs[] = {
        { (uint8_t *)":method", (uint8_t *)"POST", 7, 4, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":scheme", (uint8_t *)"https", 7, 5, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":path", (uint8_t *)"/index.html", 5, 11, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)"content-length", (uint8_t *)cl, 14, strlen(cl), NGHTTP3_NV_FLAG_NONE },
    };
    g_chunk_buf = buf;
    g_chunk_len = len;
    g_chunk_off = 0;
    g_chunk_yielded = 0;
    nghttp3_data_reader dr = { on_chunk_read };
    if (ngtcp2_conn_open_bidi_stream(c->conn, out_sid, NULL) != 0) {
        return -1;
    }
    return nghttp3_conn_submit_request(c->h3, *out_sid, nvs, 5, &dr, NULL) == 0 ? 0 : -1;
}

static nghttp3_ssize on_defer_read(nghttp3_conn *conn, int64_t stream_id, nghttp3_vec *vec,
    size_t veccnt, uint32_t *pflags, void *conn_user_data, void *stream_user_data) {
    (void)conn;
    (void)stream_id;
    (void)conn_user_data;
    (void)stream_user_data;
    if (g_defer_fin) {
        return NGHTTP3_ERR_WOULDBLOCK;
    }
    if (veccnt > 0) {
        vec[0].base = (uint8_t *)"hello";
        vec[0].len = 5;
    }
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    return 1;
}

static int step_multi(h3_cli_t *cs, int n, int timeout_ms) {
    for (int i = 0; i < n; i++) {
        if (!cs[i].closed && step_io(&cs[i], timeout_ms) != 0) {
            return -1;
        }
    }
    return 0;
}

static int all_streams_200(h3_cli_t *cs, const int64_t *sids, int n) {
    for (int i = 0; i < n; i++) {
        h3_stream_res_t *r = find_stream(&cs[i], sids[i]);
        if (!r || r->status != 200) {
            return 0;
        }
    }
    return 1;
}

static void free_cli_array(h3_cli_t *cs, int n) {
    for (int i = 0; i < n; i++) {
        cli_free(&cs[i]);
    }
}

static int run_multi_conn(const char *host, const char *port) {
    h3_cli_t cs[3];
    int64_t sids[3];
    memset(cs, 0, sizeof(cs));
    for (int i = 0; i < 3; i++) {
        if (cli_connect(&cs[i], host, port) != 0 || wait_handshake(&cs[i]) != 0 ||
            setup_h3(&cs[i]) != 0 ||
            submit_req(&cs[i], "GET", "/index.html", NULL, &sids[i]) != 0) {
            free_cli_array(cs, i + 1);
            return 1;
        }
    }
    ngtcp2_tstamp dl = now_ns() + 5000000000ULL;
    while (now_ns() < dl) {
        if (step_multi(cs, 3, 20) != 0) {
            break;
        }
        if (all_streams_200(cs, sids, 3)) {
            free_cli_array(cs, 3);
            return 0;
        }
    }
    free_cli_array(cs, 3);
    return 1;
}

static int run_transport_params(
    const char *host, const char *port, uint64_t exp_streams, uint64_t exp_sdata) {
    h3_cli_t c = { 0 };
    if (cli_connect(&c, host, port) != 0 || wait_handshake(&c) != 0) {
        cli_free(&c);
        return 1;
    }
    const ngtcp2_transport_params *tp = ngtcp2_conn_get_remote_transport_params(c.conn);
    int ok = (tp && tp->initial_max_streams_bidi == exp_streams &&
              tp->initial_max_stream_data_bidi_remote == exp_sdata);
    cli_free(&c);
    return ok ? 0 : 1;
}

static int run_flow_window(const char *host, const char *port, size_t upload_sz) {
    h3_cli_t c = { 0 };
    int64_t sid = -1;
    if (upload_sz > (size_t)16 * 1024 * 1024) {
        return 1;
    }
    char *body = malloc(upload_sz + 1);
    if (!body) {
        return 1;
    }
    memset(body, 'A', upload_sz);
    body[upload_sz] = '\0';
    if (cli_connect(&c, host, port) != 0 || wait_handshake(&c) != 0 || setup_h3(&c) != 0 ||
        submit_chunked_post(&c, (const uint8_t *)body, upload_sz, &sid) != 0) {
        free(body);
        cli_free(&c);
        return 1;
    }
    int step_rv = 0;
    ngtcp2_tstamp dl = now_ns() + 8000000000ULL;
    while (now_ns() < dl) {
        if (g_chunk_off < g_chunk_len) {
            g_chunk_yielded = 0;
            nghttp3_conn_resume_stream(c.h3, sid);
        }
        nghttp3_conn_unblock_stream(c.h3, sid);
        step_rv = step_io(&c, 20);
        if (step_rv != 0) {
            break;
        }
        h3_stream_res_t *r = find_stream(&c, sid);
        if (r && r->status == 200 && r->body_len > 0 && g_chunk_off == upload_sz) {
            free(body);
            cli_free(&c);
            return 0;
        }
    }
    free(body);
    cli_free(&c);
    return 1;
}

static int run_stream_cap(const char *host, const char *port, int max_streams) {
    h3_cli_t c = { 0 };
    if (cli_connect(&c, host, port) != 0 || wait_handshake(&c) != 0 || setup_h3(&c) != 0) {
        cli_free(&c);
        return 1;
    }
    int blocked = 0;
    for (int i = 0; i <= max_streams; i++) {
        int64_t sid = -1;
        int rv = ngtcp2_conn_open_bidi_stream(c.conn, &sid, NULL);
        if (rv == NGTCP2_ERR_STREAM_ID_BLOCKED) {
            blocked = 1;
            break;
        }
        if (rv != 0) {
            break;
        }
    }
    cli_free(&c);
    return blocked ? 0 : 1;
}

static int run_streaming_bypass(const char *host, const char *port) {
    h3_cli_t c = { 0 };
    if (cli_connect(&c, host, port) != 0 || wait_handshake(&c) != 0 || setup_h3(&c) != 0) {
        cli_free(&c);
        return 1;
    }
    const nghttp3_nv nvs[] = {
        { (uint8_t *)":method", (uint8_t *)"POST", 7, 4, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":scheme", (uint8_t *)"https", 7, 5, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":path", (uint8_t *)"/index.html", 5, 11, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)"content-length", (uint8_t *)"65536", 14, 5, NGHTTP3_NV_FLAG_NONE },
    };
    int64_t slow_sid = -1;
    if (ngtcp2_conn_open_bidi_stream(c.conn, &slow_sid, NULL) != 0 ||
        nghttp3_conn_submit_request(c.h3, slow_sid, nvs, 5, NULL, NULL) != 0) {
        cli_free(&c);
        return 1;
    }
    int64_t get_sid = -1;
    if (submit_req(&c, "GET", "/index.html", NULL, &get_sid) != 0) {
        cli_free(&c);
        return 1;
    }
    ngtcp2_tstamp dl = now_ns() + 5000000000ULL;
    while (now_ns() < dl) {
        if (step_io(&c, 20) != 0) {
            break;
        }
        h3_stream_res_t *r = find_stream(&c, get_sid);
        if (r && r->status == 200) {
            cli_free(&c);
            return 0;
        }
    }
    cli_free(&c);
    return 1;
}

static int run_reset_sibling(const char *host, const char *port, size_t upload_sz) {
    h3_cli_t c = { 0 };
    if (cli_connect(&c, host, port) != 0 || wait_handshake(&c) != 0 || setup_h3(&c) != 0) {
        cli_free(&c);
        return 1;
    }
    int64_t sid1 = -1;
    int64_t sid2 = -1;
    if (ngtcp2_conn_open_bidi_stream(c.conn, &sid1, NULL) != 0) {
        cli_free(&c);
        return 1;
    }
    ngtcp2_conn_shutdown_stream(c.conn, 0, sid1, 0x100);
    step_io(&c, 20);
    if (upload_sz > (size_t)16 * 1024 * 1024) {
        cli_free(&c);
        return 1;
    }
    char *body = malloc(upload_sz + 1);
    if (!body) {
        cli_free(&c);
        return 1;
    }
    memset(body, 'B', upload_sz);
    body[upload_sz] = '\0';
    if (submit_chunked_post(&c, (const uint8_t *)body, upload_sz, &sid2) != 0) {
        free(body);
        cli_free(&c);
        return 1;
    }
    ngtcp2_tstamp dl = now_ns() + 8000000000ULL;
    while (now_ns() < dl) {
        if (g_chunk_off < g_chunk_len) {
            g_chunk_yielded = 0;
            nghttp3_conn_resume_stream(c.h3, sid2);
        }
        nghttp3_conn_unblock_stream(c.h3, sid2);
        if (step_io(&c, 20) != 0) {
            break;
        }
        h3_stream_res_t *r = find_stream(&c, sid2);
        if (r && r->status == 200 && r->body_len > 0 && g_chunk_off == upload_sz) {
            free(body);
            cli_free(&c);
            return 0;
        }
    }
    free(body);
    cli_free(&c);
    return 1;
}

static int run_max_quic_conns(const char *host, const char *port, int max_conns) {
    if (max_conns <= 0 || max_conns > 1024) {
        return 1;
    }
    h3_cli_t *cs = calloc((size_t)max_conns, sizeof(h3_cli_t));
    if (!cs) {
        return 1;
    }
    for (int i = 0; i < max_conns; i++) {
        if (cli_connect(&cs[i], host, port) != 0 || wait_handshake(&cs[i]) != 0) {
            for (int j = 0; j <= i; j++) {
                cli_free(&cs[j]);
            }
            free(cs);
            return 1;
        }
    }
    h3_cli_t extra = { 0 };
    int extra_ok = (cli_connect(&extra, host, port) == 0 && wait_handshake(&extra) == 0);
    cli_free(&extra);
    for (int i = 0; i < max_conns; i++) {
        cli_free(&cs[i]);
    }
    free(cs);
    return extra_ok ? 1 : 0;
}

static int run_idle_timeout(const char *host, const char *port, int wait_ms) {
    h3_cli_t c = { 0 };
    if (cli_connect(&c, host, port) != 0 || wait_handshake(&c) != 0 || setup_h3(&c) != 0) {
        cli_free(&c);
        return 1;
    }
    usleep((useconds_t)wait_ms * 1000U);
    int64_t sid = -1;
    if (submit_req(&c, "GET", "/index.html", NULL, &sid) == 0) {
        ngtcp2_tstamp dl = now_ns() + 1000000000ULL;
        while (now_ns() < dl) {
            if (step_io(&c, 50) != 0 || c.closed) {
                break;
            }
            h3_stream_res_t *r = find_stream(&c, sid);
            if (r && r->status == 200) {
                cli_free(&c);
                return 1;
            }
        }
    }
    cli_free(&c);
    return 0;
}

static int run_active_goaway_drain(const char *host, const char *port) {
    h3_cli_t c = { 0 };
    if (cli_connect(&c, host, port) != 0 || wait_handshake(&c) != 0 || setup_h3(&c) != 0) {
        cli_free(&c);
        return 1;
    }
    g_defer_fin = 1;
    int64_t sid1 = -1;
    if (ngtcp2_conn_open_bidi_stream(c.conn, &sid1, NULL) != 0) {
        cli_free(&c);
        return 1;
    }
    const nghttp3_nv nvs[] = {
        { (uint8_t *)":method", (uint8_t *)"POST", 7, 4, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":scheme", (uint8_t *)"https", 7, 5, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":authority", (uint8_t *)"localhost", 10, 9, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":path", (uint8_t *)"/index.html", 5, 11, NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)"content-length", (uint8_t *)"5", 14, 1, NGHTTP3_NV_FLAG_NONE },
    };
    nghttp3_data_reader dr = { on_defer_read };
    if (nghttp3_conn_submit_request(c.h3, sid1, nvs, 5, &dr, NULL) != 0) {
        cli_free(&c);
        return 1;
    }
    step_io(&c, 20);
    printf("READY\n");
    fflush(stdout);
    ngtcp2_tstamp dl = now_ns() + 5000000000ULL;
    while (now_ns() < dl && !c.got_goaway) {
        if (step_io(&c, 20) != 0) {
            break;
        }
    }
    if (!c.got_goaway) {
        cli_free(&c);
        return 1;
    }
    int64_t sid2 = -1;
    c.reset_sid = -1;
    if (ngtcp2_conn_open_bidi_stream(c.conn, &sid2, NULL) != 0 ||
        send_raw_stream(&c, sid2, (const uint8_t *)"\x01\x00", 2, 1) != 0) {
        cli_free(&c);
        return 1;
    }
    g_defer_fin = 0;
    nghttp3_conn_resume_stream(c.h3, sid1);
    dl = now_ns() + 3000000000ULL;
    while (now_ns() < dl) {
        if (step_io(&c, 20) != 0) {
            break;
        }
        h3_stream_res_t *r1 = find_stream(&c, sid1);
        if (r1 && r1->status == 200 && c.reset_sid == sid2 && c.reset_err == 0x010b) {
            cli_free(&c);
            return 0;
        }
    }
    cli_free(&c);
    return 1;
}

static int run_hold_idle(const char *host, const char *port, int n) {
    if (n <= 0 || n > 1024) {
        return 1;
    }
    h3_cli_t *cs = calloc((size_t)n, sizeof(h3_cli_t));
    if (!cs) {
        return 1;
    }
    for (int i = 0; i < n; i++) {
        if (cli_connect(&cs[i], host, port) != 0 || wait_handshake(&cs[i]) != 0) {
            for (int j = 0; j <= i; j++) {
                cli_free(&cs[j]);
            }
            free(cs);
            return 1;
        }
    }
    printf("READY\n");
    fflush(stdout);
    char buf[8];
    (void)fgets(buf, sizeof(buf), stdin);
    for (int i = 0; i < n; i++) {
        cli_free(&cs[i]);
    }
    free(cs);
    return 0;
}

static int parse_int_arg(const char *s, int *out) {
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (!s[0] || (end && *end != '\0') || v < 0 || v > 1000000) {
        return -1;
    }
    *out = (int)v;
    return 0;
}

static int dispatch_extra_modes(
    int argc, char **argv, const char *mode, const char *host, const char *port) {
    if (strcmp(mode, "reset_sibling_progress") == 0 && argc >= 5) {
        return run_reset_sibling(host, port, (size_t)strtoull(argv[4], NULL, 10));
    }
    if (strcmp(mode, "max_quic_conns") == 0 && argc >= 5) {
        int val = 0;
        if (parse_int_arg(argv[4], &val) != 0) {
            return 2;
        }
        return run_max_quic_conns(host, port, val);
    }
    if (strcmp(mode, "idle_timeout") == 0 && argc >= 5) {
        int val = 0;
        if (parse_int_arg(argv[4], &val) != 0) {
            return 2;
        }
        return run_idle_timeout(host, port, val);
    }
    if (strcmp(mode, "active_goaway_drain") == 0) {
        return run_active_goaway_drain(host, port);
    }
    if (strcmp(mode, "hold_idle") == 0 && argc >= 5) {
        int val = 0;
        if (parse_int_arg(argv[4], &val) != 0) {
            return 2;
        }
        return run_hold_idle(host, port, val);
    }
    return 2;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        return 2;
    }
    const char *mode = argv[1];
    const char *host = argv[2];
    const char *port = argv[3];
    if (strcmp(mode, "multi_conn") == 0) {
        return run_multi_conn(host, port);
    }
    if (strcmp(mode, "transport_params") == 0 && argc >= 6) {
        return run_transport_params(
            host, port, strtoull(argv[4], NULL, 10), strtoull(argv[5], NULL, 10));
    }
    if (strcmp(mode, "flow_window_stall_resume") == 0 && argc >= 5) {
        return run_flow_window(host, port, (size_t)strtoull(argv[4], NULL, 10));
    }
    if (strcmp(mode, "stream_cap") == 0 && argc >= 5) {
        int val = 0;
        if (parse_int_arg(argv[4], &val) != 0) {
            return 2;
        }
        return run_stream_cap(host, port, val);
    }
    if (strcmp(mode, "streaming_bypass") == 0) {
        return run_streaming_bypass(host, port);
    }
    return dispatch_extra_modes(argc, argv, mode, host, port);
}
