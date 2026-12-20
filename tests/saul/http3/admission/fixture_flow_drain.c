#include "../session/fixture.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static int g_defer_fin = 0;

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

int run_max_quic_conns(const char *host, const char *port, int max_conns) {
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

int run_idle_timeout(const char *host, const char *port, int wait_ms) {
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

int run_active_goaway_drain(const char *host, const char *port) {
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

int run_hold_idle(const char *host, const char *port, int n) {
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
