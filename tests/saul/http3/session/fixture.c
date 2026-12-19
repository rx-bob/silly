#include "fixture.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void emit_json(const char *mode, int ok, int status, uint64_t err) {
    printf("{\"mode\":\"%s\",\"ok\":%s,\"status\":%d,\"app_err\":%llu}\n",
           mode, ok ? "true" : "false", status, (unsigned long long)err);
}

static int run_positive(const char *host, const char *port) {
    h3_cli_t c;
    if (cli_connect(&c, host, port) != 0 || wait_handshake(&c) != 0 || setup_h3(&c) != 0) {
        cli_free(&c); emit_json("positive", 0, 0, 0); return 1;
    }
    char post1k[1025]; memset(post1k, 'p', 1024); post1k[1024] = '\0';
    int64_t s1 = -1, s2 = -1;
    if (submit_req(&c, "GET", "/index.html", NULL, &s1) != 0 ||
        submit_req(&c, "POST", "/index.html", post1k, &s2) != 0) {
        cli_free(&c); emit_json("positive", 0, 0, 0); return 1;
    }
    for (int i = 0; i < 100 && !c.closed; i++) {
        if (step_io(&c, 50) != 0) break;
        h3_stream_res_t *r1 = find_stream(&c, s1), *r2 = find_stream(&c, s2);
        if (r1 && r1->status == 200 && r1->body_len == 1024 &&
            r2 && r2->status == 200 && r2->body_len == 1024) {
            emit_json("positive", 1, 200, 0); cli_free(&c); return 0;
        }
    }
    emit_json("positive", 0, 0, c.app_err); cli_free(&c); return 1;
}

static int run_reset_isolation(const char *host, const char *port) {
    h3_cli_t c;
    if (cli_connect(&c, host, port) != 0 || wait_handshake(&c) != 0 || setup_h3(&c) != 0) {
        cli_free(&c); emit_json("reset_isolation", 0, 0, 0); return 1;
    }
    int64_t s1 = -1, s2 = -1;
    if (submit_req(&c, "GET", "/index.html", NULL, &s1) != 0 ||
        submit_req(&c, "GET", "/index.html", NULL, &s2) != 0) {
        cli_free(&c); emit_json("reset_isolation", 0, 0, 0); return 1;
    }
    step_io(&c, 10);
    nghttp3_conn_close_stream(c.h3, s1, 0x010c);
    ngtcp2_conn_shutdown_stream(c.conn, 0, s1, 0x010c);
    for (int i = 0; i < 100 && !c.closed; i++) {
        if (step_io(&c, 50) != 0) break;
        h3_stream_res_t *r2 = find_stream(&c, s2);
        if (r2 && r2->status == 200) {
            emit_json("reset_isolation", 1, 200, 0); cli_free(&c); return 0;
        }
    }
    emit_json("reset_isolation", 0, 0, c.app_err); cli_free(&c); return 1;
}

static int run_goaway_drain(const char *host, const char *port) {
    h3_cli_t c;
    if (cli_connect(&c, host, port) != 0 || wait_handshake(&c) != 0 || setup_h3(&c) != 0) {
        cli_free(&c); emit_json("goaway_drain", 0, 0, 0); return 1;
    }
    for (int i = 0; i < 100 && !c.closed; i++) {
        if (step_io(&c, 50) != 0) break;
        if (c.got_goaway) { emit_json("goaway_drain", 1, 0, 0); cli_free(&c); return 0; }
    }
    emit_json("goaway_drain", 0, 0, c.app_err); cli_free(&c); return 1;
}

static int run_negative(const char *host, const char *port, const char *mode) {
    h3_cli_t c;
    if (cli_connect(&c, host, port) != 0 || wait_handshake(&c) != 0) {
        cli_free(&c); return 1;
    }
    step_io(&c, 20);
    int64_t ctrl = -1, req = -1;
    if (ngtcp2_conn_open_uni_stream(c.conn, &ctrl, NULL) != 0) { cli_free(&c); return 1; }
    uint64_t exp_err = 0;
    if (strcmp(mode, "dup_settings") == 0) {
        const uint8_t p[] = {0x00, 0x04, 0x00, 0x04, 0x00};
        send_raw_stream(&c, ctrl, p, sizeof(p), 0); exp_err = 0x0105;
    } else if (strcmp(mode, "h2_setting") == 0) {
        const uint8_t p[] = {0x00, 0x04, 0x02, 0x02, 0x00};
        send_raw_stream(&c, ctrl, p, sizeof(p), 0); exp_err = 0x0109;
    } else if (strcmp(mode, "dup_control_stream") == 0) {
        const uint8_t p[] = {0x00, 0x04, 0x00};
        send_raw_stream(&c, ctrl, p, sizeof(p), 0);
        int64_t ctrl2 = -1;
        if (ngtcp2_conn_open_uni_stream(c.conn, &ctrl2, NULL) == 0)
            send_raw_stream(&c, ctrl2, p, 1, 0);
        exp_err = 0x0103;
    } else if (strcmp(mode, "missing_settings") == 0) {
        const uint8_t p[] = {0x00, 0x07, 0x01, 0x00};
        send_raw_stream(&c, ctrl, p, sizeof(p), 0); exp_err = 0x010a;
    } else if (strcmp(mode, "oversized_field_section") == 0) {
        const uint8_t cs[] = {0x00, 0x04, 0x00};
        send_raw_stream(&c, ctrl, cs, sizeof(cs), 0);
        if (ngtcp2_conn_open_bidi_stream(c.conn, &req, NULL) != 0) { cli_free(&c); return 1; }
        /* Frame type 0x01 (HEADERS), length 16385 (0x80004001) */
        const uint8_t big[] = {0x01, 0x80, 0x00, 0x40, 0x01, 0x00, 0x00};
        send_raw_stream(&c, req, big, sizeof(big), 1); exp_err = 0x0106;
    } else if (strcmp(mode, "data_before_headers") == 0 || strcmp(mode, "dyn_qpack") == 0) {
        const uint8_t cs[] = {0x00, 0x04, 0x00};
        send_raw_stream(&c, ctrl, cs, sizeof(cs), 0);
        if (ngtcp2_conn_open_bidi_stream(c.conn, &req, NULL) != 0) { cli_free(&c); return 1; }
        const uint8_t df[] = {0x00, 0x02, 'h', 'i'}, hf[] = {0x01, 0x02, 0x01, 0x00};
        send_raw_stream(&c, req, (mode[1] == 'a') ? df : hf, 4, 1);
        exp_err = (mode[1] == 'a') ? 0x0105 : 0x0200;
    } else if (strcmp(mode, "grease") == 0) {
        const uint8_t cs[] = {0x00, 0x04, 0x00, 0x21, 0x02, 'h', 'i'};
        send_raw_stream(&c, ctrl, cs, sizeof(cs), 0);
        for (int i = 0; i < 20 && !c.closed; i++) step_io(&c, 25);
        int ok = !c.closed; emit_json(mode, ok, 0, c.app_err); cli_free(&c); return ok ? 0 : 1;
    } else {
        cli_free(&c); return 1;
    }
    for (int i = 0; i < 40 && !c.closed; i++) step_io(&c, 25);
    int ok = c.closed && c.app_err == exp_err;
    emit_json(mode, ok, 0, c.app_err); cli_free(&c); return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    if (strcmp(argv[3], "positive") == 0) return run_positive(argv[1], argv[2]);
    if (strcmp(argv[3], "reset_isolation") == 0) return run_reset_isolation(argv[1], argv[2]);
    if (strcmp(argv[3], "goaway_drain") == 0) return run_goaway_drain(argv[1], argv[2]);
    return run_negative(argv[1], argv[2], argv[3]);
}
