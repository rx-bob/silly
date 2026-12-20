#include "fixture_retry_client.h"

static ssize_t recv_sum(int fd, int wait_ms, uint8_t *last, size_t last_cap, size_t *last_len) {
    ssize_t total = 0;
    uint8_t buf[2048];
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    while (poll(&pfd, 1, wait_ms) > 0 && (pfd.revents & POLLIN)) {
        ssize_t r = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (r <= 0) {
            break;
        }
        total += r;
        if (last && (size_t)r <= last_cap) {
            memcpy(last, buf, (size_t)r);
            *last_len = (size_t)r;
            break;
        }
        wait_ms = 20;
    }
    return total;
}

static int make_initial_pkt(const char *host, const char *port, uint8_t *out, size_t cap,
                            size_t *out_len) {
    RetryClient c;
    if (cli_init(&c, host, port) != 0) {
        return -1;
    }
    ngtcp2_path path = {{(struct sockaddr *)&c.local, c.local_len},
                        {(struct sockaddr *)&c.remote, c.remote_len},
                        NULL};
    ngtcp2_pkt_info pi;
    ngtcp2_ssize n = ngtcp2_conn_write_pkt(c.conn, &path, &pi, out, cap, now_ns());
    cli_free(&c);
    if (n < 1200) {
        return -1;
    }
    *out_len = (size_t)n;
    return 0;
}

static int mode_tokenless_flood(const char *host, const char *port) {
    uint8_t pkt[1500] = {0};
    uint8_t resp[1500] = {0};
    size_t plen = 0;
    size_t rlen = 0;
    if (make_initial_pkt(host, port, pkt, sizeof(pkt), &plen) != 0) {
        return -1;
    }
    RetryClient tmp = {.fd = -1};
    if (open_udp(host, port, &tmp) != 0) {
        return -1;
    }
    for (int i = 0; i < 1000; i++) {
        pkt[6] = (uint8_t)(i & 0xff);
        pkt[7] = (uint8_t)((i >> 8) & 0xff);
        send(tmp.fd, pkt, plen, 0);
        rlen = 0;
        ssize_t got = recv_sum(tmp.fd, 50, resp, sizeof(resp), &rlen);
        if (got <= 0 || rlen == 0 || rlen > 1200 || (resp[0] & 0xf0) != 0xf0) {
            close(tmp.fd);
            return -1;
        }
    }
    close(tmp.fd);
    return run_connect_get(host, port, 1);
}

static int mode_bad_token(const char *host, const char *port, int delay_us) {
    uint8_t pkt[1500];
    uint8_t resp[1500];
    uint8_t ipkt[1500];
    size_t plen = 0;
    size_t rlen = 0;
    if (make_initial_pkt(host, port, pkt, sizeof(pkt), &plen) != 0) {
        return -1;
    }
    RetryClient s1 = {.fd = -1};
    RetryClient s2 = {.fd = -1};
    if (open_udp(host, port, &s1) != 0 || open_udp(host, port, &s2) != 0) {
        return -1;
    }
    send(s1.fd, pkt, plen, 0);
    if (recv_sum(s1.fd, 150, resp, sizeof(resp), &rlen) <= 0 || rlen < 24) {
        close(s1.fd);
        close(s2.fd);
        return -1;
    }
    ngtcp2_pkt_hd hd;
    ngtcp2_ssize hlen = ngtcp2_pkt_decode_hd_long(&hd, resp, rlen);
    if (hlen < 0 || rlen <= (size_t)hlen + 16) {
        close(s1.fd);
        close(s2.fd);
        return -1;
    }
    const uint8_t *tok = resp + hlen;
    size_t toklen = rlen - (size_t)hlen - 16;
    memset(ipkt, 0, sizeof(ipkt));
    ipkt[0] = 0xc3;
    memcpy(ipkt + 1, pkt + 1, 4);
    ipkt[5] = (uint8_t)hd.scid.datalen;
    memcpy(ipkt + 6, hd.scid.data, hd.scid.datalen);
    size_t off = 6 + hd.scid.datalen;
    ipkt[off++] = 0;
    ipkt[off++] = (uint8_t)toklen;
    memcpy(ipkt + off, tok, toklen);
    int ok = 1;
    if (delay_us > 0) {
        usleep((useconds_t)delay_us);
        send(s1.fd, ipkt, 1200, 0);
        ok = (recv_sum(s1.fd, 120, NULL, 0, NULL) == 0);
    } else {
        ipkt[off] ^= 0xff;
        send(s1.fd, ipkt, 1200, 0);
        if (recv_sum(s1.fd, 120, NULL, 0, NULL) != 0) {
            ok = 0;
        }
        ipkt[off] ^= 0xff;
        send(s2.fd, ipkt, 1200, 0);
        if (recv_sum(s2.fd, 120, NULL, 0, NULL) != 0) {
            ok = 0;
        }
        ipkt[6] ^= 0x55;
        send(s1.fd, ipkt, 1200, 0);
        if (recv_sum(s1.fd, 120, NULL, 0, NULL) != 0) {
            ok = 0;
        }
    }
    close(s1.fd);
    close(s2.fd);
    return ok ? 0 : -1;
}

static int mode_amp_limit(const char *host, const char *port, ssize_t max_bytes) {
    RetryClient c;
    if (cli_init(&c, host, port) != 0) {
        return -1;
    }
    uint8_t buf[2048];
    ngtcp2_path path = {{(struct sockaddr *)&c.local, c.local_len},
                        {(struct sockaddr *)&c.remote, c.remote_len},
                        NULL};
    ngtcp2_pkt_info pi;
    ngtcp2_ssize n = ngtcp2_conn_write_pkt(c.conn, &path, &pi, buf, sizeof(buf), now_ns());
    if (n <= 0) {
        cli_free(&c);
        return -1;
    }
    send(c.fd, buf, (size_t)n, 0);
    ssize_t total = recv_sum(c.fd, 250, NULL, 0, NULL);
    cli_free(&c);
    return (total > 0 && total <= max_bytes) ? 0 : -1;
}

static int mode_initial_pkt_cap(const char *host, const char *port) {
    uint8_t pkt[1500];
    size_t plen = 0;
    if (make_initial_pkt(host, port, pkt, sizeof(pkt), &plen) != 0) {
        return -1;
    }
    RetryClient s = {.fd = -1};
    if (open_udp(host, port, &s) != 0) {
        return -1;
    }
    for (int i = 0; i < 10; i++) {
        send(s.fd, pkt, plen, 0);
        recv_sum(s.fd, 30, NULL, 0, NULL);
    }
    close(s.fd);
    return run_connect_get(host, port, 0);
}

static int mode_handshake_timeout(const char *host, const char *port) {
    RetryClient c;
    if (cli_init(&c, host, port) != 0) {
        return -1;
    }
    step_io(&c, 50, 1);
    usleep(800000);
    cli_free(&c);
    return run_connect_get(host, port, 0);
}

static int mode_slot_budget(const char *host, const char *port) {
    RetryClient est;
    RetryClient s1;
    RetryClient s2;
    RetryClient s3;
    if (cli_init(&est, host, port) != 0) {
        return -1;
    }
    for (int i = 0; i < 60 && !ngtcp2_conn_get_handshake_completed(est.conn); i++) {
        if (step_io(&est, 50, 1) != 0) {
            cli_free(&est);
            return -1;
        }
    }
    if (cli_init(&s1, host, port) != 0 || cli_init(&s2, host, port) != 0 ||
        cli_init(&s3, host, port) != 0) {
        return -1;
    }
    step_io(&s1, 50, 1);
    step_io(&s2, 50, 1);
    uint8_t buf[1500];
    ngtcp2_path path = {{(struct sockaddr *)&s3.local, s3.local_len},
                        {(struct sockaddr *)&s3.remote, s3.remote_len},
                        NULL};
    ngtcp2_pkt_info pi;
    ngtcp2_ssize n = ngtcp2_conn_write_pkt(s3.conn, &path, &pi, buf, sizeof(buf), now_ns());
    if (n <= 0) {
        return -1;
    }
    send(s3.fd, buf, (size_t)n, 0);
    ssize_t got = recv_sum(s3.fd, 150, NULL, 0, NULL);
    int est_ok = (do_h3_get(&est) == 0);
    cli_free(&s1);
    cli_free(&s2);
    cli_free(&s3);
    cli_free(&est);
    return (got == 0 && est_ok) ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        return 2;
    }
    const char *h = argv[1];
    const char *p = argv[2];
    const char *m = argv[3];
    if (strcmp(m, "retry_handshake") == 0) {
        return run_connect_get(h, p, 1);
    }
    if (strcmp(m, "retry_off_direct") == 0) {
        return run_connect_get(h, p, 0);
    }
    if (strcmp(m, "tokenless_flood") == 0) {
        return mode_tokenless_flood(h, p);
    }
    if (strcmp(m, "bad_token") == 0) {
        return mode_bad_token(h, p, 0);
    }
    if (strcmp(m, "expired_token") == 0) {
        return mode_bad_token(h, p, 1150000);
    }
    if (strcmp(m, "amp_limit_1") == 0) {
        return mode_amp_limit(h, p, 1200);
    }
    if (strcmp(m, "amp_limit_3") == 0) {
        return mode_amp_limit(h, p, 3600);
    }
    if (strcmp(m, "initial_pkt_cap") == 0) {
        return mode_initial_pkt_cap(h, p);
    }
    if (strcmp(m, "handshake_timeout") == 0) {
        return mode_handshake_timeout(h, p);
    }
    if (strcmp(m, "handshake_slot_budget") == 0) {
        return mode_slot_budget(h, p);
    }
    return 2;
}
