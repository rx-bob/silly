#include "fixture_h3_backend_http.h"

static int h3_stream_close_cb(
    nghttp3_conn *hc, int64_t sid, uint64_t app_err, void *ud, void *sud) {
    (void)hc;
    (void)app_err;
    (void)sud;
    stream_t *s = find_stream((conn_t *)ud, sid, 0);
    if (s) {
        free(s->req_body);
        free(s->resp_body);
        s->in_use = 0;
    }
    return 0;
}

static int setup_h3(conn_t *c) {
    if (c->h3conn) {
        return 0;
    }
    if (ngtcp2_conn_get_streams_uni_left(c->qconn) < 3) {
        return 0;
    }
    nghttp3_callbacks cb = { 0 };
    cb.recv_header = h3_recv_header_cb;
    cb.recv_data = h3_recv_data_cb;
    cb.end_stream = h3_end_stream_cb;
    cb.stream_close = h3_stream_close_cb;
    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    if (nghttp3_conn_server_new(&c->h3conn, &cb, &settings, nghttp3_mem_default(), c) != 0) {
        return -1;
    }
    int64_t ctrl, qenc, qdec;
    ngtcp2_conn_open_uni_stream(c->qconn, &ctrl, NULL);
    ngtcp2_conn_open_uni_stream(c->qconn, &qenc, NULL);
    ngtcp2_conn_open_uni_stream(c->qconn, &qdec, NULL);
    nghttp3_conn_bind_control_stream(c->h3conn, ctrl);
    nghttp3_conn_bind_qpack_streams(c->h3conn, qenc, qdec);
    return 0;
}

static int hs_completed_cb(ngtcp2_conn *qc, void *ud) {
    (void)qc;
    return setup_h3((conn_t *)ud);
}

static int recv_stream_data_cb(ngtcp2_conn *qc, uint32_t flags, int64_t sid, uint64_t off,
    const uint8_t *data, size_t len, void *ud, void *sud) {
    (void)off;
    (void)sud;
    conn_t *c = (conn_t *)ud;
    if (!c->h3conn && setup_h3(c) != 0) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    nghttp3_ssize n = nghttp3_conn_read_stream(
        c->h3conn, sid, data, len, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0);
    if (n < 0) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    ngtcp2_conn_extend_max_stream_offset(qc, sid, (uint64_t)n);
    ngtcp2_conn_extend_max_offset(qc, (uint64_t)n);
    return 0;
}

static int acked_stream_data_cb(
    ngtcp2_conn *qc, int64_t sid, uint64_t off, uint64_t len, void *ud, void *sud) {
    (void)qc;
    (void)off;
    (void)sud;
    conn_t *c = (conn_t *)ud;
    return (c->h3conn && nghttp3_conn_add_ack_offset(c->h3conn, sid, len) != 0)
               ? NGTCP2_ERR_CALLBACK_FAILURE
               : 0;
}

static int stream_close_cb(
    ngtcp2_conn *qc, uint32_t flags, int64_t sid, uint64_t app_err, void *ud, void *sud) {
    (void)flags;
    (void)sud;
    conn_t *c = (conn_t *)ud;
    if (c->h3conn) {
        nghttp3_conn_close_stream(c->h3conn, sid, app_err);
    }
    if ((sid & 3) == 0) {
        ngtcp2_conn_extend_max_streams_bidi(qc, 1);
    }
    return 0;
}

static conn_t *accept_conn(const ngtcp2_pkt_hd *hd, const struct sockaddr *sa, socklen_t salen) {
    conn_t *c = NULL;
    for (int i = 0; i < MAX_CONNS; i++) {
        if (!g.conns[i].in_use) {
            c = &g.conns[i];
            break;
        }
    }
    if (!c) {
        return NULL;
    }
    memset(c, 0, sizeof(*c));
    c->in_use = 1;
    memcpy(&c->peer, sa, salen);
    c->peer_len = salen;
    c->ssl = SSL_new(g.ssl_ctx);
    ngtcp2_crypto_ossl_configure_server_session(c->ssl);
    SSL_set_accept_state(c->ssl);
    ngtcp2_crypto_ossl_ctx *ossl_ctx = NULL;
    ngtcp2_crypto_ossl_ctx_new(&ossl_ctx, c->ssl);
    c->conn_ref.get_conn = get_qconn;
    c->conn_ref.user_data = c;
    SSL_set_app_data(c->ssl, &c->conn_ref);
    ngtcp2_callbacks cb = {
        .recv_client_initial = ngtcp2_crypto_recv_client_initial_cb,
        .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
        .encrypt = ngtcp2_crypto_encrypt_cb,
        .decrypt = ngtcp2_crypto_decrypt_cb,
        .hp_mask = ngtcp2_crypto_hp_mask_cb,
        .recv_stream_data = recv_stream_data_cb,
        .acked_stream_data_offset = acked_stream_data_cb,
        .stream_close = stream_close_cb,
        .handshake_completed = hs_completed_cb,
        .rand = rand_cb,
        .get_new_connection_id = get_new_cid_cb,
        .update_key = ngtcp2_crypto_update_key_cb,
        .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
        .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
        .get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb,
        .version_negotiation = ngtcp2_crypto_version_negotiation_cb,
    };
    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = now_ns();
    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_streams_bidi = 100;
    params.initial_max_streams_uni = 10;
    params.initial_max_data = 1 << 20;
    params.initial_max_stream_data_uni = 256 * 1024;
    params.initial_max_stream_data_bidi_local = 256 * 1024;
    params.initial_max_stream_data_bidi_remote = 256 * 1024;
    params.original_dcid = hd->dcid;
    params.original_dcid_present = 1;
    RAND_bytes(c->scid.data, 16);
    c->scid.datalen = 16;
    c->odcid = hd->dcid;
    struct sockaddr_in local = { 0 };
    socklen_t llen = sizeof(local);
    getsockname(g.fd, (struct sockaddr *)&local, &llen);
    ngtcp2_path path = { { (struct sockaddr *)&local, llen }, { (struct sockaddr *)sa, salen },
        NULL };
    if (ngtcp2_conn_server_new(&c->qconn, &hd->scid, &c->scid, &path, hd->version, &cb, &settings,
            &params, NULL, c) != 0) {
        c->in_use = 0;
        return NULL;
    }
    ngtcp2_conn_set_tls_native_handle(c->qconn, ossl_ctx);
    g.total_conns++;
    return c;
}

static void flush_conn(conn_t *c, ngtcp2_tstamp ts) {
    uint8_t buf[1452];
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    for (int i = 0; i < MAX_STREAMS; i++) {
        stream_t *s = &c->streams[i];
        if (s->in_use && !s->submitted && s->ready_ns && ts >= s->ready_ns) {
            submit_response(c, s);
        }
    }
    for (;;) {
        int64_t sid = -1;
        int fin = 0;
        nghttp3_vec vec[8];
        nghttp3_ssize vcnt = 0;
        if (c->h3conn) {
            vcnt = nghttp3_conn_writev_stream(c->h3conn, &sid, &fin, vec, 8);
            if (vcnt < 0) {
                break;
            }
        }
        uint32_t wflags = NGTCP2_WRITE_STREAM_FLAG_MORE | (fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0);
        ngtcp2_ssize ndatalen = 0;
        ngtcp2_ssize n =
            ngtcp2_conn_writev_stream(c->qconn, &ps.path, NULL, buf, sizeof(buf), &ndatalen,
                vcnt > 0 || fin ? wflags : 0, sid, (const ngtcp2_vec *)vec, (size_t)vcnt, ts);
        if (n < 0) {
            if (n == NGTCP2_ERR_WRITE_MORE && c->h3conn && ndatalen >= 0) {
                nghttp3_conn_add_write_offset(c->h3conn, sid, (size_t)ndatalen);
                continue;
            }
            break;
        }
        if (c->h3conn && sid >= 0 && ndatalen > 0) {
            nghttp3_conn_add_write_offset(c->h3conn, sid, (size_t)ndatalen);
        }
        if (n == 0) {
            break;
        }
        sendto(g.fd, buf, (size_t)n, 0, (struct sockaddr *)&c->peer, c->peer_len);
    }
}

static int alpn_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
    const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl;
    (void)arg;
    for (unsigned int i = 0; i < inlen; i += in[i] + 1) {
        if (in[i] == 2 && memcmp(&in[i + 1], "h3", 2) == 0) {
            *out = &in[i + 1];
            *outlen = 2;
            return SSL_TLSEXT_ERR_OK;
        }
    }
    return SSL_TLSEXT_ERR_NOACK;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        return 2;
    }
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    ngtcp2_crypto_ossl_init();
    g.ssl_ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate_chain_file(g.ssl_ctx, argv[2]);
    SSL_CTX_use_PrivateKey_file(g.ssl_ctx, argv[3], SSL_FILETYPE_PEM);
    SSL_CTX_set_alpn_select_cb(g.ssl_ctx, alpn_cb, NULL);
    g.fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (g.fd < 0) {
        return 1;
    }
    int on = 1;
    setsockopt(g.fd, IPPROTO_IP, IP_RECVTOS, &on, sizeof(on));
    fcntl(g.fd, F_SETFL, O_NONBLOCK);
    struct sockaddr_in addr = { 0 };
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)atoi(argv[1]));
    if (bind(g.fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        return 1;
    }
    while (!g_stop) {
        struct pollfd pfd = { g.fd, POLLIN, 0 };
        poll(&pfd, 1, 5);
        for (;;) {
            uint8_t buf[2048], cbuf[256];
            struct sockaddr_storage sa;
            struct iovec iov = { buf, sizeof(buf) };
            struct msghdr msg = { &sa, sizeof(sa), &iov, 1, cbuf, sizeof(cbuf), 0 };
            ssize_t n = recvmsg(g.fd, &msg, 0);
            if (n <= 0) {
                break;
            }
            for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
                if (cm->cmsg_level == IPPROTO_IP &&
                    (cm->cmsg_type == IP_RECVTOS || cm->cmsg_type == IP_TOS)) {
                    uint8_t tos = *(uint8_t *)CMSG_DATA(cm);
                    uint8_t ecn = tos & 0x03;
                    if (ecn == 0x02) {
                        g.ect0_pkts++;
                    } else if (ecn == 0x01) {
                        g.ect1_pkts++;
                    } else if (ecn == 0x03) {
                        g.ce_pkts++;
                    }
                }
            }
            ngtcp2_pkt_hd hd;
            if (ngtcp2_pkt_decode_hd_long(&hd, buf, (size_t)n) < 0 &&
                ngtcp2_pkt_decode_hd_short(&hd, buf, (size_t)n, 16) < 0) {
                continue;
            }
            conn_t *c = NULL;
            for (int i = 0; i < MAX_CONNS; i++) {
                if (g.conns[i].in_use && (ngtcp2_cid_eq(&g.conns[i].scid, &hd.dcid) ||
                                             ((hd.flags & NGTCP2_PKT_FLAG_LONG_FORM) &&
                                                 ngtcp2_cid_eq(&g.conns[i].odcid, &hd.dcid)))) {
                    c = &g.conns[i];
                    break;
                }
            }
            if (!c && (hd.flags & NGTCP2_PKT_FLAG_LONG_FORM)) {
                c = accept_conn(&hd, (struct sockaddr *)&sa, msg.msg_namelen);
            }
            if (!c) {
                continue;
            }
            struct sockaddr_in local = { 0 };
            socklen_t llen = sizeof(local);
            getsockname(g.fd, (struct sockaddr *)&local, &llen);
            ngtcp2_path path = { { (struct sockaddr *)&local, llen },
                { (struct sockaddr *)&sa, msg.msg_namelen }, NULL };
            ngtcp2_pkt_info pi = { 0 };
            ngtcp2_conn_read_pkt(c->qconn, &path, &pi, buf, (size_t)n, now_ns());
        }
        ngtcp2_tstamp ts = now_ns();
        for (int i = 0; i < MAX_CONNS; i++) {
            if (!g.conns[i].in_use) {
                continue;
            }
            ngtcp2_conn *qc = g.conns[i].qconn;
            ngtcp2_conn_handle_expiry(qc, ts);
            flush_conn(&g.conns[i], ts);
        }
    }
    return 0;
}
