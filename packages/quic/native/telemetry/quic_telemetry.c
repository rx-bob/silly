#include "quic_telemetry.h"

#include <openssl/ssl.h>
#include <string.h>

static size_t append_nul_field(
    uint8_t *dst, size_t cap, size_t pos, const char *src, size_t src_len) {
    if (!dst || pos >= cap) {
        return pos;
    }
    size_t avail = cap - pos - 1;
    size_t copy_len = src_len < avail ? src_len : avail;
    if (src && copy_len > 0) {
        memcpy(dst + pos, src, copy_len);
    }
    dst[pos + copy_len] = '\0';
    return pos + copy_len + 1;
}

static size_t append_hex_field(
    uint8_t *dst, size_t cap, size_t pos, const uint8_t *src, unsigned int src_len) {
    static const char hex[] = "0123456789abcdef";
    char buf[128];
    unsigned int max_bytes = (unsigned int)(sizeof(buf) / 2);
    unsigned int n = src_len < max_bytes ? src_len : max_bytes;
    for (unsigned int i = 0; i < n; i++) {
        buf[i * 2] = hex[(src[i] >> 4) & 0x0f];
        buf[i * 2 + 1] = hex[src[i] & 0x0f];
    }
    return append_nul_field(dst, cap, pos, buf, (size_t)(n * 2));
}

int64_t silly_quic_conn_telemetry_fill(
    const QuicConn *qc, QuicI64Slice out_i64, QuicBytes out_text) {
    if (!qc || !qc->conn || !out_i64.data || out_i64.len < 16) {
        return QUIC_ERR_INVAL;
    }

    ngtcp2_conn_info ci;
    memset(&ci, 0, sizeof(ci));
    ngtcp2_conn_get_conn_info(qc->conn, &ci);

    const SSL_CIPHER *cipher = qc->ssl ? SSL_get_current_cipher(qc->ssl) : NULL;
    int cipher_bits = cipher ? SSL_CIPHER_get_bits(cipher, NULL) : 0;
    int reused = qc->ssl ? (SSL_session_reused(qc->ssl) ? 1 : 0) : (qc->resumed ? 1 : 0);

    out_i64.data[0] = (int64_t)ngtcp2_conn_get_negotiated_version(qc->conn);
    out_i64.data[1] = (int64_t)ci.pkt_recv;
    out_i64.data[2] = (int64_t)ci.pkt_sent;
    out_i64.data[3] = (int64_t)ci.pkt_lost;
    out_i64.data[4] = (int64_t)ci.bytes_recv;
    out_i64.data[5] = (int64_t)ci.bytes_sent;
    out_i64.data[6] = (int64_t)(ci.min_rtt / 1000);
    out_i64.data[7] = (int64_t)(ci.smoothed_rtt / 1000);
    out_i64.data[8] = (int64_t)(ci.rttvar / 1000);
    out_i64.data[9] = (int64_t)(ci.latest_rtt / 1000);
    out_i64.data[10] = (int64_t)ci.cwnd;
    out_i64.data[11] = (int64_t)ci.bytes_in_flight;
    out_i64.data[12] = (int64_t)qc->key_updates;
    out_i64.data[13] = (int64_t)NGTCP2_CC_ALGO_CUBIC;
    out_i64.data[14] = (int64_t)cipher_bits;
    out_i64.data[15] = (int64_t)reused;

    if (!out_text.data || out_text.len <= 0) {
        return 0;
    }

    size_t cap = (size_t)out_text.len;
    size_t pos = 0;
    const char *cc_name = "cubic";
    const char *ssl_ver = qc->ssl ? SSL_get_version(qc->ssl) : "";
    const char *ssl_cipher = cipher ? SSL_CIPHER_get_name(cipher) : "";
    const char *ssl_sni = qc->ssl ? SSL_get_servername(qc->ssl, TLSEXT_NAMETYPE_host_name) : NULL;
    const unsigned char *alpn = NULL;
    unsigned int alpn_len = 0;
    if (qc->ssl) {
        SSL_get0_alpn_selected(qc->ssl, &alpn, &alpn_len);
    }
    SSL_SESSION *sess = qc->ssl ? SSL_get_session(qc->ssl) : NULL;
    unsigned int sid_len = 0;
    const unsigned char *sid = sess ? SSL_SESSION_get_id(sess, &sid_len) : NULL;

    pos = append_nul_field(out_text.data, cap, pos, cc_name, strlen(cc_name));
    pos = append_nul_field(
        out_text.data, cap, pos, ssl_ver ? ssl_ver : "", ssl_ver ? strlen(ssl_ver) : 0);
    pos = append_nul_field(
        out_text.data, cap, pos, ssl_cipher ? ssl_cipher : "", ssl_cipher ? strlen(ssl_cipher) : 0);
    pos = append_nul_field(
        out_text.data, cap, pos, ssl_sni ? ssl_sni : "", ssl_sni ? strlen(ssl_sni) : 0);
    pos = append_nul_field(out_text.data, cap, pos, (const char *)alpn, (size_t)alpn_len);
    pos = append_hex_field(out_text.data, cap, pos, sid, sid ? sid_len : 0);
    return (int64_t)pos;
}

int64_t silly_quic_engine_conn_telemetry(
    int64_t handle, int64_t conn_id, QuicI64Slice out_i64, QuicBytes out_text) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng) {
        return QUIC_ERR_INVAL;
    }
    return silly_quic_conn_telemetry_fill(
        silly_quic_find_conn_by_id(eng, conn_id), out_i64, out_text);
}
