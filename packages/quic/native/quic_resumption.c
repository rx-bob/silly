#include "quic_internal.h"
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <string.h>
#include <time.h>

#define QUIC_TP_BLOB_MAGIC "S3TP"
#define QUIC_TP_BLOB_BYTES 116
#define QUIC_TP_COUNT 9

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static uint64_t read_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v |= ((uint64_t)p[i]) << (8 * i);
    }
    return v;
}

static void write_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (8 * i)) & 0xffU);
    }
}

static void engine_tp_values(const QuicEngine *eng, uint64_t out[QUIC_TP_COUNT]) {
    out[0] = eng->initial_max_stream_data_bidi_remote;
    out[1] = eng->initial_max_stream_data_bidi_remote;
    out[2] = (uint64_t)16 * 1024;
    out[3] = eng->initial_max_data;
    out[4] = eng->initial_max_streams_bidi;
    out[5] = 16;
    out[6] = eng->max_idle_timeout_ns;
    out[7] = (uint64_t)(eng->disable_active_migration ? 1 : 0);
    out[8] = eng->active_connection_id_limit ? eng->active_connection_id_limit : 2;
}

static const QuicTicketKey *select_ticket_key(
    const QuicEngine *eng, const uint8_t *name, int enc, uint64_t now, int *ret_code) {
    const QuicTicketKey *best = NULL;
    for (size_t i = 0; i < eng->ticket_key_count; i++) {
        const QuicTicketKey *k = &eng->ticket_keys[i];
        if (enc) {
            if (k->start_ms <= now && now < k->issue_end_ms &&
                (!best || k->start_ms > best->start_ms)) {
                best = k;
            }
        } else if (name && CRYPTO_memcmp(k->name, name, sizeof(k->name)) == 0) {
            if (k->start_ms <= now && now < k->accept_end_ms) {
                *ret_code = (now < k->issue_end_ms) ? 1 : 2;
                return k;
            }
            return NULL;
        }
    }
    if (enc && best) {
        *ret_code = 1;
    }
    return best;
}

static int quic_ticket_key_evp_cb(SSL *ssl, unsigned char *name, unsigned char *iv,
    EVP_CIPHER_CTX *cipher, EVP_MAC_CTX *mac, int enc) {
    QuicEngine *eng = (QuicEngine *)SSL_CTX_get_app_data(SSL_get_SSL_CTX(ssl));
    if (!eng || !eng->resumption_enabled || eng->ticket_key_count == 0) {
        return 0;
    }
    int ret_code = 0;
    const QuicTicketKey *k = select_ticket_key(eng, name, enc, now_ms(), &ret_code);
    if (!k) {
        return 0;
    }
    char digest[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_end(),
    };
    int ok;
    if (enc) {
        memcpy(name, k->name, sizeof(k->name));
        ok = RAND_bytes(iv, 16) == 1 &&
             EVP_EncryptInit_ex(cipher, EVP_aes_256_cbc(), NULL, k->cipher, iv) == 1;
    } else {
        ok = EVP_DecryptInit_ex(cipher, EVP_aes_256_cbc(), NULL, k->cipher, iv) == 1;
    }
    ok = ok && EVP_MAC_init(mac, k->mac, sizeof(k->mac), params) == 1;
    return ok ? ret_code : -1;
}

static int quic_ticket_gen_cb(SSL *ssl, void *arg) {
    const QuicEngine *eng = (const QuicEngine *)arg;
    SSL_SESSION *sess = SSL_get0_session(ssl);
    if (!eng || !sess) {
        return 0;
    }
    uint8_t blob[QUIC_TP_BLOB_BYTES];
    memcpy(blob, QUIC_TP_BLOB_MAGIC, 4);
    memcpy(blob + 4, eng->scope_digest, 32);
    write_le64(blob + 36, now_ms());
    uint64_t tps[QUIC_TP_COUNT];
    engine_tp_values(eng, tps);
    for (int i = 0; i < QUIC_TP_COUNT; i++) {
        write_le64(blob + 44 + (size_t)i * 8, tps[i]);
    }
    return SSL_SESSION_set1_ticket_appdata(sess, blob, sizeof(blob)) == 1 ? 1 : 0;
}

static int tp_early_data_compatible(const QuicEngine *eng, const uint8_t *tp_bytes) {
    if (!eng->allow_early_data) {
        return 0;
    }
    uint64_t cur[QUIC_TP_COUNT];
    engine_tp_values(eng, cur);
    for (int i = 0; i < 7; i++) {
        if (cur[i] < read_le64(tp_bytes + (size_t)i * 8)) {
            return 0;
        }
    }
    uint64_t saved_disable_mig = read_le64(tp_bytes + 7 * 8);
    if (cur[7] && !saved_disable_mig) {
        return 0;
    }
    if (cur[8] < read_le64(tp_bytes + 8 * 8)) {
        return 0;
    }
    return 1;
}

static SSL_TICKET_RETURN quic_ticket_dec_cb(SSL *ssl, SSL_SESSION *sess,
    const unsigned char *keyname, size_t keyname_len, SSL_TICKET_STATUS status, void *arg) {
    (void)keyname;
    (void)keyname_len;
    const QuicEngine *eng = (const QuicEngine *)arg;
    if (!eng || status == SSL_TICKET_EMPTY || status == SSL_TICKET_NO_DECRYPT) {
        return SSL_TICKET_RETURN_IGNORE;
    }
    void *data = NULL;
    size_t len = 0;
    if (SSL_SESSION_get0_ticket_appdata(sess, &data, &len) != 1 || len != QUIC_TP_BLOB_BYTES) {
        return SSL_TICKET_RETURN_IGNORE;
    }
    const uint8_t *p = (const uint8_t *)data;
    if (memcmp(p, QUIC_TP_BLOB_MAGIC, 4) != 0 ||
        CRYPTO_memcmp(p + 4, eng->scope_digest, 32) != 0) {
        return SSL_TICKET_RETURN_IGNORE;
    }
    uint64_t issued = read_le64(p + 36);
    uint64_t now = now_ms();
    uint64_t lifetime_ms =
        eng->ticket_lifetime_s > 0 ? (uint64_t)eng->ticket_lifetime_s * 1000ULL : 0;
    if (now < issued || (now - issued) > lifetime_ms) {
        return SSL_TICKET_RETURN_IGNORE;
    }
    if (!tp_early_data_compatible(eng, p + 44)) {
        SSL_set_max_early_data(ssl, 0);
        SSL_set_quic_tls_early_data_enabled(ssl, 0);
    }
    return (status == SSL_TICKET_SUCCESS_RENEW) ? SSL_TICKET_RETURN_USE_RENEW
                                                : SSL_TICKET_RETURN_USE;
}

int64_t silly_quic_engine_set_resumption_policy(int64_t handle, int64_t enabled,
    int64_t allow_early_data, int64_t max_tickets, int64_t lifetime_s) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || !eng->ssl_ctx || max_tickets < 0 || lifetime_s < 0) {
        return QUIC_ERR_INVAL;
    }
    eng->resumption_enabled = enabled ? 1 : 0;
    eng->allow_early_data = (enabled && allow_early_data) ? 1 : 0;
    eng->max_tickets = max_tickets > 2 ? 2 : max_tickets;
    eng->ticket_lifetime_s = lifetime_s;
    SSL_CTX_set_app_data(eng->ssl_ctx, eng);
    if (!eng->resumption_enabled) {
        SSL_CTX_set_options(eng->ssl_ctx, SSL_OP_NO_TICKET);
        SSL_CTX_set_num_tickets(eng->ssl_ctx, 0);
        SSL_CTX_set_max_early_data(eng->ssl_ctx, 0);
        return QUIC_OK;
    }
    SSL_CTX_clear_options(eng->ssl_ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_options(eng->ssl_ctx, SSL_OP_NO_ANTI_REPLAY);
    SSL_CTX_set_session_cache_mode(
        eng->ssl_ctx, SSL_SESS_CACHE_SERVER | SSL_SESS_CACHE_NO_INTERNAL);
    SSL_CTX_set_timeout(eng->ssl_ctx, (long)lifetime_s);
    SSL_CTX_set_num_tickets(eng->ssl_ctx, (size_t)eng->max_tickets);
    SSL_CTX_set_max_early_data(eng->ssl_ctx, eng->allow_early_data ? 0xffffffffU : 0U);
    SSL_CTX_set_tlsext_ticket_key_evp_cb(eng->ssl_ctx, quic_ticket_key_evp_cb);
    SSL_CTX_set_session_ticket_cb(eng->ssl_ctx, quic_ticket_gen_cb, quic_ticket_dec_cb, eng);
    return QUIC_OK;
}

int64_t silly_quic_engine_set_ticket_keys(
    int64_t handle, QuicConstBytes keys_bytes, int64_t key_count, QuicConstBytes scope_digest) {
    QuicEngine *eng = (QuicEngine *)(intptr_t)handle;
    if (!eng || key_count < 0 || key_count > QUIC_TICKET_KEY_CAP ||
        keys_bytes.len < key_count * QUIC_TICKET_SLOT_BYTES ||
        (key_count > 0 && !keys_bytes.data) || !scope_digest.data || scope_digest.len != 32) {
        return QUIC_ERR_INVAL;
    }
    for (int64_t i = 0; i < key_count; i++) {
        const uint8_t *slot = keys_bytes.data + (size_t)i * QUIC_TICKET_SLOT_BYTES;
        QuicTicketKey *dst = &eng->ticket_keys[i];
        memcpy(dst->name, slot, 16);
        memcpy(dst->cipher, slot + 16, 32);
        memcpy(dst->mac, slot + 48, 32);
        dst->start_ms = read_le64(slot + 80);
        dst->issue_end_ms = read_le64(slot + 88);
        dst->accept_end_ms = read_le64(slot + 96);
    }
    if ((size_t)key_count < QUIC_TICKET_KEY_CAP) {
        OPENSSL_cleanse(&eng->ticket_keys[key_count],
            (QUIC_TICKET_KEY_CAP - (size_t)key_count) * sizeof(QuicTicketKey));
    }
    eng->ticket_key_count = (size_t)key_count;
    memcpy(eng->scope_digest, scope_digest.data, 32);
    return QUIC_OK;
}

void silly_quic_setup_conn_resumption(QuicEngine *eng, QuicConn *qc) {
    if (!eng || !qc || !qc->ssl) {
        return;
    }
    int early = (eng->resumption_enabled && eng->allow_early_data) ? 1 : 0;
    SSL_set_quic_tls_early_data_enabled(qc->ssl, early);
    if (eng->resumption_enabled) {
        SSL_set_num_tickets(qc->ssl, (size_t)eng->max_tickets);
    } else {
        SSL_set_num_tickets(qc->ssl, 0);
    }
}
