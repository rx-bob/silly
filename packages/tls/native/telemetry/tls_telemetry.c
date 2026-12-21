#include "tls_telemetry.h"
#include <string.h>

static void copy_cstr(char *dst, size_t cap, const char *src) {
    if (!src || cap == 0) {
        return;
    }
    size_t len = strlen(src);
    if (len >= cap) {
        len = cap - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

int64_t silly_tls_fill_telemetry(SSL *ssl, struct silly_tls_telemetry *out) {
    if (!ssl || !out) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    copy_cstr(out->version, sizeof(out->version), SSL_get_version(ssl));

    const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
    if (cipher) {
        copy_cstr(out->cipher, sizeof(out->cipher), SSL_CIPHER_get_name(cipher));
        out->cipher_bits = (int64_t)SSL_CIPHER_get_bits(cipher, NULL);
    }

    out->session_reused = SSL_session_reused(ssl) ? 1 : 0;

    const SSL_SESSION *sess = SSL_get0_session(ssl);
    if (sess) {
        unsigned int id_len = 0;
        const unsigned char *id = SSL_SESSION_get_id(sess, &id_len);
        if (id && id_len > 0) {
            static const char hex[] = "0123456789abcdef";
            unsigned int max_bytes = (unsigned int)((sizeof(out->session_id_hex) - 1) / 2);
            unsigned int count = id_len < max_bytes ? id_len : max_bytes;
            for (unsigned int i = 0; i < count; i++) {
                out->session_id_hex[i * 2] = hex[(id[i] >> 4) & 0x0f];
                out->session_id_hex[i * 2 + 1] = hex[id[i] & 0x0f];
            }
            out->session_id_hex[count * 2] = '\0';
        }
    }

    copy_cstr(out->server_name, sizeof(out->server_name),
        SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name));

    const unsigned char *alpn = NULL;
    unsigned int alpn_len = 0;
    SSL_get0_alpn_selected(ssl, &alpn, &alpn_len);
    if (alpn && alpn_len > 0) {
        size_t copy_len = alpn_len < sizeof(out->alpn) - 1 ? alpn_len : sizeof(out->alpn) - 1;
        memcpy(out->alpn, alpn, copy_len);
        out->alpn[copy_len] = '\0';
    }

    out->ech_present = 0;
    return 1;
}
