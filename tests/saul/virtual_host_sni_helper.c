/* Test-only helper for E4.S2: drives a real non-blocking TLS handshake over an
 * AF_UNIX socketpair between Silly's prepared server context (silly_tls) and
 * an OpenSSL client, verifying the fixture CA and returning the observed peer
 * leaf certificate Common Name (CN). */
#include <errno.h>
#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

extern int64_t silly_tls_session_create(int64_t context, int32_t fd);
extern void silly_tls_session_free(int64_t session);
extern int64_t silly_tls_handshake(int64_t session);

typedef struct {
    const uint8_t *data;
    int64_t len;
} vh_bytes;

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return 0;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

static void copy_cstr(vh_bytes src, char *dst, size_t cap) {
    if (!dst || cap == 0) return;
    if (!src.data || src.len <= 0) {
        dst[0] = 0;
        return;
    }
    size_t n = (size_t)src.len;
    if (n >= cap) n = cap - 1;
    memcpy(dst, src.data, n);
    dst[n] = 0;
}

/* Performs a real TLS handshake against a prepared Silly TLS context.
 * Returns:
 *   > 0: handshake succeeded; credential code for the observed leaf CN
 *        (10 = api.example.com, 20 = web.example.com, 30 = admin.internal, 99 = other).
 *     0: handshake failed or aborted (e.g. unrecognized_name alert).
 *    <0: local setup error. */
int64_t vh_tls_probe_sni(int64_t context_handle, vh_bytes ca_path, vh_bytes sni_name) {
    if (!context_handle || !ca_path.data || ca_path.len <= 0) return -1;

    char ca_buf[512];
    char sni_buf[256];
    copy_cstr(ca_path, ca_buf, sizeof(ca_buf));
    copy_cstr(sni_name, sni_buf, sizeof(sni_buf));

    int fds[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) return -1;
    if (!set_nonblocking(fds[0]) || !set_nonblocking(fds[1])) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }

    int64_t server_session = silly_tls_session_create(context_handle, fds[0]);
    if (!server_session) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }

    SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
    if (!client_ctx) {
        silly_tls_session_free(server_session);
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (SSL_CTX_load_verify_locations(client_ctx, ca_buf, NULL) != 1) {
        SSL_CTX_free(client_ctx);
        silly_tls_session_free(server_session);
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);

    SSL *client = SSL_new(client_ctx);
    if (!client) {
        SSL_CTX_free(client_ctx);
        silly_tls_session_free(server_session);
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    SSL_set_fd(client, fds[1]);
    if (sni_buf[0] != 0) {
        SSL_set_tlsext_host_name(client, sni_buf);
    }

    int server_done = 0;
    int client_done = 0;
    int failed = 0;

    for (int turn = 0; turn < 128 && (!server_done || !client_done) && !failed; ++turn) {
        if (!client_done) {
            int cr = SSL_connect(client);
            if (cr == 1) {
                client_done = 1;
            } else {
                int err = SSL_get_error(client, cr);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    failed = 1;
                }
            }
        }
        if (!server_done && !failed) {
            int64_t sr = silly_tls_handshake(server_session);
            if (sr > 0) {
                server_done = 1;
            } else if (sr != -1 && sr != -2) {
                failed = 1;
            }
        }
    }

    int64_t result = 0;
    if (!failed && server_done && client_done && SSL_get_verify_result(client) == X509_V_OK) {
        X509 *cert = SSL_get1_peer_certificate(client);
        if (cert) {
            char cn[256];
            int cn_len = X509_NAME_get_text_by_NID(X509_get_subject_name(cert), NID_commonName,
                cn, (int)sizeof(cn));
            if (cn_len > 0) {
                if (strcmp(cn, "api.example.com") == 0) result = 10;
                else if (strcmp(cn, "web.example.com") == 0) result = 20;
                else if (strcmp(cn, "admin.internal") == 0) result = 30;
                else result = 99;
            }
            X509_free(cert);
        }
    }

    SSL_free(client);
    SSL_CTX_free(client_ctx);
    silly_tls_session_free(server_session);
    close(fds[0]);
    close(fds[1]);
    return result;
}
