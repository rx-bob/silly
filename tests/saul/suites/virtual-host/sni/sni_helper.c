

#include <errno.h>
#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/opensslv.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

extern int64_t silly_tls_session_create(int64_t context, int32_t fd);
extern void silly_tls_session_free(int64_t session);
extern int64_t silly_tls_handshake(int64_t session);
extern int64_t silly_tls_read(int64_t session, uint8_t *output, int64_t length);
extern int64_t silly_tls_write(int64_t session, const uint8_t *input, int64_t length);

typedef struct {
    int64_t handshake_complete;
    int64_t peer_rpk;
    int64_t peer_key_match;
    int64_t verify_ok;
    int64_t app_data;
    int64_t negotiated_type;
    int64_t failure_class;
    int64_t negotiated_tls13;
    int64_t negotiated_tls12;
    int64_t client_ssl_error;
    int64_t server_result;
    int64_t client_provider_error;
    int64_t server_provider_error;
    int64_t client_alert_received;
    int64_t client_alert_level;
    int64_t client_alert_description;
    int64_t failure_side;
    int64_t requested_tls12;
} vh_rpk_observation;

typedef struct {
    const uint8_t *data;
    int64_t len;
} vh_bytes;

typedef struct {
    int64_t context_handle;
    vh_bytes ca_path;
    vh_bytes host;
    int32_t tls_version;
    vh_bytes sigalgs;
    vh_bytes expected_leaf_sha256;
    vh_bytes expected_intermediate_sha256;
} vh_identity_probe;

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return 0;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

static void copy_cstr(vh_bytes src, char *dst, size_t cap) {
    if (!dst || cap == 0) {
        return;
    }
    if (!src.data || src.len <= 0) {
        dst[0] = 0;
        return;
    }
    size_t n = (size_t)src.len;
    if (n >= cap) {
        n = cap - 1;
    }
    memcpy(dst, src.data, n);
    dst[n] = 0;
}

static int contains_bytes(
    const uint8_t *haystack, size_t haystack_len, const char *needle, size_t needle_len) {
    if (haystack_len < needle_len) {
        return 0;
    }
    for (size_t i = 0; i <= haystack_len - needle_len; ++i) {
        if (memcmp(haystack + i, needle, needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

void vh_print_linked_openssl_version(void) {
    printf("linked OpenSSL: %s (%s)\n", OpenSSL_version(OPENSSL_VERSION), OPENSSL_VERSION_TEXT);
}

static void observe_client_alert(const SSL *ssl, int where, int ret) {
    if (!(where & SSL_CB_ALERT)) {
        return;
    }
    vh_rpk_observation *observation = SSL_get_app_data(ssl);
    if (!observation) {
        return;
    }
    observation->client_alert_received = (where & SSL_CB_READ) != 0;
    observation->client_alert_level = (ret >> 8) & 0xff;
    observation->client_alert_description = ret & 0xff;
}

static int64_t vh_tls_probe_sni_version(
    int64_t context_handle, vh_bytes ca_path, vh_bytes sni_name, int protocol) {
    if (!context_handle || !ca_path.data || ca_path.len <= 0) {
        return -1;
    }

    char ca_buf[512];
    char sni_buf[256];
    copy_cstr(ca_path, ca_buf, sizeof(ca_buf));
    copy_cstr(sni_name, sni_buf, sizeof(sni_buf));

    int fds[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        return -1;
    }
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
    if (protocol && (SSL_set_min_proto_version(client, protocol) != 1 ||
                        SSL_set_max_proto_version(client, protocol) != 1)) {
        SSL_free(client);
        SSL_CTX_free(client_ctx);
        silly_tls_session_free(server_session);
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (sni_buf[0] != 0) {
        SSL_set_tlsext_host_name(client, sni_buf);
    }

    int server_done = 0;
    int client_done = 0;
    int failed = 0;

    for (int turn = 0; turn < 128 && (!server_done || !client_done) && !failed; ++turn) {
        if (!client_done) {
            ERR_clear_error();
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
            ERR_clear_error();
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
            int cn_len = X509_NAME_get_text_by_NID(
                X509_get_subject_name(cert), NID_commonName, cn, (int)sizeof(cn));
            if (cn_len > 0) {
                if (strcmp(cn, "api.example.com") == 0) {
                    result = 10;
                } else if (strcmp(cn, "web.example.com") == 0) {
                    result = 20;
                } else if (strcmp(cn, "admin.internal") == 0) {
                    result = 30;
                } else {
                    result = 99;
                }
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

int64_t vh_tls_probe_sni(int64_t context_handle, vh_bytes ca_path, vh_bytes sni_name) {
    return vh_tls_probe_sni_version(context_handle, ca_path, sni_name, 0);
}

int64_t vh_tls_probe_sni_tls12(int64_t context_handle, vh_bytes ca_path, vh_bytes sni_name) {
    return vh_tls_probe_sni_version(context_handle, ca_path, sni_name, TLS1_2_VERSION);
}

int64_t vh_tls_probe_rpk(int64_t context_handle, vh_bytes expected_key_path, vh_bytes offer,
    vh_bytes request, int64_t version, vh_rpk_observation *observation) {
#if OPENSSL_VERSION_NUMBER >= 0x30200000L && !defined(LIBRESSL_VERSION_NUMBER) &&                  \
    !defined(OPENSSL_NO_RPK)
    if (!observation) {
        return -1;
    }
    memset(observation, 0, sizeof(*observation));
    observation->requested_tls12 = version == 12;
    if (!context_handle || !expected_key_path.data || expected_key_path.len <= 0) {
        return -1;
    }
    char key_path[512];
    copy_cstr(expected_key_path, key_path, sizeof(key_path));
    BIO *bio = BIO_new_file(key_path, "r");
    EVP_PKEY *expected = NULL;
    if (bio) {
        expected = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    }
    if (bio) {
        BIO_free(bio);
    }
    if (!expected) {
        return -2;
    }

    int fds[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        EVP_PKEY_free(expected);
        return -3;
    }
    if (!set_nonblocking(fds[0]) || !set_nonblocking(fds[1])) {
        close(fds[0]);
        close(fds[1]);
        EVP_PKEY_free(expected);
        return -4;
    }
    int64_t server_session = silly_tls_session_create(context_handle, fds[0]);
    SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
    SSL *client = NULL;
    if (client_ctx) {
        client = SSL_new(client_ctx);
    }
    if (!server_session || !client) {
        if (client) {
            SSL_free(client);
        }
        if (client_ctx) {
            SSL_CTX_free(client_ctx);
        }
        if (server_session) {
            silly_tls_session_free(server_session);
        }
        close(fds[0]);
        close(fds[1]);
        EVP_PKEY_free(expected);
        if (server_session) {
            return -7;
        }
        return -5;
    }
    if (SSL_CTX_dane_enable(client_ctx) != 1) {
        SSL_free(client);
        SSL_CTX_free(client_ctx);
        silly_tls_session_free(server_session);
        close(fds[0]);
        close(fds[1]);
        EVP_PKEY_free(expected);
        return -12;
    }
    SSL_set_verify(client, SSL_VERIFY_PEER, NULL);
    if (SSL_dane_enable(client, "rpk.example.com") != 1) {
        SSL_free(client);
        SSL_CTX_free(client_ctx);
        silly_tls_session_free(server_session);
        close(fds[0]);
        close(fds[1]);
        EVP_PKEY_free(expected);
        return -11;
    }
    if (SSL_add_expected_rpk(client, expected) != 1) {
        SSL_free(client);
        SSL_CTX_free(client_ctx);
        silly_tls_session_free(server_session);
        close(fds[0]);
        close(fds[1]);
        EVP_PKEY_free(expected);
        return -8;
    }
    if (SSL_set_fd(client, fds[1]) != 1) {
        SSL_free(client);
        SSL_CTX_free(client_ctx);
        silly_tls_session_free(server_session);
        close(fds[0]);
        close(fds[1]);
        EVP_PKEY_free(expected);
        return -10;
    }
    SSL_set_app_data(client, observation);
    SSL_CTX_set_info_callback(client_ctx, observe_client_alert);
    const unsigned char rpk = TLSEXT_cert_type_rpk;
    const unsigned char x509 = TLSEXT_cert_type_x509;
    const int64_t offer_code = offer.len > 0 && offer.data[0] == '1';
    const int64_t fault_code = offer.len > 0 && offer.data[0] == '2';
    const unsigned char *type = &rpk;
    if (offer_code) {
        type = &x509;
    }
    int protocol = TLS1_3_VERSION;
    if (version == 12) {
        protocol = TLS1_2_VERSION;
    }
    if (SSL_set_min_proto_version(client, protocol) != 1 ||
        SSL_set_max_proto_version(client, protocol) != 1 ||
        SSL_set1_server_cert_type(client, type, 1) != 1) {
        SSL_free(client);
        SSL_CTX_free(client_ctx);
        silly_tls_session_free(server_session);
        close(fds[0]);
        close(fds[1]);
        EVP_PKEY_free(expected);
        return -9;
    }

    if (fault_code) {
        static const uint8_t unrelated[] = "not a TLS record";
        if (send(fds[1], unrelated, sizeof(unrelated) - 1, 0) < 0) {
            SSL_free(client);
            SSL_CTX_free(client_ctx);
            silly_tls_session_free(server_session);
            close(fds[0]);
            close(fds[1]);
            EVP_PKEY_free(expected);
            return -13;
        }
    }

    int server_done = 0;
    int client_done = 0;
    int failed = 0;
    int timed_out = 1;
    int server_fatal = 0;
    for (int turn = 0; turn < 256 && (!server_done || !client_done) && !failed; ++turn) {
        if (!client_done) {
            int cr = SSL_connect(client);
            if (cr == 1) {
                client_done = 1;
            } else {
                int err = SSL_get_error(client, cr);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    failed = 1;
                    timed_out = 0;
                    observation->client_ssl_error = err;
                    observation->failure_side = 1;
                    observation->client_provider_error = (int64_t)ERR_peek_last_error();
                }
            }
        }
        if (!server_done && !failed) {
            int64_t sr = silly_tls_handshake(server_session);
            if (sr > 0) {
                server_done = 1;
            } else if (sr != -1 && sr != -2) {
                failed = 1;
                timed_out = 0;
                server_fatal = 1;
                observation->server_result = sr;
                observation->failure_side = 2;
                observation->server_provider_error = (int64_t)ERR_peek_last_error();
            }
        }
    }
    if (server_fatal && !observation->client_alert_received) {
        ERR_clear_error();
        int cr = SSL_connect(client);
        if (cr != 1 && observation->client_ssl_error == 0) {
            observation->client_ssl_error = SSL_get_error(client, cr);
        }
        if (observation->client_alert_received) {
            observation->failure_side = 2;
        }
    }
    if (!failed && (!client_done || !server_done)) {
        observation->failure_side = 3;
    }

    observation->handshake_complete = client_done && server_done;
    observation->negotiated_tls13 =
        observation->handshake_complete && SSL_version(client) == TLS1_3_VERSION;
    observation->negotiated_tls12 =
        observation->handshake_complete && SSL_version(client) == TLS1_2_VERSION;
    observation->negotiated_type = SSL_get_negotiated_server_cert_type(client);
    observation->verify_ok = SSL_get_verify_result(client) == X509_V_OK;
    EVP_PKEY *peer = SSL_get0_peer_rpk(client);
    observation->peer_rpk = peer != NULL;
    observation->peer_key_match = peer && EVP_PKEY_eq(peer, expected) == 1;
    int64_t result = 6;
    if (failed || !client_done || !server_done) {
        if (observation->peer_rpk && !observation->verify_ok && !observation->peer_key_match) {
            result = 2;
        } else if (offer_code && server_fatal && observation->client_alert_received &&
                   (observation->client_alert_description == SSL_AD_HANDSHAKE_FAILURE ||
                       observation->client_alert_description == SSL_AD_UNSUPPORTED_CERTIFICATE)) {
            result = 3;
        } else if (version == 12 && !observation->peer_rpk && server_fatal &&
                   observation->client_alert_received &&
                   observation->client_alert_description == SSL_AD_UNSUPPORTED_CERTIFICATE) {
            result = 4;
        } else if (timed_out) {
            result = 5;
        }
    } else if (offer_code) {

        result = 3;
        if (observation->verify_ok) {
            result = 6;
        }
    } else if (observation->negotiated_type != TLSEXT_cert_type_rpk || !peer) {
        result = 6;
    } else if (!observation->peer_key_match) {
        result = 2;
        if (observation->verify_ok) {
            result = 6;
        }
    } else if (!observation->verify_ok) {
        result = 6;
    } else {
        observation->handshake_complete = 1;
        observation->failure_class = 0;
        result = 1;
        if (observation->peer_key_match) {
            uint8_t incoming[256];
            char response[256];
            int64_t wrote = SSL_write(client, request.data, (int)request.len);
            int64_t read_request = -1;
            for (int i = 0; i < 32 && read_request < 0; ++i) {
                read_request = silly_tls_read(server_session, incoming, sizeof(incoming));
                if (read_request == -1 || read_request == -2) {
                    read_request = -1;
                }
            }
            static const uint8_t http_response[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            int64_t sent = -1;
            for (int i = 0; i < 32 && sent < 0; ++i) {
                sent = silly_tls_write(server_session, http_response, sizeof(http_response) - 1);
                if (sent == -1 || sent == -2) {
                    sent = -1;
                }
            }
            int got_response = 0;
            for (int i = 0; i < 32 && !got_response; ++i) {
                int n = SSL_read(client, response, sizeof(response));
                if (n > 0) {
                    got_response = contains_bytes((uint8_t *)response, (size_t)n, "200 OK", 6);
                } else {
                    int err = SSL_get_error(client, n);
                    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                        break;
                    }
                }
            }
            if (wrote == (int64_t)request.len && read_request == (int64_t)request.len &&
                memcmp(incoming, request.data, (size_t)request.len) == 0 &&
                sent == (int64_t)(sizeof(http_response) - 1) && got_response) {
                result = 1;
            } else {
                result = 7;
                observation->failure_side = 4;
            }
        }
    }
    observation->app_data = result == 1;
    observation->failure_class = 0;
    if (!(observation->handshake_complete && !offer_code && observation->peer_rpk &&
            observation->peer_key_match && observation->verify_ok &&
            observation->negotiated_type == TLSEXT_cert_type_rpk &&
            (observation->negotiated_tls12 || observation->negotiated_tls13))) {
        if (result != 1) {
            observation->failure_class = result;
        }
    }
    SSL_free(client);
    SSL_CTX_free(client_ctx);
    silly_tls_session_free(server_session);
    close(fds[0]);
    close(fds[1]);
    EVP_PKEY_free(expected);
    return result;
#else
    (void)context_handle;
    (void)expected_key_path;
    (void)offer;
    (void)request;
    (void)version;
    if (observation) {
        memset(observation, 0, sizeof(*observation));
    }
    return -4;
#endif
}

static int hex_digest(X509 *cert, char out[65]) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    static const char hex[] = "0123456789abcdef";
    if (!cert || X509_digest(cert, EVP_sha256(), digest, &length) != 1 || length != 32) {
        return 0;
    }
    for (unsigned int i = 0; i < length; ++i) {
        out[i * 2] = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 15];
    }
    out[64] = 0;
    return 1;
}

static void trim_text(char *value) {
    size_t n = strlen(value);
    while (n > 0 && (value[n - 1] == '\n' || value[n - 1] == '\r' || value[n - 1] == ' ' ||
                        value[n - 1] == '\t')) {
        value[--n] = 0;
    }
}

typedef struct {
    int level;
    int description;
} AlertObservation;

static void record_client_alert(const SSL *ssl, int where, int ret) {
    if ((where & SSL_CB_ALERT) && (where & SSL_CB_READ)) {
        AlertObservation *observation = SSL_get_app_data(ssl);
        if (observation) {
            observation->level = (ret >> 8) & 0xff;
            observation->description = ret & 0xff;
        }
    }
}

int64_t vh_identity_probe_create(int64_t context_handle, int32_t tls_version) {
    vh_identity_probe *probe = calloc(1, sizeof(*probe));
    if (!probe) {
        return 0;
    }
    probe->context_handle = context_handle;
    probe->tls_version = tls_version;
    return (int64_t)(intptr_t)probe;
}

int64_t vh_identity_probe_set_text(int64_t handle, int64_t field, vh_bytes value) {
    vh_identity_probe *probe = (vh_identity_probe *)(intptr_t)handle;
    if (!probe) {
        return 0;
    }
    switch (field) {
    case 0:
        probe->ca_path = value;
        break;
    case 1:
        probe->host = value;
        break;
    case 2:
        probe->sigalgs = value;
        break;
    case 3:
        probe->expected_leaf_sha256 = value;
        break;
    case 4:
        probe->expected_intermediate_sha256 = value;
        break;
    default:
        return 0;
    }
    return 1;
}

void vh_identity_probe_free(int64_t handle) {
    free((void *)(intptr_t)handle);
}

int64_t vh_tls_probe_identity(int64_t handle) {
    const vh_identity_probe *probe = (const vh_identity_probe *)(intptr_t)handle;
    if (!probe) {
        return -1;
    }
    int64_t context_handle = probe->context_handle;
    vh_bytes ca_path = probe->ca_path;
    vh_bytes host = probe->host;
    int32_t tls_version = probe->tls_version;
    vh_bytes sigalgs = probe->sigalgs;
    vh_bytes expected_leaf_sha256 = probe->expected_leaf_sha256;
    vh_bytes expected_intermediate_sha256 = probe->expected_intermediate_sha256;
    if (!context_handle || !ca_path.data || ca_path.len <= 0 || !host.data || host.len <= 0 ||
        !sigalgs.data || sigalgs.len <= 0 || tls_version < TLS1_2_VERSION ||
        tls_version > TLS1_3_VERSION) {
        return -1;
    }

    char ca_buf[512];
    char host_buf[256];
    char sigalgs_buf[256];
    char leaf_expected[80];
    char issuer_expected[80];
    copy_cstr(ca_path, ca_buf, sizeof(ca_buf));
    copy_cstr(host, host_buf, sizeof(host_buf));
    copy_cstr(sigalgs, sigalgs_buf, sizeof(sigalgs_buf));
    copy_cstr(expected_leaf_sha256, leaf_expected, sizeof(leaf_expected));
    copy_cstr(expected_intermediate_sha256, issuer_expected, sizeof(issuer_expected));
    trim_text(leaf_expected);
    trim_text(issuer_expected);

    int fds[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        return -1;
    }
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
    const char *cipher_list = "ECDHE-RSA-AES128-GCM-SHA256";
    if (strstr(sigalgs_buf, "ecdsa")) {
        if (!strstr(sigalgs_buf, "rsa")) {
            cipher_list = "ECDHE-ECDSA-AES128-GCM-SHA256";
        } else {
            cipher_list = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256";
        }
    }
    if (SSL_CTX_set_min_proto_version(client_ctx, tls_version) != 1 ||
        SSL_CTX_set_max_proto_version(client_ctx, tls_version) != 1 ||
        SSL_CTX_set_cipher_list(client_ctx, cipher_list) != 1 ||
        SSL_CTX_set1_sigalgs_list(client_ctx, sigalgs_buf) != 1 ||
        SSL_CTX_load_verify_locations(client_ctx, ca_buf, NULL) != 1) {
        SSL_CTX_free(client_ctx);
        silly_tls_session_free(server_session);
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_info_callback(client_ctx, record_client_alert);
    SSL *client = SSL_new(client_ctx);
    if (!client) {
        SSL_CTX_free(client_ctx);
        silly_tls_session_free(server_session);
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    AlertObservation observation = { 0 };
    SSL_set_app_data(client, &observation);
    if (SSL_set_fd(client, fds[1]) != 1 || SSL_set_tlsext_host_name(client, host_buf) != 1 ||
        SSL_set1_host(client, host_buf) != 1) {
        SSL_free(client);
        SSL_CTX_free(client_ctx);
        silly_tls_session_free(server_session);
        close(fds[0]);
        close(fds[1]);
        return -1;
    }

    ERR_clear_error();
    int server_done = 0;
    int client_done = 0;
    int server_failed = 0;
    int client_failed = 0;
    unsigned long server_provider_error = 0;
    for (int turn = 0;
        turn < 256 && ((!server_done && !server_failed) || (!client_done && !client_failed));
        ++turn) {
        if (!client_done && !client_failed) {
            int cr = SSL_connect(client);
            if (cr == 1) {
                client_done = 1;
            } else {
                int err = SSL_get_error(client, cr);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    client_failed = 1;
                }
            }
        }
        if (!server_done && !server_failed) {
            int64_t sr = silly_tls_handshake(server_session);
            if (sr > 0) {
                server_done = 1;
            } else if (sr != -1 && sr != -2) {
                server_failed = 1;
                server_provider_error = ERR_peek_last_error();
            }
        }
    }

    int64_t result = -2;
    if (!server_done || !client_done) {
        if (!server_failed && !client_failed) {
            result = -1;
        }

        X509 *rejected_peer = SSL_get1_peer_certificate(client);
        if (rejected_peer && SSL_get_verify_result(client) != X509_V_OK) {
            result = -2;
        }

#ifdef SSL_R_NO_SUITABLE_SIGNATURE_ALGORITHM
        if (!rejected_peer && observation.level == SSL3_AL_FATAL &&
            observation.description == SSL_AD_HANDSHAKE_FAILURE && server_provider_error != 0 &&
            ERR_GET_LIB(server_provider_error) == ERR_LIB_SSL &&
            ERR_GET_REASON(server_provider_error) == SSL_R_NO_SUITABLE_SIGNATURE_ALGORITHM) {
            result = -3;
        }
#endif
        X509_free(rejected_peer);
    }
    if (!server_failed && !client_failed && server_done && client_done) {
        const char *expected_version = "TLSv1.3";
        if (tls_version == TLS1_2_VERSION) {
            expected_version = "TLSv1.2";
        }
        if (strcmp(SSL_get_version(client), expected_version) != 0 ||
            SSL_get_verify_result(client) != X509_V_OK) {
            result = -2;
        } else {
            X509 *leaf = SSL_get1_peer_certificate(client);
            STACK_OF(X509) *chain = SSL_get_peer_cert_chain(client);
            char leaf_hash[65];
            char issuer_hash[65];
            int host_ok = 0;
            if (leaf) {
                host_ok = X509_check_host(leaf, host_buf, 0, 0, NULL);
            }
            int leaf_hash_ok = leaf && hex_digest(leaf, leaf_hash);
            int issuer_hash_ok =
                chain && sk_X509_num(chain) > 1 && hex_digest(sk_X509_value(chain, 1), issuer_hash);
            if (!leaf || !chain || sk_X509_num(chain) != 2 || host_ok != 1 || !leaf_hash_ok ||
                !issuer_hash_ok ||
                (leaf_expected[0] != 0 && strcmp(leaf_hash, leaf_expected) != 0) ||
                (issuer_expected[0] != 0 && strcmp(issuer_hash, issuer_expected) != 0)) {
                result = -2;
            } else {
                EVP_PKEY *key = X509_get_pubkey(leaf);
                int id = NID_undef;
                if (key) {
                    id = EVP_PKEY_base_id(key);
                }
                if (id == EVP_PKEY_RSA) {
                    result = 1;
                } else if (id == EVP_PKEY_EC) {
                    result = 2;
                } else {
                    result = -2;
                }
                EVP_PKEY_free(key);
            }
            X509_free(leaf);
        }
    }
    SSL_free(client);
    SSL_CTX_free(client_ctx);
    silly_tls_session_free(server_session);
    close(fds[0]);
    close(fds[1]);
    return result;
}
