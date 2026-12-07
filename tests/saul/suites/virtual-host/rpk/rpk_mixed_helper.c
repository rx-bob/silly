

#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

extern int64_t silly_tls_session_create(int64_t context, int32_t fd);
extern void silly_tls_session_free(int64_t session);
extern int64_t silly_tls_handshake(int64_t session);
extern int64_t silly_tls_read(int64_t session, uint8_t *output, int64_t length);
extern int64_t silly_tls_write(int64_t session, const uint8_t *input, int64_t length);

typedef struct {
    const uint8_t *data;
    int64_t len;
} mixed_bytes;

typedef struct {
    int64_t context;
    int64_t version;
    int64_t offer_x509;
    int64_t use_wrong_pin;
    int64_t release_published_context;
} mixed_probe_flags;

typedef struct {
    int64_t context;
    mixed_bytes expected_key;
    mixed_bytes wrong_key;
    mixed_bytes ca_path;
    mixed_bytes rpk_sni;
    mixed_bytes x509_sni;
    mixed_bytes rpk_request;
    mixed_bytes x509_request;
    int64_t version;
    int64_t offer_x509;
    int64_t use_wrong_pin;
    int64_t release_published_context;
} mixed_probe_input;

typedef struct {
    int64_t rpk_handshake;
    int64_t rpk_peer;
    int64_t rpk_pin_match;
    int64_t rpk_verify_ok;
    int64_t rpk_negotiated_type;
    int64_t rpk_tls12;
    int64_t rpk_tls13;
    int64_t rpk_alpn_http11;
    int64_t rpk_application_exchange;
    int64_t rpk_alert_received;
    int64_t rpk_alert_description;
    int64_t rpk_failure_side;
    int64_t rpk_server_result;
    int64_t rpk_ssl_error;
    int64_t x509_handshake;
    int64_t x509_verify_ok;
    int64_t x509_hostname_ok;
    int64_t x509_leaf_api;
    int64_t x509_negotiated_type;
    int64_t x509_tls12;
    int64_t x509_tls13;
    int64_t x509_alpn_http11;
    int64_t x509_application_exchange;
    int64_t x509_alert_received;
    int64_t x509_alert_description;
    int64_t x509_failure_side;
    int64_t x509_server_result;
} mixed_observation;

typedef struct {
    SSL *client;
    int64_t server;
    int fd[2];
    int client_done;
    int server_done;
    int failed;
    int64_t server_result;
    int64_t client_error;
    int64_t alert_received;
    int64_t alert_description;
    int64_t failure_side;
} mixed_connection;

#if OPENSSL_VERSION_NUMBER >= 0x30200000L && !defined(LIBRESSL_VERSION_NUMBER) &&                  \
    !defined(OPENSSL_NO_RPK)

static int nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

static void copy_text(mixed_bytes src, char *dst, size_t cap) {
    size_t n = 0;
    if (src.len > 0) {
        n = (size_t)src.len;
    }
    if (n >= cap) {
        n = cap - 1;
    }
    if (n && src.data) {
        memcpy(dst, src.data, n);
    }
    dst[n] = 0;
}

static void alert_callback(const SSL *ssl, int where, int ret) {
    if (!(where & SSL_CB_ALERT)) {
        return;
    }
    mixed_connection *connection = SSL_get_app_data(ssl);
    if (!connection) {
        return;
    }
    connection->alert_received = (where & SSL_CB_READ) != 0;
    connection->alert_description = ret & 0xff;
}

static int setup_pair(mixed_connection *connection, int64_t context) {
    connection->fd[0] = connection->fd[1] = -1;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, connection->fd) != 0 ||
        !nonblocking(connection->fd[0]) || !nonblocking(connection->fd[1])) {
        return 0;
    }
    connection->server = silly_tls_session_create(context, connection->fd[0]);
    return connection->server != 0;
}

static int set_sni(SSL *ssl, mixed_bytes name) {
    if (name.len <= 0) {
        return SSL_set_tlsext_host_name(ssl, NULL) == 1;
    }
    char host[256];
    copy_text(name, host, sizeof(host));
    return SSL_set_tlsext_host_name(ssl, host) == 1;
}

static int set_protocol(SSL *ssl, int64_t version) {
    int protocol = TLS1_3_VERSION;
    if (version == 12) {
        protocol = TLS1_2_VERSION;
    }
    return SSL_set_min_proto_version(ssl, protocol) == 1 &&
           SSL_set_max_proto_version(ssl, protocol) == 1;
}

static int contains(
    const char *haystack, size_t haystack_len, const char *needle, size_t needle_len) {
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

static int setup_rpk_client(mixed_connection *connection, mixed_bytes key_path, mixed_bytes sni,
    int64_t version, int offer_x509) {
    char path[512];
    copy_text(key_path, path, sizeof(path));
    BIO *bio = BIO_new_file(path, "r");
    EVP_PKEY *expected = NULL;
    if (bio) {
        expected = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    }
    if (bio) {
        BIO_free(bio);
    }
    if (!expected) {
        return 0;
    }
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || SSL_CTX_dane_enable(ctx) != 1) {
        EVP_PKEY_free(expected);
        SSL_CTX_free(ctx);
        return 0;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    connection->client = SSL_new(ctx);
    SSL_CTX_free(ctx);
    if (!connection->client) {
        EVP_PKEY_free(expected);
        return 0;
    }
    SSL_set_app_data(connection->client, connection);
    SSL_set_verify(connection->client, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_info_callback(SSL_get_SSL_CTX(connection->client), alert_callback);
    static const unsigned char alpn[] = { 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
    const unsigned char rpk = TLSEXT_cert_type_rpk;
    const unsigned char x509 = TLSEXT_cert_type_x509;
    const unsigned char *certificate_type = &rpk;
    if (offer_x509) {
        certificate_type = &x509;
    }
    int ok = SSL_dane_enable(connection->client, "rpk.example.com") == 1 &&
             SSL_add_expected_rpk(connection->client, expected) == 1 &&
             set_sni(connection->client, sni) &&
             SSL_set1_server_cert_type(connection->client, certificate_type, 1) == 1 &&
             SSL_set_alpn_protos(connection->client, alpn, sizeof(alpn)) == 0 &&
             set_protocol(connection->client, version) &&
             SSL_set_fd(connection->client, connection->fd[1]) == 1;
    EVP_PKEY_free(expected);
    return ok;
}

static int setup_x509_client(
    mixed_connection *connection, mixed_bytes ca_path, mixed_bytes sni, int64_t version) {
    char path[512];
    copy_text(ca_path, path, sizeof(path));
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || SSL_CTX_load_verify_locations(ctx, path, NULL) != 1) {
        SSL_CTX_free(ctx);
        return 0;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_info_callback(ctx, alert_callback);
    connection->client = SSL_new(ctx);
    SSL_CTX_free(ctx);
    if (!connection->client) {
        return 0;
    }
    SSL_set_app_data(connection->client, connection);
    static const unsigned char alpn[] = { 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
    return SSL_set1_host(connection->client, "api.example.com") == 1 &&
           set_sni(connection->client, sni) &&
           SSL_set_alpn_protos(connection->client, alpn, sizeof(alpn)) == 0 &&
           set_protocol(connection->client, version) &&
           SSL_set_fd(connection->client, connection->fd[1]) == 1;
}

static void handshake_step(mixed_connection *connection) {
    if (!connection->client_done && !connection->failed) {
        ERR_clear_error();
        int result = SSL_connect(connection->client);
        if (result == 1) {
            connection->client_done = 1;
        } else {
            int error = SSL_get_error(connection->client, result);
            if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
                connection->client_error = error;
                connection->failure_side = 1;
                connection->failed = 1;
            }
        }
    }
    if (!connection->server_done && !connection->failed) {
        ERR_clear_error();
        int64_t result = silly_tls_handshake(connection->server);
        if (result > 0) {
            connection->server_done = 1;
        } else if (result != -1 && result != -2) {
            connection->server_result = result;
            connection->failure_side = 2;
            connection->failed = 1;
        }
    }
}

static int exchange(mixed_connection *connection, mixed_bytes request, const char *response_text) {
    char response[128];
    uint8_t incoming[256];
    static const char response_prefix[] = "HTTP/1.1 200 OK\r\nContent-Length: ";
    char wire_response[256];
    size_t response_len = strlen(response_text);
    int wire_len = snprintf(wire_response, sizeof(wire_response), "%s%zu\r\n\r\n%s",
        response_prefix, response_len, response_text);
    int wrote = SSL_write(connection->client, request.data, (int)request.len);
    int64_t read_request = -1;
    for (int i = 0; i < 32 && read_request < 0; ++i) {
        read_request = silly_tls_read(connection->server, incoming, sizeof(incoming));
        if (read_request == -1 || read_request == -2) {
            read_request = -1;
        }
    }
    int64_t sent = -1;
    for (int i = 0; i < 32 && sent < 0; ++i) {
        sent = silly_tls_write(connection->server, (const uint8_t *)wire_response, wire_len);
        if (sent == -1 || sent == -2) {
            sent = -1;
        }
    }
    int got = 0;
    for (int i = 0; i < 32 && !got; ++i) {
        int n = SSL_read(connection->client, response, sizeof(response));
        if (n > 0) {
            got = contains(response, (size_t)n, response_text, response_len);
        } else {
            int error = SSL_get_error(connection->client, n);
            if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
                break;
            }
        }
    }
    return wrote == request.len && read_request == request.len &&
           memcmp(incoming, request.data, (size_t)request.len) == 0 && sent == wire_len && got;
}

static int selected_http11(SSL *ssl) {
    const unsigned char *selected = NULL;
    unsigned int length = 0;
    SSL_get0_alpn_selected(ssl, &selected, &length);
    return length == 8 && memcmp(selected, "http/1.1", 8) == 0;
}

int64_t vh_mixed_probe_create(const mixed_probe_flags *flags) {
    if (!flags) {
        return 0;
    }
    mixed_probe_input *input = calloc(1, sizeof(*input));
    if (!input) {
        return 0;
    }
    input->context = flags->context;
    input->version = flags->version;
    input->offer_x509 = flags->offer_x509;
    input->use_wrong_pin = flags->use_wrong_pin;
    input->release_published_context = flags->release_published_context;
    return (int64_t)(intptr_t)input;
}

int64_t vh_mixed_probe_set_text(int64_t handle, int64_t field, mixed_bytes value) {
    mixed_probe_input *input = (mixed_probe_input *)(intptr_t)handle;
    if (!input) {
        return 0;
    }
    switch (field) {
    case 0:
        input->expected_key = value;
        break;
    case 1:
        input->wrong_key = value;
        break;
    case 2:
        input->ca_path = value;
        break;
    case 3:
        input->rpk_sni = value;
        break;
    case 4:
        input->x509_sni = value;
        break;
    case 5:
        input->rpk_request = value;
        break;
    case 6:
        input->x509_request = value;
        break;
    default:
        return 0;
    }
    return 1;
}

void vh_mixed_probe_free(int64_t handle) {
    free((void *)(intptr_t)handle);
}

int64_t vh_tls_probe_mixed_interleaved(int64_t handle, mixed_observation *observation) {
    const mixed_probe_input *input = (const mixed_probe_input *)(intptr_t)handle;
    if (!input || !observation) {
        return -1;
    }
    int64_t context = input->context;
    mixed_bytes expected_key = input->expected_key;
    mixed_bytes wrong_key = input->wrong_key;
    mixed_bytes ca_path = input->ca_path;
    mixed_bytes rpk_sni = input->rpk_sni;
    mixed_bytes x509_sni = input->x509_sni;
    mixed_bytes rpk_request = input->rpk_request;
    mixed_bytes x509_request = input->x509_request;
    int64_t version = input->version;
    int64_t offer_x509 = input->offer_x509;
    int64_t use_wrong_pin = input->use_wrong_pin;
    int64_t release_published_context = input->release_published_context;
    memset(observation, 0, sizeof(*observation));
    mixed_connection connections[2];
    memset(connections, 0, sizeof(connections));
    connections[0].fd[0] = connections[0].fd[1] = -1;
    connections[1].fd[0] = connections[1].fd[1] = -1;
    mixed_bytes pin = expected_key;
    if (use_wrong_pin) {
        pin = wrong_key;
    }
    if (!setup_pair(&connections[0], context) || !setup_pair(&connections[1], context) ||
        !setup_rpk_client(&connections[0], pin, rpk_sni, version, (int)offer_x509) ||
        !setup_x509_client(&connections[1], ca_path, x509_sni, version)) {
        goto setup_error;
    }

    if (release_published_context) {
        SSL_CTX_free((SSL_CTX *)(intptr_t)context);
    }
    for (int turn = 0;
        turn < 256 &&
        ((!connections[0].client_done || !connections[0].server_done) && !connections[0].failed ||
            (!connections[1].client_done || !connections[1].server_done) && !connections[1].failed);
        ++turn) {
        handshake_step(&connections[0]);
        handshake_step(&connections[1]);
    }
    for (int i = 0; i < 2; ++i) {
        if (connections[i].failure_side == 2 && !connections[i].alert_received) {
            ERR_clear_error();
            int result = SSL_connect(connections[i].client);
            if (result != 1 && !connections[i].client_error) {
                connections[i].client_error = SSL_get_error(connections[i].client, result);
            }
        }
    }
    observation->rpk_handshake = connections[0].client_done && connections[0].server_done;
    observation->x509_handshake = connections[1].client_done && connections[1].server_done;
    observation->rpk_verify_ok = SSL_get_verify_result(connections[0].client) == X509_V_OK;
    observation->x509_verify_ok = SSL_get_verify_result(connections[1].client) == X509_V_OK;
    EVP_PKEY *peer_key = SSL_get0_peer_rpk(connections[0].client);
    observation->rpk_peer = peer_key != NULL;
    if (peer_key) {
        char path[512];
        copy_text(pin, path, sizeof(path));
        BIO *bio = BIO_new_file(path, "r");
        EVP_PKEY *expected = NULL;
        if (bio) {
            expected = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
        }
        if (bio) {
            BIO_free(bio);
        }
        observation->rpk_pin_match = expected && EVP_PKEY_eq(peer_key, expected) == 1;
        EVP_PKEY_free(expected);
    }
    observation->rpk_negotiated_type = SSL_get_negotiated_server_cert_type(connections[0].client);
    observation->rpk_tls12 =
        observation->rpk_handshake && SSL_version(connections[0].client) == TLS1_2_VERSION;
    observation->rpk_tls13 =
        observation->rpk_handshake && SSL_version(connections[0].client) == TLS1_3_VERSION;
    observation->rpk_alpn_http11 =
        observation->rpk_handshake && selected_http11(connections[0].client);
    observation->rpk_alert_received = connections[0].alert_received;
    observation->rpk_alert_description = connections[0].alert_description;
    observation->rpk_failure_side = connections[0].failure_side;
    observation->rpk_server_result = connections[0].server_result;
    observation->rpk_ssl_error = connections[0].client_error;

    X509 *leaf = SSL_get1_peer_certificate(connections[1].client);
    observation->x509_hostname_ok =
        leaf && X509_check_host(leaf, "api.example.com", 15, 0, NULL) == 1;
    if (leaf) {
        char common_name[128] = { 0 };
        X509_NAME_get_text_by_NID(
            X509_get_subject_name(leaf), NID_commonName, common_name, sizeof(common_name));
        observation->x509_leaf_api = strcmp(common_name, "api.example.com") == 0;
        X509_free(leaf);
    }
    observation->x509_negotiated_type = SSL_get_negotiated_server_cert_type(connections[1].client);
    observation->x509_tls12 =
        observation->x509_handshake && SSL_version(connections[1].client) == TLS1_2_VERSION;
    observation->x509_tls13 =
        observation->x509_handshake && SSL_version(connections[1].client) == TLS1_3_VERSION;
    observation->x509_alpn_http11 =
        observation->x509_handshake && selected_http11(connections[1].client);
    observation->x509_alert_received = connections[1].alert_received;
    observation->x509_alert_description = connections[1].alert_description;
    observation->x509_failure_side = connections[1].failure_side;
    observation->x509_server_result = connections[1].server_result;

    if (observation->rpk_handshake && observation->rpk_verify_ok && observation->rpk_pin_match &&
        observation->rpk_negotiated_type == TLSEXT_cert_type_rpk && observation->x509_handshake &&
        observation->x509_verify_ok && observation->x509_hostname_ok &&
        observation->x509_leaf_api && observation->x509_negotiated_type == TLSEXT_cert_type_x509 &&
        observation->rpk_alpn_http11 && observation->x509_alpn_http11) {

        int rpk_written = SSL_write(connections[0].client, rpk_request.data, (int)rpk_request.len);
        int x509_written =
            SSL_write(connections[1].client, x509_request.data, (int)x509_request.len);
        uint8_t received_rpk[256];
        uint8_t received_x509[256];
        int64_t rpk_read = -1;
        int64_t x509_read = -1;
        for (int i = 0; i < 32 && (rpk_read < 0 || x509_read < 0); ++i) {
            if (rpk_read < 0) {
                rpk_read =
                    silly_tls_read(connections[0].server, received_rpk, sizeof(received_rpk));
                if (rpk_read == -1 || rpk_read == -2) {
                    rpk_read = -1;
                }
            }
            if (x509_read < 0) {
                x509_read =
                    silly_tls_read(connections[1].server, received_x509, sizeof(received_x509));
                if (x509_read == -1 || x509_read == -2) {
                    x509_read = -1;
                }
            }
        }
        static const uint8_t rpk_response[] = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nrpk";
        static const uint8_t x509_response[] = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nx509";
        int64_t x509_sent =
            silly_tls_write(connections[1].server, x509_response, sizeof(x509_response) - 1);
        int64_t rpk_sent =
            silly_tls_write(connections[0].server, rpk_response, sizeof(rpk_response) - 1);
        char body[128];
        int rpk_got = 0;
        int x509_got = 0;
        for (int i = 0; i < 32 && (!rpk_got || !x509_got); ++i) {
            if (!x509_got) {
                int n = SSL_read(connections[1].client, body, sizeof(body));
                if (n > 0) {
                    x509_got = contains(body, (size_t)n, "x509", 4);
                }
            }
            if (!rpk_got) {
                int n = SSL_read(connections[0].client, body, sizeof(body));
                if (n > 0) {
                    rpk_got = contains(body, (size_t)n, "rpk", 3);
                }
            }
        }
        observation->rpk_application_exchange =
            rpk_written == rpk_request.len && rpk_read == rpk_request.len &&
            memcmp(received_rpk, rpk_request.data, (size_t)rpk_request.len) == 0 &&
            rpk_sent == sizeof(rpk_response) - 1 && rpk_got;
        observation->x509_application_exchange =
            x509_written == x509_request.len && x509_read == x509_request.len &&
            memcmp(received_x509, x509_request.data, (size_t)x509_request.len) == 0 &&
            x509_sent == sizeof(x509_response) - 1 && x509_got;
    }
    int rpk_ok = observation->rpk_handshake && observation->rpk_verify_ok &&
                 observation->rpk_pin_match &&
                 observation->rpk_negotiated_type == TLSEXT_cert_type_rpk &&
                 observation->rpk_alpn_http11 && observation->rpk_application_exchange;
    int x509_ok = observation->x509_handshake && observation->x509_verify_ok &&
                  observation->x509_hostname_ok && observation->x509_leaf_api &&
                  observation->x509_negotiated_type == TLSEXT_cert_type_x509 &&
                  observation->x509_alpn_http11 && observation->x509_application_exchange;
    for (int i = 0; i < 2; ++i) {
        if (connections[i].client) {
            SSL_free(connections[i].client);
        }
        if (connections[i].server) {
            silly_tls_session_free(connections[i].server);
        }
        if (connections[i].fd[0] >= 0) {
            close(connections[i].fd[0]);
        }
        if (connections[i].fd[1] >= 0) {
            close(connections[i].fd[1]);
        }
    }
    if (rpk_ok && x509_ok) {
        return 1;
    }
    if (observation->rpk_peer && !observation->rpk_verify_ok) {
        return 2;
    }
    if (!observation->rpk_peer && observation->rpk_alert_received &&
        (observation->rpk_alert_description == SSL_AD_HANDSHAKE_FAILURE ||
            observation->rpk_alert_description == SSL_AD_UNSUPPORTED_CERTIFICATE)) {
        return 3;
    }
    return 6;

setup_error:
    for (int i = 0; i < 2; ++i) {
        if (connections[i].client) {
            SSL_free(connections[i].client);
        }
        if (connections[i].server) {
            silly_tls_session_free(connections[i].server);
        }
        if (connections[i].fd[0] >= 0) {
            close(connections[i].fd[0]);
        }
        if (connections[i].fd[1] >= 0) {
            close(connections[i].fd[1]);
        }
    }
    return -1;
}

#else

int64_t vh_mixed_probe_create(const mixed_probe_flags *flags) {
    (void)flags;
    return 1;
}

int64_t vh_mixed_probe_set_text(int64_t probe, int64_t field, mixed_bytes value) {
    (void)probe;
    (void)field;
    (void)value;
    return 1;
}

void vh_mixed_probe_free(int64_t probe) {
    (void)probe;
}

int64_t vh_tls_probe_mixed_interleaved(int64_t probe, mixed_observation *observation) {
    (void)probe;
    if (observation) {
        memset(observation, 0, sizeof(*observation));
    }
    return -4;
}

#endif
