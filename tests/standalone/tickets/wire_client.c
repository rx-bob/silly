#include <arpa/inet.h>
#include <errno.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

enum { TICKET_REQUEST = 58, NO_HINT = -1 };

typedef struct {
    SSL_SESSION *saved;
    int use_extension;
    int hint;
    int tickets;
    unsigned char request[2];
} ClientObservation;

static int add_request(SSL *ssl, unsigned int type, unsigned int context,
    const unsigned char **output, size_t *length, X509 *certificate, size_t chain_index, int *alert,
    void *arg) {
    (void)ssl;
    (void)type;
    (void)context;
    (void)certificate;
    (void)chain_index;
    (void)alert;
    ClientObservation *observation = arg;
    if (!observation->use_extension) {
        return 0;
    }
    *output = observation->request;
    *length = sizeof(observation->request);
    return 1;
}

static int observe_hint(SSL *ssl, unsigned int type, unsigned int context,
    const unsigned char *input, size_t length, X509 *certificate, size_t chain_index, int *alert,
    void *arg) {
    (void)ssl;
    (void)type;
    (void)context;
    (void)certificate;
    (void)chain_index;
    ClientObservation *observation = arg;
    if (length != 1 || observation->hint != NO_HINT) {
        *alert = SSL_AD_DECODE_ERROR;
        return 0;
    }
    observation->hint = input[0];
    return 1;
}

static int observe_session(SSL *ssl, SSL_SESSION *session) {
    ClientObservation *observation = SSL_CTX_get_app_data(SSL_get_SSL_CTX(ssl));
    if (!SSL_SESSION_has_ticket(session)) {
        return 0;
    }
    observation->tickets++;
    if (!observation->saved) {
        observation->saved = SSL_SESSION_dup(session);
    }
    return 0;
}

static int open_socket(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct timeval timeout = { .tv_sec = 5 };
    struct sockaddr_in address = { 0 };
    address.sin_family = AF_INET;
    address.sin_port = htons((unsigned short)port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
        connect(fd, (struct sockaddr *)&address, sizeof(address))) {
        close(fd);
        return -1;
    }
    return fd;
}

static int check_connection(SSL_CTX *context, ClientObservation *observation, int port,
    SSL_SESSION *session, int expected, int expected_hint) {
    static const char request[] =
        "GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    observation->hint = NO_HINT;
    observation->tickets = 0;
    int fd = open_socket(port);
    SSL *ssl = SSL_new(context);
    int setup = fd >= 0 && ssl && SSL_set_fd(ssl, fd) == 1 &&
                SSL_set_tlsext_host_name(ssl, "localhost") == 1 &&
                SSL_set1_host(ssl, "localhost") == 1 &&
                (!session || SSL_set_session(ssl, session) == 1);
    int connected = setup ? SSL_connect(ssl) : -2;
    int verified = connected == 1 && SSL_get_verify_result(ssl) == X509_V_OK;
    int reused = connected == 1 ? SSL_session_reused(ssl) : -1;
    int written =
        verified && reused == (session != NULL) ? SSL_write(ssl, request, sizeof(request) - 1) : -2;
    int ok = written == sizeof(request) - 1;
    unsigned char response[8192];
    size_t received = 0;
    while (ok && received < sizeof(response)) {
        int count = SSL_read(ssl, response + received, (int)(sizeof(response) - received));
        if (count <= 0) {
            break;
        }
        received += (size_t)count;
    }
    ok = ok && received >= 17 && memcmp(response, "HTTP/1.1 200 ", 13) == 0 &&
         memcmp(response + received - 6, "hello\n", 6) == 0 && observation->hint == expected_hint &&
         observation->tickets == expected;
    if (!ok) {
        fprintf(stderr,
            "ticket count %d (expected %d), hint %d (expected %d), reused %d (requested %d), "
            "response bytes %zu\n",
            observation->tickets, expected, observation->hint, expected_hint,
            ssl ? SSL_session_reused(ssl) : 0, session != NULL, received);
        fprintf(stderr, "setup=%d connected=%d verified=%d written=%d errno=%d\n", setup, connected,
            verified, written, errno);
        ERR_print_errors_fp(stderr);
    }
    if (ssl && connected == 1) {
        SSL_shutdown(ssl);
    }
    SSL_free(ssl);
    if (fd >= 0) {
        close(fd);
    }
    return ok;
}

static int parse_count(const char *text, int minimum, int maximum, int *output) {
    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value < minimum || value > maximum) {
        return 0;
    }
    *output = (int)value;
    return 1;
}

int main(int argc, char **argv) {
    if (argc != 7 && argc != 8) {
        return 2;
    }
    int disabled = argc == 8 && strcmp(argv[7], "off") == 0;
    int port;
    int initial;
    int resumed;
    int expected_initial;
    int expected_resumed;
    if (!parse_count(argv[1], 1, 65535, &port) || !parse_count(argv[3], -1, 255, &initial) ||
        !parse_count(argv[4], 0, 255, &resumed) ||
        !parse_count(argv[5], 0, 255, &expected_initial) ||
        !parse_count(argv[6], 0, 255, &expected_resumed)) {
        return 2;
    }
    ClientObservation observation = { .use_extension = initial >= 0,
        .hint = NO_HINT,
        .request = { (unsigned char)initial, (unsigned char)resumed } };
    SSL_CTX *context = SSL_CTX_new(TLS_client_method());
    int ok = context && SSL_CTX_set_min_proto_version(context, TLS1_3_VERSION) == 1 &&
             SSL_CTX_set_max_proto_version(context, TLS1_3_VERSION) == 1 &&
             SSL_CTX_load_verify_locations(context, argv[2], NULL) == 1 &&
             SSL_CTX_set_app_data(context, &observation) == 1 &&
             SSL_CTX_add_custom_ext(context, TICKET_REQUEST,
                 SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS | SSL_EXT_TLS1_3_ONLY,
                 add_request, NULL, &observation, observe_hint, &observation) == 1;
    if (ok) {
        SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_session_cache_mode(
            context, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
        SSL_CTX_sess_set_new_cb(context, observe_session);
        ok = check_connection(context, &observation, port, NULL, expected_initial,
            initial >= 0 && !disabled ? expected_initial : NO_HINT);
        if (ok && expected_initial > 0) {
            ok = observation.saved &&
                 check_connection(context, &observation, port, observation.saved, expected_resumed,
                     initial >= 0 && !disabled ? expected_resumed : NO_HINT);
        }
    }
    SSL_SESSION_free(observation.saved);
    SSL_CTX_free(context);
    return ok ? 0 : 1;
}
