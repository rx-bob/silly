

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *last_error(void) {
    static char text[256];
    unsigned long code = ERR_get_error();
    const char *reason = NULL;
    if (code) {
        reason = ERR_reason_error_string(code);
    }
    if (!reason) {
        return "handshake";
    }
    size_t length = strlen(reason);
    if (length >= sizeof(text)) {
        length = sizeof(text) - 1;
    }
    memcpy(text, reason, length);
    text[length] = 0;
    for (size_t i = 0; i < length; ++i) {
        if (text[i] == '\n' || text[i] == '\r') {
            text[i] = ' ';
        }
    }
    return text;
}

static void fail(const char *reason) {
    const char *message = "unknown";
    if (reason) {
        message = reason;
    }
    printf("fail %s\n", message);
    fflush(stdout);
    exit(1);
}

static int version_constant(const char *text, int *value) {
    if (strcmp(text, "1.2") == 0) {
        *value = TLS1_2_VERSION;
        return 1;
    }
#if defined(TLS1_3_VERSION)
    if (strcmp(text, "1.3") == 0) {
        *value = TLS1_3_VERSION;
        return 1;
    }
#else
    (void)value;
#endif
    return 0;
}

static const char *negotiated_group(SSL *ssl) {
#if defined(SSL_get_negotiated_group)
    int group = SSL_get_negotiated_group(ssl);
    const char *name = NULL;
    if (group > 0) {
        name = SSL_group_to_name(ssl, group);
    }
    if (name) {
        return name;
    }
    return "none";
#else
    (void)ssl;

    return "none";
#endif
}

static int connect_tcp(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_in address = { 0 };
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address))) {
        close(fd);
        return -1;
    }
    return fd;
}

static void send_all(SSL *ssl, const char *bytes, size_t length) {
    size_t sent = 0;
    while (sent < length) {
        int written = SSL_write(ssl, bytes + sent, (int)(length - sent));
        if (written <= 0) {
            return;
        }
        sent += (size_t)written;
    }
}

static void request(SSL *ssl, const char *host, const char *path) {
    char head[512];
    int length = snprintf(
        head, sizeof(head), "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host);
    if (length <= 0 || (size_t)length >= sizeof(head)) {
        return;
    }
    send_all(ssl, head, (size_t)length);
    size_t capacity = 65536;
    size_t used = 0;
    char *response = malloc(capacity + 1);
    if (!response) {
        return;
    }
    while (used < capacity) {
        int received = SSL_read(ssl, response + used, (int)(capacity - used));
        if (received <= 0) {
            break;
        }
        used += (size_t)received;
    }
    response[used] = 0;
    int status = 0;
    if (sscanf(response, "HTTP/%*d.%*d %d", &status) != 1) {
        printf("status 0\n");
        free(response);
        return;
    }
    char *body = strstr(response, "\r\n\r\n");
    if (body) {
        body += 4;
    } else {
        body = response + used;
    }
    printf("status %d\n", status);
    if (body < response + used) {
        fwrite(body, 1, (size_t)(response + used - body), stdout);
    }
    if (used == 0 || response[used - 1] != '\n') {
        putchar('\n');
    }
    free(response);
}

int main(int argc, char **argv) {
    if (argc < 4) {
        return 2;
    }
    int port = atoi(argv[1]);
    const char *name = argv[2];
    const char *ca = argv[3];
    const char *path = NULL;
    const char *ciphers = NULL;
    const char *suites = NULL;
    const char *groups = NULL;
    int minimum = 0;
    int maximum = 0;
    int minimum_set = 0;
    int maximum_set = 0;
    for (int i = 4; i < argc; i += 2) {
        if (i + 1 >= argc) {
            return 2;
        }
        const char *flag = argv[i];
        const char *value = argv[i + 1];
        if (strcmp(flag, "--min") == 0) {
            if (!version_constant(value, &minimum)) {
                return 2;
            }
            minimum_set = 1;
        } else if (strcmp(flag, "--max") == 0) {
            if (!version_constant(value, &maximum)) {
                return 2;
            }
            maximum_set = 1;
        } else if (strcmp(flag, "--ciphers") == 0) {
            ciphers = value;
        } else if (strcmp(flag, "--suites") == 0) {
            suites = value;
        } else if (strcmp(flag, "--groups") == 0) {
            groups = value;
        } else if (strcmp(flag, "--path") == 0) {
            path = value;
        } else {
            return 2;
        }
    }
    SSL_CTX *context = SSL_CTX_new(TLS_client_method());
    if (!context) {
        fail(last_error());
    }
    SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
    if (SSL_CTX_load_verify_locations(context, ca, NULL) != 1) {
        fail(last_error());
    }
    if (minimum_set && SSL_CTX_set_min_proto_version(context, minimum) != 1) {
        fail("minimum-version");
    }
    if (maximum_set && SSL_CTX_set_max_proto_version(context, maximum) != 1) {
        fail("maximum-version");
    }
    if (ciphers && SSL_CTX_set_cipher_list(context, ciphers) != 1) {
        fail("cipher-list");
    }
#if defined(TLS1_3_VERSION)
    if (suites && SSL_CTX_set_ciphersuites(context, suites) != 1) {
        fail("cipher-suites");
    }
#else
    if (suites) {
        fail("cipher-suites-unsupported");
    }
#endif
    if (groups && SSL_CTX_set1_groups_list(context, groups) != 1) {
        fail("group-list");
    }
    int fd = connect_tcp(port);
    if (fd < 0) {
        fail("connect");
    }
    SSL *ssl = SSL_new(context);
    if (!ssl) {
        fail(last_error());
    }
    if (SSL_set_tlsext_host_name(ssl, name) != 1) {
        fail(last_error());
    }
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (X509_VERIFY_PARAM_set1_host(param, name, 0) != 1) {
        fail("hostname");
    }
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) {
        fail(last_error());
    }
    const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
    const char *cipher_name = "none";
    if (cipher) {
        cipher_name = SSL_CIPHER_get_name(cipher);
    }
    printf("ok %s %s %s\n", SSL_get_version(ssl), cipher_name, negotiated_group(ssl));
    fflush(stdout);
    if (path) {
        request(ssl, name, path);
    }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(context);
    return 0;
}
