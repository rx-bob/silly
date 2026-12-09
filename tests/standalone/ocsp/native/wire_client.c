#include <openssl/err.h>
#include <openssl/ocsp.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netdb.h>
#include <unistd.h>

static unsigned char *read_file(const char *path, size_t *length) {
    FILE *file = fopen(path, "rb");
    if (!file || fseek(file, 0, SEEK_END) != 0) {
        return NULL;
    }
    long size = ftell(file);
    if (size <= 0 || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return NULL;
    }
    unsigned char *bytes = malloc((size_t)size);
    if (!bytes || fread(bytes, 1, (size_t)size, file) != (size_t)size) {
        free(bytes);
        fclose(file);
        return NULL;
    }
    fclose(file);
    *length = (size_t)size;
    return bytes;
}

static X509 *read_cert(const char *path) {
    BIO *bio = BIO_new_file(path, "r");
    X509 *cert = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
    BIO_free(bio);
    return cert;
}

static int connect_tcp(const char *host, const char *port) {
    struct addrinfo hints = { 0 }, *addresses = NULL;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    if (getaddrinfo(host, port, &hints, &addresses) != 0) {
        return -1;
    }
    int fd = -1;
    for (struct addrinfo *address = addresses; address; address = address->ai_next) {
        fd = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
        if (fd >= 0 && connect(fd, address->ai_addr, address->ai_addrlen) == 0) {
            break;
        }
        if (fd >= 0) {
            close(fd);
        }
        fd = -1;
    }
    freeaddrinfo(addresses);
    return fd;
}

int main(int argc, char **argv) {
    if (argc != 11) {
        fprintf(stderr, "usage: wire_client CONNECT_HOST PORT SERVER_NAME CA LEAF ISSUER "
                        "EXPECTED_DER TLS_VERSION REQUEST_STATUS SIGALGS\n");
        return 2;
    }
    const char *connect_host = argv[1], *port = argv[2], *host = argv[3];
    const char *ca_path = argv[4], *leaf_path = argv[5];
    const char *issuer_path = argv[6], *expected_path = argv[7];
    int version = strcmp(argv[8], "1.2") == 0 ? TLS1_2_VERSION : TLS1_3_VERSION;
    int request_status = strcmp(argv[9], "1") == 0;
    const char *sigalgs = argv[10];
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || SSL_CTX_set_min_proto_version(ctx, version) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, version) != 1 ||
        SSL_CTX_load_verify_locations(ctx, ca_path, NULL) != 1) {
        return 1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL *ssl = SSL_new(ctx);
    X509 *expected_leaf = read_cert(leaf_path), *issuer = read_cert(issuer_path);
    size_t expected_length = 0;
    unsigned char *expected_der =
        strcmp(expected_path, "-") == 0 ? NULL : read_file(expected_path, &expected_length);
    int fd = connect_tcp(connect_host, port);
    int ok = ssl && expected_leaf && issuer && (expected_der || strcmp(expected_path, "-") == 0) &&
             fd >= 0;
    if (ok) {
        X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
        ok = X509_VERIFY_PARAM_set1_host(param, host, 0) == 1 &&
             (!request_status || SSL_set_tlsext_status_type(ssl, TLSEXT_STATUSTYPE_ocsp) == 1) &&
             (strcmp(sigalgs, "-") == 0 || SSL_set1_sigalgs_list(ssl, sigalgs) == 1) &&
             SSL_set_tlsext_host_name(ssl, host) == 1 && SSL_set_fd(ssl, fd) == 1;
    }
    if (ok) {
        ok = SSL_connect(ssl) == 1 && SSL_get_verify_result(ssl) == X509_V_OK;
    }
    X509 *peer = ok ? SSL_get1_peer_certificate(ssl) : NULL;
    const unsigned char *actual = NULL;
    long actual_length = ssl ? SSL_get_tlsext_status_ocsp_resp(ssl, &actual) : -1;
    ok = ok && peer && X509_cmp(peer, expected_leaf) == 0;
    if (strcmp(expected_path, "-") == 0) {
        ok = ok && actual_length <= 0;
        if (ok) {
            printf("TLS %s: certificate, chain and name verified; no staple delivered\n", argv[8]);
        }
    } else {
        ok = ok && request_status && actual_length > 0 &&
             (size_t)actual_length == expected_length &&
             CRYPTO_memcmp(actual, expected_der, expected_length) == 0;
    }
    const unsigned char *cursor = actual;
    OCSP_RESPONSE *response =
        ok && actual_length > 0 ? d2i_OCSP_RESPONSE(NULL, &cursor, actual_length) : NULL;
    OCSP_BASICRESP *basic = response ? OCSP_response_get1_basic(response) : NULL;
    X509_STORE *store = X509_STORE_new();
    STACK_OF(X509) *certs = sk_X509_new_null();
    if (actual_length > 0) {
        ok = ok && response && cursor == actual + actual_length &&
             OCSP_response_status(response) == OCSP_RESPONSE_STATUS_SUCCESSFUL && basic &&
             OCSP_resp_count(basic) == 1 && store && certs &&
             X509_STORE_add_cert(store, issuer) == 1 &&
             X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN) == 1 &&
             sk_X509_push(certs, issuer) &&
             OCSP_basic_verify(basic, certs, store, OCSP_TRUSTOTHER) == 1;
    }
    int matched = 0, status = V_OCSP_CERTSTATUS_UNKNOWN;
    if (ok && actual_length > 0) {
        const EVP_MD *digests[] = { EVP_sha1(), EVP_sha256() };
        for (size_t i = 0; i < sizeof(digests) / sizeof(digests[0]); ++i) {
            OCSP_CERTID *id = OCSP_cert_to_id(digests[i], peer, issuer);
            if (id && OCSP_resp_find(basic, id, -1) >= 0) {
                matched = 1;
            }
            OCSP_CERTID_free(id);
        }
        OCSP_SINGLERESP *single = OCSP_resp_get0(basic, 0);
        ASN1_GENERALIZEDTIME *this_update = NULL, *next_update = NULL;
        if (single) {
            status = OCSP_single_get0_status(single, NULL, NULL, &this_update, &next_update);
        }
        ok = matched && single && status == V_OCSP_CERTSTATUS_GOOD && next_update &&
             OCSP_check_validity(this_update, next_update, 0, -1) == 1;
    }
    if (!ok) {
        fprintf(stderr, "wire verification failed: handshake/status length=%ld request=%d\n",
            actual_length, request_status);
        ERR_print_errors_fp(stderr);
    }
    if (ok && actual_length > 0) {
        printf("TLS %s: certificate, chain, name, responder, CertID, GOOD status and exact DER "
               "verified\n",
            argv[8]);
    }
    sk_X509_free(certs);
    X509_STORE_free(store);
    OCSP_BASICRESP_free(basic);
    OCSP_RESPONSE_free(response);
    X509_free(peer);
    X509_free(expected_leaf);
    X509_free(issuer);
    free(expected_der);
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    if (fd >= 0) {
        close(fd);
    }
    SSL_CTX_free(ctx);
    return ok ? 0 : 1;
}
