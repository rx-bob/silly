#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <openssl/bio.h>
#include <openssl/http.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#define OCSP_HTTP_TEXT_LIMIT 4096
#define OCSP_RESPONSE_LIMIT 65536

typedef struct {
    char *host;
    char *port;
    char target[OCSP_HTTP_TEXT_LIMIT];
    char authority[OCSP_HTTP_TEXT_LIMIT];
    int https;
} OcspUrl;

static bool valid_http_text(const char *text) {
    if (!text) {
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        if (*p <= 32 || *p == 127) {
            return false;
        }
    }
    return true;
}

static bool format_http_text(OcspUrl *url, const char *path, const char *query) {
    if (!valid_http_text(url->host) || !valid_http_text(url->port) || !valid_http_text(path) ||
        (query && !valid_http_text(query))) {
        return false;
    }
    int target = 0;
    if (query && *query) {
        target = snprintf(url->target, sizeof url->target, "%s?%s", path, query);
    } else {
        target = snprintf(url->target, sizeof url->target, "%s", path);
    }
    int authority = snprintf(url->authority, sizeof url->authority, "%s:%s", url->host, url->port);
    return target > 0 && (size_t)target < sizeof url->target && authority > 0 &&
           (size_t)authority < sizeof url->authority;
}

static bool parse_responder_url(X509 *leaf, OcspUrl *url) {
    STACK_OF(OPENSSL_STRING) *uris = X509_get1_ocsp(leaf);
    if (!uris || sk_OPENSSL_STRING_num(uris) < 1) {
        X509_email_free(uris);
        return false;
    }
    char *user = NULL;
    char *path = NULL;
    char *query = NULL;
    char *fragment = NULL;
    bool ok = OSSL_HTTP_parse_url(sk_OPENSSL_STRING_value(uris, 0), &url->https, &user, &url->host,
                  &url->port, NULL, &path, &query, &fragment) &&
              !(user && *user) && !(fragment && *fragment) && format_http_text(url, path, query);
    X509_email_free(uris);
    OPENSSL_free(user);
    OPENSSL_free(path);
    OPENSSL_free(query);
    OPENSSL_free(fragment);
    return ok;
}

static bool set_tls_name(SSL *ssl, const char *host) {
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    size_t length = strlen(host);
    char ip[128];
    const char *verify_host = host;
    if (length > 2 && host[0] == '[' && host[length - 1] == ']') {
        if (length - 2 >= sizeof ip) {
            return false;
        }
        memcpy(ip, host + 1, length - 2);
        ip[length - 2] = 0;
        verify_host = ip;
    }
    if (X509_VERIFY_PARAM_set1_ip_asc(param, verify_host)) {
        return true;
    }
    return SSL_set1_host(ssl, verify_host) && SSL_set_tlsext_host_name(ssl, verify_host);
}

static BIO *open_tls_bio(const OcspUrl *url, SSL_CTX **ctx) {
    *ctx = SSL_CTX_new(TLS_client_method());
    if (!*ctx || !SSL_CTX_set_default_verify_paths(*ctx)) {
        return NULL;
    }
    SSL_CTX_set_verify(*ctx, SSL_VERIFY_PEER, NULL);
    BIO *bio = BIO_new_ssl_connect(*ctx);
    SSL *ssl = NULL;
    if (!bio || BIO_get_ssl(bio, &ssl) <= 0 || !ssl || !set_tls_name(ssl, url->host)) {
        BIO_free_all(bio);
        return NULL;
    }
    return bio;
}

static BIO *connect_responder(const OcspUrl *url, SSL_CTX **ctx) {
    BIO *bio = NULL;
    if (url->https) {
        bio = open_tls_bio(url, ctx);
    } else {
        bio = BIO_new(BIO_s_connect());
    }
    if (!bio || BIO_set_conn_hostname(bio, url->host) <= 0 ||
        BIO_set_conn_port(bio, url->port) <= 0 || BIO_do_connect(bio) <= 0 ||
        (url->https && BIO_do_handshake(bio) <= 0)) {
        BIO_free_all(bio);
        return NULL;
    }
    return bio;
}

static OCSP_REQUEST *make_request(X509 *leaf, X509 *issuer) {
    OCSP_REQUEST *request = OCSP_REQUEST_new();
    OCSP_CERTID *id = OCSP_cert_to_id(NULL, leaf, issuer);
    if (!request || !id || !OCSP_request_add0_id(request, id)) {
        OCSP_CERTID_free(id);
        OCSP_REQUEST_free(request);
        return NULL;
    }
    return request;
}

static bool write_response(BIO *response) {
    char *bytes = NULL;
    long len = BIO_get_mem_data(response, &bytes);
    return len > 0 && len <= OCSP_RESPONSE_LIMIT &&
           fwrite(bytes, 1, (size_t)len, stdout) == (size_t)len && fflush(stdout) == 0;
}

static bool exchange_response(BIO *connection, const OcspUrl *url, const OCSP_REQUEST *request) {
    OSSL_HTTP_REQ_CTX *http = OSSL_HTTP_REQ_CTX_new(connection, connection, OCSP_HTTP_TEXT_LIMIT);
    bool ok = false;
    if (http && OSSL_HTTP_REQ_CTX_set_request_line(http, 1, NULL, NULL, url->target) &&
        OSSL_HTTP_REQ_CTX_add1_header(http, "Host", url->authority) &&
        OSSL_HTTP_REQ_CTX_set_expected(http, "application/ocsp-response", 1, 25, 0) &&
        OSSL_HTTP_REQ_CTX_set1_req(http, "application/ocsp-request", ASN1_ITEM_rptr(OCSP_REQUEST),
            (const ASN1_VALUE *)request)) {
        OSSL_HTTP_REQ_CTX_set_max_response_length(http, OCSP_RESPONSE_LIMIT);
        BIO *response = OSSL_HTTP_REQ_CTX_exchange(http);
        ok = response && write_response(response);
    }
    OSSL_HTTP_REQ_CTX_free(http);
    return ok;
}

int64_t silly_ocsp_fetch(void) {
    int result = 75;
    X509 *leaf = NULL;
    X509 *issuer = NULL;
    OCSP_REQUEST *request = NULL;
    BIO *in = BIO_new_fp(stdin, BIO_NOCLOSE);
    BIO *connection = NULL;
    SSL_CTX *tls = NULL;
    OcspUrl url = { 0 };
    if (!in) {
        goto done;
    }
    leaf = PEM_read_bio_X509(in, NULL, NULL, NULL);
    issuer = PEM_read_bio_X509(in, NULL, NULL, NULL);
    if (!leaf || !issuer || !parse_responder_url(leaf, &url)) {
        goto done;
    }
    request = make_request(leaf, issuer);
    if (!request) {
        goto done;
    }
    connection = connect_responder(&url, &tls);
    if (connection && exchange_response(connection, &url, request)) {
        result = 0;
    }
done:
    BIO_free_all(connection);
    BIO_free(in);
    SSL_CTX_free(tls);
    OCSP_REQUEST_free(request);
    X509_free(leaf);
    X509_free(issuer);
    OPENSSL_free(url.host);
    OPENSSL_free(url.port);
    return result;
}
