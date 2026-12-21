#include "../../native/tls_provider.h"
#include "../../packages/tls/native/telemetry/tls_telemetry.h"
#include <assert.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <string.h>

int64_t silly_native_tls_telemetry(int64_t p, int64_t s, struct silly_tls_telemetry *out);

static void make_self_signed_cert(EVP_PKEY **out_key, X509 **out_cert) {
    EVP_PKEY *pkey = EVP_EC_gen("P-256");
    assert(pkey != NULL);
    X509 *cert = X509_new();
    assert(cert != NULL);
    assert(X509_set_version(cert, 2) == 1);
    assert(ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) == 1);
    assert(X509_gmtime_adj(X509_getm_notBefore(cert), 0) != NULL);
    assert(X509_gmtime_adj(X509_getm_notAfter(cert), 3600) != NULL);
    assert(X509_set_pubkey(cert, pkey) == 1);
    X509_NAME *name = X509_get_subject_name(cert);
    assert(X509_NAME_add_entry_by_txt(
               name, "CN", MBSTRING_ASC, (const unsigned char *)"example.test", -1, -1, 0) == 1);
    assert(X509_set_issuer_name(cert, name) == 1);
    assert(X509_sign(cert, pkey, EVP_sha256()) > 0);
    *out_key = pkey;
    *out_cert = cert;
}

static int alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
    const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl;
    (void)arg;
    static const unsigned char h2[] = { 2, 'h', '2' };
    unsigned char *sel = NULL;
    if (SSL_select_next_proto(&sel, outlen, h2, sizeof(h2), in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        *out = sel;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static void drive_handshake(SSL *cli, SSL *srv) {
    for (int i = 0; i < 64; i++) {
        int cr = SSL_is_init_finished(cli) ? 1 : SSL_connect(cli);
        int sr = SSL_is_init_finished(srv) ? 1 : SSL_accept(srv);
        if (cr == 1 && sr == 1) {
            return;
        }
    }
    assert(0 && "handshake did not complete");
}

static void test_tls_version(int proto_ver, const char *expected_ver) {
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    make_self_signed_cert(&pkey, &cert);

    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    assert(sctx && cctx);
    assert(SSL_CTX_set_min_proto_version(sctx, proto_ver) == 1);
    assert(SSL_CTX_set_max_proto_version(sctx, proto_ver) == 1);
    assert(SSL_CTX_set_min_proto_version(cctx, proto_ver) == 1);
    assert(SSL_CTX_set_max_proto_version(cctx, proto_ver) == 1);
    assert(SSL_CTX_use_certificate(sctx, cert) == 1);
    assert(SSL_CTX_use_PrivateKey(sctx, pkey) == 1);
    SSL_CTX_set_alpn_select_cb(sctx, alpn_select_cb, NULL);
    SSL_CTX_set_session_cache_mode(sctx, SSL_SESS_CACHE_SERVER);
    SSL_CTX_set_session_id_context(sctx, (const unsigned char *)"silly", 5);
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);

    BIO *cbio = NULL, *sbio = NULL;
    assert(BIO_new_bio_pair(&cbio, 0, &sbio, 0) == 1);
    SSL *cli = SSL_new(cctx);
    SSL *srv = SSL_new(sctx);
    SSL_set_bio(cli, cbio, cbio);
    SSL_set_bio(srv, sbio, sbio);
    assert(SSL_set_tlsext_host_name(cli, "example.test") == 1);
    static const unsigned char alpn[] = { 2, 'h', '2' };
    assert(SSL_set_alpn_protos(cli, alpn, sizeof(alpn)) == 0);

    drive_handshake(cli, srv);

    /* Exchange 1 byte so TLSv1.3 NewSessionTicket is delivered and processed. */
    assert(SSL_write(srv, "x", 1) == 1);
    char buf[4];
    assert(SSL_read(cli, buf, sizeof(buf)) == 1);

    struct silly_tls_telemetry out;
    assert(silly_tls_fill_telemetry(srv, &out) == 1);
    assert(strcmp(out.version, expected_ver) == 0);
    assert(strlen(out.cipher) > 0);
    assert(out.cipher_bits >= 128);
    assert(out.session_reused == 0);
    assert(strcmp(out.server_name, "example.test") == 0);
    assert(strcmp(out.alpn, "h2") == 0);
    assert(out.ech_present == 0);

    SSL_SESSION *sess = SSL_get1_session(cli);
    assert(sess != NULL);

    SSL_shutdown(cli);
    SSL_shutdown(srv);
    SSL_free(cli);
    SSL_free(srv);

    /* Resumed handshake */
    BIO *cbio2 = NULL, *sbio2 = NULL;
    assert(BIO_new_bio_pair(&cbio2, 0, &sbio2, 0) == 1);
    SSL *cli2 = SSL_new(cctx);
    SSL *srv2 = SSL_new(sctx);
    SSL_set_bio(cli2, cbio2, cbio2);
    SSL_set_bio(srv2, sbio2, sbio2);
    assert(SSL_set_tlsext_host_name(cli2, "example.test") == 1);
    assert(SSL_set_alpn_protos(cli2, alpn, sizeof(alpn)) == 0);
    assert(SSL_set_session(cli2, sess) == 1);
    SSL_SESSION_free(sess);

    drive_handshake(cli2, srv2);

    struct silly_tls_telemetry out2;
    assert(silly_tls_fill_telemetry(srv2, &out2) == 1);
    assert(strcmp(out2.version, expected_ver) == 0);
    assert(out2.session_reused == 1);
    assert(strcmp(out2.alpn, "h2") == 0);

    SSL_free(cli2);
    SSL_free(srv2);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    X509_free(cert);
    EVP_PKEY_free(pkey);
}

int main(void) {
    struct silly_tls_telemetry out;
    memset(&out, 0x5a, sizeof(out));

    assert(silly_tls_fill_telemetry(NULL, &out) == 0);
    assert(silly_tls_fill_telemetry(NULL, NULL) == 0);
    assert(silly_native_tls_telemetry(0, 0, &out) == 0);
    assert(silly_native_tls_telemetry(1, 0, &out) == 0);
    assert(silly_native_tls_telemetry(1, 1, NULL) == 0);

    test_tls_version(TLS1_2_VERSION, "TLSv1.2");
    test_tls_version(TLS1_3_VERSION, "TLSv1.3");

    printf("tls_telemetry_test: OK\n");
    return 0;
}
