#include "../../../../packages/tls/native/ocsp/ocsp.h"
#include <assert.h>
#include <openssl/pem.h>
#include <openssl/ocsp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    int64_t authenticated, status, this_update, next_update, certificate_expiry, identity;
} observation;

static X509 *read_cert(const char *path) {
    BIO *bio = BIO_new_file(path, "r");
    X509 *cert = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
    BIO_free(bio);
    return cert;
}

static EVP_PKEY *read_key(const char *path) {
    BIO *bio = BIO_new_file(path, "r");
    EVP_PKEY *key = bio ? PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL) : NULL;
    BIO_free(bio);
    return key;
}

static void write_missing_next_update(
    const char *path, X509 *leaf, X509 *issuer, X509 *responder, EVP_PKEY *responder_key) {
    OCSP_BASICRESP *basic = OCSP_BASICRESP_new();
    OCSP_CERTID *id = OCSP_cert_to_id(EVP_sha1(), leaf, issuer);
    ASN1_TIME *this_update = X509_gmtime_adj(NULL, -30);
    assert(basic && id && this_update);
    assert(OCSP_basic_add1_status(
        basic, id, V_OCSP_CERTSTATUS_GOOD, 0, NULL, (ASN1_TIME *)this_update, NULL));
    assert(OCSP_basic_sign(basic, responder, responder_key, EVP_sha256(), NULL, 0) == 1);
    OCSP_RESPONSE *response = OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic);
    assert(response);
    int length = i2d_OCSP_RESPONSE(response, NULL);
    assert(length > 0);
    unsigned char *der = malloc((size_t)length), *cursor = der;
    assert(der && i2d_OCSP_RESPONSE(response, &cursor) == length);
    FILE *file = fopen(path, "wb");
    assert(file && fwrite(der, 1, (size_t)length, file) == (size_t)length);
    fclose(file);
    free(der);
    OCSP_RESPONSE_free(response);
    OCSP_BASICRESP_free(basic);
    OCSP_CERTID_free(id);
    ASN1_TIME_free(this_update);
}

static unsigned char *read_bytes(const char *path, int64_t *length) {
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
    *length = size;
    return bytes;
}

static int64_t verify(
    tls_ocsp_store *store, int member, const char *path, int expected_status, int64_t now) {
    int64_t length = 0;
    unsigned char *bytes = read_bytes(path, &length);
    assert(bytes && length <= 65536);
    int64_t handle =
        tls_ocsp_verify(tls_ocsp_store_member(store, member), (tls_bytes){ bytes, length }, now);
    free(bytes);
    assert(handle != 0);
    observation result = { 0 };
    assert(tls_ocsp_verified_observation(handle, &result) == 1);
    assert(result.authenticated == 1 && result.status == expected_status);
    assert(result.identity != 0 && result.this_update <= now && result.next_update > now &&
           result.certificate_expiry > now);
    return handle;
}

static void rejected(tls_ocsp_store *store, int member, const char *path, int64_t now) {
    int64_t length = 0;
    unsigned char *bytes = read_bytes(path, &length);
    assert(bytes);
    int64_t handle =
        tls_ocsp_verify(tls_ocsp_store_member(store, member), (tls_bytes){ bytes, length }, now);
    free(bytes);
    assert(handle == 0);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    const char *root = argv[1];
    char path[4096];
#define PATH(name) (snprintf(path, sizeof(path), "%s/%s", root, name), path)
    X509 *issuer = read_cert(PATH("ca.pem"));
    X509 *site = read_cert(PATH("site.pem"));
    X509 *sibling = read_cert(PATH("sibling.pem"));
    X509 *unknown = read_cert(PATH("unknown.pem"));
    X509 *responder = read_cert(PATH("responder.pem"));
    EVP_PKEY *responder_key = read_key(PATH("responder.key"));
    assert(issuer && site && sibling && unknown && responder && responder_key);
    write_missing_next_update(PATH("site-no-next.der"), site, issuer, responder, responder_key);
    tls_ocsp_store *site_store = tls_ocsp_store_new();
    tls_ocsp_store *sibling_store = tls_ocsp_store_new();
    tls_ocsp_store *unknown_store = tls_ocsp_store_new();
    assert(site_store && sibling_store && unknown_store);
    assert(tls_ocsp_store_add_cert(site_store, site, issuer, 0, 0) == 1);
    assert(tls_ocsp_store_add_cert(sibling_store, sibling, issuer, 0, 1) == 1);
    assert(tls_ocsp_store_add_cert(unknown_store, unknown, issuer, 0, 2) == 1);
    int64_t now = (int64_t)time(NULL);
    int64_t handle = verify(site_store, 0, PATH("site-good.der"), 0, now);
    observation timing = { 0 };
    assert(tls_ocsp_verified_observation(handle, &timing) == 1);
    int64_t good_length = 0;
    unsigned char *good_der = read_bytes(PATH("site-good.der"), &good_length);
    assert(good_der);
    int64_t boundary = tls_ocsp_verify(tls_ocsp_store_member(site_store, 0),
        (tls_bytes){ good_der, good_length }, timing.this_update);
    assert(boundary != 0);
    tls_ocsp_discard(boundary);
    assert(tls_ocsp_verify(tls_ocsp_store_member(site_store, 0),
               (tls_bytes){ good_der, good_length }, timing.next_update) == 0);
    unsigned char *trailing = malloc((size_t)good_length + 1);
    assert(trailing);
    memcpy(trailing, good_der, (size_t)good_length);
    trailing[good_length] = 0;
    assert(tls_ocsp_verify(tls_ocsp_store_member(site_store, 0),
               (tls_bytes){ trailing, good_length + 1 }, now) == 0);
    free(trailing);
    free(good_der);
    rejected(site_store, 0, PATH("site-no-next.der"), now);
    assert(tls_ocsp_commit(tls_ocsp_store_member(site_store, 0), handle, 1) == 1);
    rejected(site_store, 0, PATH("sibling-good.der"), now);
    handle = verify(sibling_store, 0, PATH("sibling-good.der"), 0, now);
    assert(tls_ocsp_commit(tls_ocsp_store_member(sibling_store, 0), handle, 1) == 1);
    handle = verify(site_store, 0, PATH("site-revoked.der"), 1, now);
    assert(tls_ocsp_commit(tls_ocsp_store_member(site_store, 0), handle, 0) == 1);
    unsigned char output[65536];
    assert(tls_ocsp_select(tls_ocsp_store_member(site_store, 0), now,
               (tls_bytes){ output, sizeof(output) }) == 0);
    handle = verify(unknown_store, 0, PATH("unknown.der"), 2, now);
    assert(tls_ocsp_discard(handle) == 1);
    rejected(site_store, 0, PATH("unknown.der"), now);
    int64_t oversized_len = 65537;
    unsigned char *oversized = calloc(1, (size_t)oversized_len);
    assert(oversized && tls_ocsp_verify(tls_ocsp_store_member(site_store, 0),
                            (tls_bytes){ oversized, oversized_len }, now) == 0);
    free(oversized);
    tls_ocsp_store_free(site_store);
    tls_ocsp_store_free(sibling_store);
    tls_ocsp_store_free(unknown_store);
    X509_free(issuer);
    X509_free(site);
    X509_free(sibling);
    X509_free(unknown);
    X509_free(responder);
    EVP_PKEY_free(responder_key);
    puts("provider verification: matching GOOD accepted; sibling declined; time, DER, nextUpdate "
         "and size bounds enforced; signed revoked/unknown authenticated");
    return 0;
}
