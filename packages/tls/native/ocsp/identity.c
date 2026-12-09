#include "ocsp_internal.h"
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <stdlib.h>
#include <string.h>

static int identity_digest(X509 *leaf, X509 *issuer, unsigned char out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int length = 0;
    int ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
             X509_digest(leaf, EVP_sha256(), out, &length) == 1 && length == 32 &&
             EVP_DigestUpdate(ctx, out, length) == 1 &&
             X509_digest(issuer, EVP_sha256(), out, &length) == 1 && length == 32 &&
             EVP_DigestUpdate(ctx, out, length) == 1 &&
             EVP_DigestFinal_ex(ctx, out, &length) == 1 && length == 32;
    EVP_MD_CTX_free(ctx);
    return ok;
}

static int issuer_valid(X509 *leaf, X509 *issuer) {
    EVP_PKEY *key = issuer ? X509_get_pubkey(issuer) : NULL;
    int ok = leaf && issuer && key && X509_check_issued(issuer, leaf) == X509_V_OK &&
             X509_verify(leaf, key) == 1 && X509_check_ca(issuer) > 0;
    EVP_PKEY_free(key);
    return ok;
}

static char *responder_uri(X509 *leaf, int64_t *length) {
    AUTHORITY_INFO_ACCESS *aia = X509_get_ext_d2i(leaf, NID_info_access, NULL, NULL);
    char *result = NULL;
    *length = 0;
    for (int i = 0; aia && i < sk_ACCESS_DESCRIPTION_num(aia); ++i) {
        ACCESS_DESCRIPTION *description = sk_ACCESS_DESCRIPTION_value(aia, i);
        if (OBJ_obj2nid(description->method) != NID_ad_OCSP || !description->location ||
            description->location->type != GEN_URI) {
            continue;
        }
        ASN1_IA5STRING *uri = description->location->d.uniformResourceIdentifier;
        int n = ASN1_STRING_length(uri);
        const unsigned char *bytes = ASN1_STRING_get0_data(uri);
        if (n <= 0 || n > 2048 || memchr(bytes, 0, (size_t)n)) {
            continue;
        }
        result = malloc((size_t)n + 1);
        if (!result) {
            break;
        }
        memcpy(result, bytes, (size_t)n);
        result[n] = 0;
        *length = n;
        break;
    }
    AUTHORITY_INFO_ACCESS_free(aia);
    return result;
}

static tls_ocsp_member *member_from_certs(X509 *leaf, X509 *issuer, char *uri, int64_t uri_length) {
    tls_ocsp_member *member = calloc(1, sizeof(*member));
    if (!member) {
        free(uri);
        return NULL;
    }
    member->uri = uri;
    member->uri_length = uri_length;
    if (pthread_mutex_init(&member->lock, NULL) != 0) {
        free(member->uri);
        free(member);
        return NULL;
    }
    if (!X509_up_ref(leaf)) {
        goto fail;
    }
    member->leaf = leaf;
    if (!X509_up_ref(issuer)) {
        goto fail;
    }
    member->issuer = issuer;
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio || PEM_write_bio_X509(bio, leaf) != 1 || PEM_write_bio_X509(bio, issuer) != 1) {
        BIO_free(bio);
        goto fail;
    }
    char *data = NULL;
    long length = BIO_get_mem_data(bio, &data);
    if (length <= 0 || length > OCSP_CHAIN_MAX) {
        BIO_free(bio);
        goto fail;
    }
    member->chain = malloc((size_t)length);
    if (!member->chain) {
        BIO_free(bio);
        goto fail;
    }
    memcpy(member->chain, data, (size_t)length);
    member->chain_length = length;
    BIO_free(bio);
    if (!identity_digest(leaf, issuer, member->identity)) {
        goto fail;
    }
    return member;
fail:
    X509_free(member->leaf);
    X509_free(member->issuer);
    free(member->uri);
    free(member->chain);
    pthread_mutex_destroy(&member->lock);
    free(member);
    return NULL;
}

static void member_free(tls_ocsp_member *member) {
    if (!member) {
        return;
    }
    X509_free(member->leaf);
    X509_free(member->issuer);
    free(member->uri);
    free(member->chain);
    free(member->der);
    pthread_mutex_destroy(&member->lock);
    free(member);
}

tls_ocsp_store *tls_ocsp_store_new(void) {
    return calloc(1, sizeof(tls_ocsp_store));
}

int64_t tls_ocsp_store_add_cert(
    tls_ocsp_store *store, X509 *leaf, X509 *issuer, int custom, int64_t slot) {
    if (!store || store->count >= OCSP_MEMBERS_MAX) {
        return -1;
    }
    if (!leaf || !issuer || !issuer_valid(leaf, issuer)) {
        return 0;
    }
    int64_t uri_length = 0;
    char *uri = responder_uri(leaf, &uri_length);
    if (!custom && !uri) {
        return 0;
    }
    tls_ocsp_member *member = member_from_certs(leaf, issuer, uri, uri_length);
    if (!member) {
        return -1;
    }
    member->slot = slot;
    store->members[store->count++] = member;
    return 1;
}

int64_t tls_ocsp_store_prepare(
    tls_ocsp_store **out, SSL_CTX **contexts, int64_t count, int custom) {
    if (!out || !contexts || count <= 0 || count > SILLY_TLS_CERTIFICATES_MAX) {
        return -1;
    }
    tls_ocsp_store *store = tls_ocsp_store_new();
    if (!store) {
        return -1;
    }
    int enabled[SILLY_TLS_CERTIFICATES_MAX] = { 0 };
    for (int64_t i = 0; i < count; ++i) {
        SSL_CTX *ctx = contexts[i];
        X509 *leaf = SSL_CTX_get0_certificate(ctx);
        STACK_OF(X509) *chain = NULL;
        if (!leaf || SSL_CTX_get0_chain_certs(ctx, (void *)&chain) != 1 || !chain ||
            sk_X509_num(chain) < 1) {
            continue;
        }
        int64_t added = tls_ocsp_store_add_cert(store, leaf, sk_X509_value(chain, 0), custom, i);
        if (added < 0) {
            tls_ocsp_store_free(store);
            return -1;
        }
        enabled[i] = added > 0;
    }
    if (store->count == 0) {
        tls_ocsp_store_free(store);
        *out = NULL;
        return 0;
    }
    for (int64_t i = 0; i < count; ++i) {
        if (enabled[i]) {
            SSL_CTX_set_tlsext_status_cb(contexts[i], tls_ocsp_status_callback);
            SSL_CTX_set_tlsext_status_arg(contexts[i], store);
        }
    }
    *out = store;
    return store->count;
}

void tls_ocsp_store_free(tls_ocsp_store *store) {
    if (!store) {
        return;
    }
    for (int64_t i = 0; i < store->count; ++i) {
        member_free(store->members[i]);
    }
    free(store);
}

int64_t tls_ocsp_member_slot(int64_t handle) {
    tls_ocsp_member *member = (tls_ocsp_member *)(intptr_t)handle;
    return member ? member->slot : -1;
}

int64_t tls_ocsp_store_count(const tls_ocsp_store *store) {
    return store ? store->count : 0;
}

int64_t tls_ocsp_store_member(tls_ocsp_store *store, int64_t i) {
    return store && i >= 0 && i < store->count ? (int64_t)(intptr_t)store->members[i] : 0;
}

int64_t tls_ocsp_member_chain(int64_t handle, tls_bytes output) {
    tls_ocsp_member *m = (tls_ocsp_member *)(intptr_t)handle;
    if (!m || output.len < m->chain_length || !output.data) {
        return m ? m->chain_length : -1;
    }
    memcpy(output.data, m->chain, (size_t)m->chain_length);
    return m->chain_length;
}

int64_t tls_ocsp_member_uri(int64_t handle, tls_bytes output) {
    tls_ocsp_member *m = (tls_ocsp_member *)(intptr_t)handle;
    if (!m) {
        return -1;
    }
    if (!m->uri) {
        return 0;
    }
    if (output.len < m->uri_length || !output.data) {
        return m->uri_length;
    }
    memcpy(output.data, m->uri, (size_t)m->uri_length);
    return m->uri_length;
}
