#ifdef __linux__
#define _GNU_SOURCE
#endif
#include "ocsp_internal.h"
#include <openssl/err.h>

#include <openssl/ocsp.h>
#include <openssl/x509v3.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int asn1_epoch(const ASN1_TIME *value, int64_t *out) {
    struct tm tm_value;
    if (!value || !out || ASN1_TIME_to_tm(value, &tm_value) != 1) {
        return 0;
    }
    time_t epoch = timegm(&tm_value);
    if (epoch < 0 || (int64_t)epoch != epoch) {
        return 0;
    }
    *out = (int64_t)epoch;
    return 1;
}

static int verify_signer(tls_ocsp_member *member, OCSP_BASICRESP *basic) {
    X509_STORE *store = X509_STORE_new();
    STACK_OF(X509) *certs = sk_X509_new_null();
    int ok = store && certs && X509_STORE_add_cert(store, member->issuer) == 1 &&
             X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN) == 1 &&
             sk_X509_push(certs, member->issuer) &&
             OCSP_basic_verify(basic, certs, store, OCSP_TRUSTOTHER) == 1;
    X509_STORE_free(store);
    sk_X509_free(certs);
    return ok;
}

static OCSP_SINGLERESP *matching_response(tls_ocsp_member *member, OCSP_BASICRESP *basic) {
    const EVP_MD *digests[] = { EVP_sha1(), EVP_sha256() };
    OCSP_CERTID *ids[2] = { NULL, NULL };
    int matches = 0;
    OCSP_SINGLERESP *applicable = NULL;
    for (size_t i = 0; i < sizeof(digests) / sizeof(digests[0]); ++i) {
        ids[i] = OCSP_cert_to_id(digests[i], member->leaf, member->issuer);
    }
    int count = OCSP_resp_count(basic);
    for (int i = 0; i < count; ++i) {
        OCSP_SINGLERESP *single = OCSP_resp_get0(basic, i);
        const OCSP_CERTID *single_id = NULL;
        if (single) {
            single_id = OCSP_SINGLERESP_get0_id(single);
        }
        for (size_t j = 0; single_id && j < sizeof(ids) / sizeof(ids[0]); ++j) {
            if (ids[j] && OCSP_id_cmp(single_id, ids[j]) == 0) {
                matches++;
                applicable = single;
                break;
            }
        }
    }
    OCSP_CERTID_free(ids[0]);
    OCSP_CERTID_free(ids[1]);
    if (matches != 1) {
        return NULL;
    }
    return applicable;
}

static int valid_status(int status) {
    return status == V_OCSP_CERTSTATUS_GOOD || status == V_OCSP_CERTSTATUS_REVOKED ||
           status == V_OCSP_CERTSTATUS_UNKNOWN;
}

static int read_observation(tls_ocsp_member *member, OCSP_SINGLERESP *applicable, int64_t now,
    ocsp_observation *observation) {
    ASN1_GENERALIZEDTIME *rev = NULL;
    ASN1_GENERALIZEDTIME *this_update = NULL;
    ASN1_GENERALIZEDTIME *next_update = NULL;
    int status = OCSP_single_get0_status(applicable, NULL, &rev, &this_update, &next_update);
    int64_t this_time = -1;
    int64_t next_time = -1;
    int64_t cert_expiry = -1;
    if (!valid_status(status) || !next_update ||
        !asn1_epoch((ASN1_TIME *)this_update, &this_time) ||
        !asn1_epoch((ASN1_TIME *)next_update, &next_time) || this_time > now || next_time <= now ||
        next_time <= this_time || !asn1_epoch(X509_get0_notAfter(member->leaf), &cert_expiry)) {
        return 0;
    }
    memset(observation, 0, sizeof(*observation));
    observation->authenticated = 1;
    observation->status = 2;
    if (status == V_OCSP_CERTSTATUS_GOOD) {
        observation->status = 0;
    } else if (status == V_OCSP_CERTSTATUS_REVOKED) {
        observation->status = 1;
    }
    observation->this_update = this_time;
    observation->next_update = next_time;
    observation->certificate_expiry = cert_expiry;
    memcpy(&observation->identity, member->identity, sizeof(observation->identity));
    if (observation->identity == 0) {
        observation->identity = 1;
    }
    return 1;
}

static int check_response(
    tls_ocsp_member *member, tls_bytes der, int64_t now, ocsp_observation *observation) {
    if (!member || !der.data || der.len <= 0 || der.len > OCSP_DER_MAX || now < 0 || !observation) {
        return 0;
    }
    const unsigned char *cursor = der.data;
    OCSP_RESPONSE *response = d2i_OCSP_RESPONSE(NULL, &cursor, (long)der.len);
    if (!response || cursor != der.data + der.len ||
        OCSP_response_status(response) != OCSP_RESPONSE_STATUS_SUCCESSFUL) {
        OCSP_RESPONSE_free(response);
        ERR_clear_error();
        return 0;
    }
    OCSP_BASICRESP *basic = OCSP_response_get1_basic(response);
    OCSP_RESPONSE_free(response);
    int ok = 0;
    if (basic && verify_signer(member, basic)) {
        OCSP_SINGLERESP *applicable = matching_response(member, basic);
        if (applicable) {
            ok = read_observation(member, applicable, now, observation);
        }
    }
    OCSP_BASICRESP_free(basic);
    ERR_clear_error();
    return ok;
}

int64_t tls_ocsp_verify(int64_t handle, tls_bytes der, int64_t now) {
    tls_ocsp_member *member = (tls_ocsp_member *)(intptr_t)handle;
    if (!member || !der.data || der.len <= 0 || der.len > OCSP_DER_MAX ||
        (size_t)der.len > SIZE_MAX - sizeof(tls_ocsp_verified)) {
        return 0;
    }
    tls_ocsp_verified *verified = malloc(sizeof(*verified) + (size_t)der.len);
    if (!verified) {
        return 0;
    }
    memset(verified, 0, sizeof(*verified));
    if (!check_response(member, der, now, &verified->observation)) {
        free(verified);
        return 0;
    }
    verified->magic = OCSP_VERIFIED_MAGIC;
    verified->owner = member;
    verified->der_length = (size_t)der.len;
    memcpy(verified->der, der.data, (size_t)der.len);
    return (int64_t)(intptr_t)verified;
}

int64_t tls_ocsp_verified_observation(int64_t handle, void *output) {
    tls_ocsp_verified *verified = (tls_ocsp_verified *)(intptr_t)handle;
    if (!verified || verified->magic != OCSP_VERIFIED_MAGIC || !output) {
        return 0;
    }
    memcpy(output, &verified->observation, sizeof(verified->observation));
    return 1;
}

int64_t silly_tls_ocsp_member_chain(int64_t member, tls_bytes output) {
    return tls_ocsp_member_chain(member, output);
}

int64_t silly_tls_ocsp_member_uri(int64_t member, tls_bytes output) {
    return tls_ocsp_member_uri(member, output);
}

int64_t silly_tls_ocsp_member_slot(int64_t member) {
    return tls_ocsp_member_slot(member);
}

int64_t silly_tls_ocsp_verify(int64_t member, tls_bytes der, int64_t now) {
    return tls_ocsp_verify(member, der, now);
}

int64_t silly_tls_ocsp_verified_observation(int64_t verified, void *output) {
    return tls_ocsp_verified_observation(verified, output);
}

int64_t silly_tls_ocsp_now(void) {
    time_t now = time(NULL);
    return now < 0 ? -1 : (int64_t)now;
}
