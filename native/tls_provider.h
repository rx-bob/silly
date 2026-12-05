#ifndef SILLY_TLS_PROVIDER_H
#define SILLY_TLS_PROVIDER_H
#include <stdint.h>
/* All functions are owner-confined. Session borrows fd; release never closes it.
 * Positive operation result means complete/count; -1 read, -2 write, -3 close,
 * -4 fatal. Protocol: 1 fallback, 2 negotiated HTTP/1.1. */
struct silly_tls_dispatch {
    int64_t (*create)(int64_t context, int32_t fd);
    void (*release)(int64_t session);
    int64_t (*handshake)(int64_t session);
    int64_t (*read)(int64_t session, uint8_t *bytes, int64_t len);
    int64_t (*write)(int64_t session, const uint8_t *bytes, int64_t len);
    int64_t (*pending)(int64_t session);
    int64_t (*protocol)(int64_t session);
    int64_t (*close)(int64_t session);
    int64_t (*context_retain)(int64_t context);
    void (*context_release)(int64_t context);
    int (*inventory_fits)(int64_t slots);
};

/* Canonical C boundary for the optional OpenSSL provider. Goose passes a slice
 * as a pointer/length pair and a startup diagnostic as a pair of integers. */
typedef struct {
    uint8_t *data;
    int64_t len;
} tls_bytes;

typedef struct tls_policy_error {
    int64_t field;
    int64_t index;
} tls_policy_error;

/* Policy fields: 0 none, 1 credential, 2 version, 3 ciphers, 4 groups,
 * 5 preference, 6 internal. Version codes: 0 omitted, 1 TLS 1.2, 2 TLS 1.3.
 * `index` is the rejected list entry, or -1 when the field is not a list. */
int64_t silly_tls_context_create(tls_bytes chain, tls_bytes key);
int64_t silly_tls_context_create_policy(int64_t policy, tls_bytes chain, tls_bytes key,
    tls_policy_error *error);
int64_t silly_tls_policy_new(void);
void silly_tls_policy_free(int64_t policy);
void silly_tls_policy_versions(int64_t policy, int64_t minimum, int64_t maximum);
/* Owned copies of ordered, colon-separated exact names. A zero flag inherits the
 * provider defaults for that generation; a supplied list is copied, and a list
 * the builder cannot copy reports the ciphers field at create time. */
void silly_tls_policy_ciphers(int64_t policy, tls_bytes ciphers12, int64_t supplied12,
    tls_bytes ciphers13, int64_t supplied13);
/* One owned copy of an ordered, colon-separated exact group list. A zero flag
 * keeps the provider defaults; a supplied list is copied, and a list the builder
 * cannot copy reports the groups field at create time. */
void silly_tls_policy_groups(int64_t policy, tls_bytes groups, int64_t supplied);
/* Cipher selection preference: 0 leaves the provider's option word untouched,
 * 1 selects the client's order and 2 the server's order. Any other code reports
 * the preference field at create time with no list index. */
void silly_tls_policy_preference(int64_t policy, int64_t preference);
#endif
