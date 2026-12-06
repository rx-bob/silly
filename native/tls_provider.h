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
 * 5 preference, 6 internal, 10 unsupported capability (RFC 7250 RPK).
 * Version codes: 0 omitted, 1 TLS 1.2, 2 TLS 1.3.
 * `index` is the rejected list entry, or -1 when the field is not a list. */
int64_t silly_tls_context_create(tls_bytes chain, tls_bytes key);
int64_t silly_tls_context_create_policy(int64_t policy, tls_bytes chain, tls_bytes key,
    tls_policy_error *error);
/* RFC 7250 key-only credential. Unsupported providers return field 10. */
int64_t silly_tls_context_create_rpk(int64_t policy, tls_bytes key, tls_policy_error *error);
int64_t silly_tls_rpk_supported(void);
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

/* Listener certificate map. One map owns every prepared context of a listener's
 * certificate collection and the immutable name table a handshake callback reads.
 * Field codes reuse the policy codes for a credential that failed preparation and
 * add 7 (unusable name), 8 (duplicate normalized name, `detail` is the earlier
 * binding) and 9 (a count or index outside the map's bounds). `index` is the
 * zero-based certificate or alias the diagnostic identifies, or -1. An
 * explicitly requested RPK mode on an unsupported provider reports code 10. */
#define SILLY_TLS_FIELD_NAME 7
#define SILLY_TLS_FIELD_DUPLICATE 8
#define SILLY_TLS_FIELD_LIMIT 9
#define SILLY_TLS_FIELD_UNSUPPORTED 10
#define SILLY_TLS_CERTIFICATES_MAX 8
#define SILLY_TLS_BINDINGS_MAX 16
#define SILLY_TLS_CREDENTIAL_MEMBERS_MAX 2

typedef struct tls_map_error {
    int64_t field;
    int64_t index;
    int64_t detail;
} tls_map_error;

/* Normalize one exact DNS name into caller storage: ASCII case is folded and one
 * terminal dot is stripped. Returns the length, or -1 for a name that cannot be
 * an SNI key (empty, longer than 253 bytes, a NUL or non-ASCII byte, an empty or
 * oversized label, a label edge hyphen or an all-numeric final label). */
int64_t silly_tls_normalize_name(tls_bytes input, tls_bytes output);
/* A new map holds one reference for the caller. bind and add are refused once
 * sealed or when a binding names a certificate that was not added yet; bind may
 * be called before add, add must be called once per certificate in index order. */
int64_t silly_tls_map_new(void);
int64_t silly_tls_map_bind(int64_t map, int64_t certificate, tls_bytes name, tls_map_error *error);
int64_t silly_tls_map_add(int64_t map, int64_t policy, tls_bytes chain, tls_bytes key,
    tls_map_error *error);
/* Add the primary member of a dual RSA/EC identity set. This form validates
 * the leaf signing family; seal requires its alternate member at index 1. */
int64_t silly_tls_map_add_member(int64_t map, int64_t policy, tls_bytes chain,
    tls_bytes key, tls_map_error *error);
/* Add the one permitted alternate X.509 pair to an already prepared set.
 * `certificate` is the set index; error.detail identifies the rejected member
 * position (1 for alternate, 2 when caller exceeds the fixed bound). Any failed
 * alternate attempt poisons that set: seal refuses the map, so retry on a new
 * map after correcting the credential. */
int64_t silly_tls_map_add_alternate(int64_t map, int64_t policy, int64_t certificate,
    tls_bytes chain, tls_bytes key, tls_map_error *error);
int64_t silly_tls_map_add_rpk(int64_t map, int64_t policy, tls_bytes key,
    tls_map_error *error);
/* Publishes: every certificate must have a context and at least one binding.
 * The default index is -1 or a certificate index; it becomes the published
 * context when supplied, otherwise the first certificate does. The published
 * context takes one reference to the map, which the callback data must outlive.
 * Every set started with silly_tls_map_add_member must have its alternate
 * member before seal; an incomplete set fails with its set index and detail 1. */
int64_t silly_tls_map_seal(int64_t map, int64_t default_certificate, tls_map_error *error);
/* Releases one reference. The map frees every context it owns when the last
 * reference drops; a sealed map's remaining reference belongs to the published
 * context and is released by silly_tls_context_free. */
void silly_tls_map_free(int64_t map);
/* Read-only inspection for fixtures and the next story's callback. */
int64_t silly_tls_map_certificate_count(int64_t context);
int64_t silly_tls_map_binding_count(int64_t context);
int64_t silly_tls_map_default(int64_t context);
/* The certificate index an SNI name selects, the default index for an unknown
 * name, or -1 when the map has no default. -2 when the handle carries no map. */
int64_t silly_tls_map_lookup(int64_t context, tls_bytes name);
#endif
