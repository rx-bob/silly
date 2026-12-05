#ifndef SILLY_TLS_TEST_ACCESSORS_H
#define SILLY_TLS_TEST_ACCESSORS_H
#include <stdint.h>
#include "../../native/tls_provider.h"

/* Read-only inspection for fixtures and the Saul replay. These symbols live in
 * test_accessors.c, which is linked only by test builds, never by the shipped
 * tls package. Version answers use the policy code space: 0 omitted, 1 TLS 1.2,
 * 2 TLS 1.3. Name accessors answer NULL when the capability is absent. */
int64_t silly_tls_context_min_version(int64_t context);
int64_t silly_tls_context_max_version(int64_t context);
int64_t silly_tls_provider_max_version(void);
const char *silly_tls_session_version_name(int64_t session);
const char *silly_tls_session_cipher_name(int64_t session);
const char *silly_tls_session_group_name(int64_t session);
/* Whether the linked library configures this exact cipher name for a
 * generation (1 TLS 1.2, 2 TLS 1.3). Fixtures use it before asserting an
 * optional provider-specific suite. */
int64_t silly_tls_suite_supported(const char *name, int64_t generation);
int64_t silly_tls_suite_supported_slice(tls_bytes name, int64_t generation);

/* Whether the linked library implements this exact group name. The fixture and
 * the replay probe an optional hybrid group before asserting it. */
int64_t silly_tls_group_supported(tls_bytes name);
/* The exact suites a prepared context holds for one generation. The count is
 * generation-filtered; the match predicate answers 1 only when the applied
 * suites, in the context's own order, are exactly the requested colon-separated
 * list. The replay compares both with the requested list. */
int64_t silly_tls_context_cipher_count(int64_t context, int64_t generation);
int64_t silly_tls_context_ciphers_match(int64_t context, int64_t generation,
    tls_bytes requested);

#endif
