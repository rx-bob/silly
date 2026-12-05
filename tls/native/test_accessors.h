#ifndef SILLY_TLS_TEST_ACCESSORS_H
#define SILLY_TLS_TEST_ACCESSORS_H
#include <stdint.h>
#include "../../native/tls_provider.h"

/* Read-only inspection for fixtures and the Saul replay. These symbols live in
 * test_accessors.c, which is linked only by test builds, never by the shipped
 * tls package. Version answers use the policy code space: 0 omitted, 1 TLS 1.2,
 * 2 TLS 1.3. Name accessors answer NULL when the capability is absent.
 *
 * Call an accessor that touches libcrypto only after the first production
 * context preparation: tls_budget_init installs the provider allocators there,
 * and an earlier libcrypto call makes that install fail, so every later prepare
 * reports an internal policy error. The replay probes the provider maximum
 * first, which establishes the context. */
int64_t silly_tls_context_min_version(int64_t context);
int64_t silly_tls_context_max_version(int64_t context);
int64_t silly_tls_provider_max_version(void);
const char *silly_tls_session_version_name(int64_t session);
const char *silly_tls_session_cipher_name(int64_t session);
const char *silly_tls_session_group_name(int64_t session);
/* The SNI host name a client offered on this session, or NULL when it sent
 * none. Read after the handshake; used to prove which certificate a name
 * selects against a real connection. */
const char *silly_tls_session_server_name(int64_t session);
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

/* Cipher selection preference, read back as the provider option bit: 1 when
 * SSL_OP_CIPHER_SERVER_PREFERENCE is set on the prepared context, 0 when it is
 * clear. The provider probe answers the same bit on a fresh server context, which
 * is the value an omitted preference must preserve; the option word lets the
 * replay prove that an explicit preference changes only that bit. */
int64_t silly_tls_context_server_preference(int64_t context);
int64_t silly_tls_provider_server_preference(void);
int64_t silly_tls_context_options_without_preference(int64_t context);

/* Whether the provider's own inherited order lists the 256-bit suite of a
 * modeled generation before its 128-bit sibling. It is read from the order of a
 * fresh default context's applied list, so the ordering model takes it as a
 * measured provider input instead of a constant; generations the provider does
 * not apply decide nothing. */
int64_t silly_tls_provider_default_wide_first(void);

#endif
