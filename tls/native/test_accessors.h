#ifndef SILLY_TLS_TEST_ACCESSORS_H
#define SILLY_TLS_TEST_ACCESSORS_H
#include <stdint.h>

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

#endif
