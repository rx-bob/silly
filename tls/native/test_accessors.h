#ifndef SILLY_TLS_TEST_ACCESSORS_H
#define SILLY_TLS_TEST_ACCESSORS_H
#include <stdint.h>
#include "../../native/tls_provider.h"


int64_t silly_tls_context_min_version(int64_t context);
int64_t silly_tls_context_max_version(int64_t context);
int64_t silly_tls_provider_max_version(void);
const char *silly_tls_session_version_name(int64_t session);
const char *silly_tls_session_cipher_name(int64_t session);
const char *silly_tls_session_group_name(int64_t session);

const char *silly_tls_session_server_name(int64_t session);

int64_t silly_tls_suite_supported(const char *name, int64_t generation);
int64_t silly_tls_suite_supported_slice(tls_bytes name, int64_t generation);


int64_t silly_tls_group_supported(tls_bytes name);

int64_t silly_tls_context_cipher_count(int64_t context, int64_t generation);
int64_t silly_tls_context_ciphers_match(int64_t context, int64_t generation,
    tls_bytes requested);


int64_t silly_tls_context_server_preference(int64_t context);
int64_t silly_tls_provider_server_preference(void);
int64_t silly_tls_context_options_without_preference(int64_t context);


int64_t silly_tls_provider_default_wide_first(void);

#endif
