#ifndef SILLY_TLS_PROVIDER_REPORT_H
#define SILLY_TLS_PROVIDER_REPORT_H

#include "../../../native/tls_provider.h"

int64_t silly_tls_linked_version(tls_bytes output);
int64_t silly_tls_key_exchanges(tls_bytes output);
int32_t silly_tls_key_exchanges_scope(void);

#endif
