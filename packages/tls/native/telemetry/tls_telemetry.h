#ifndef SILLY_TLS_TELEMETRY_H
#define SILLY_TLS_TELEMETRY_H
#include "../../../../native/tls_provider.h"
#include <openssl/ssl.h>

int64_t silly_tls_fill_telemetry(SSL *ssl, struct silly_tls_telemetry *out);
#endif
