#include "../../native/tls_provider.h"
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
static int64_t result;
static uintptr_t address;
static uint8_t bytes[64];
static int64_t length, calls, reads;
static int64_t write_scripted(int64_t session, const uint8_t *p, int64_t n) {
    (void)session;
    if (n < 0 || n > (int64_t)sizeof(bytes)) return -4;
    address = (uintptr_t)p; memcpy(bytes, p, (size_t)n); length = n; ++calls; return result;
}
static int64_t read_scripted(int64_t session, uint8_t *p, int64_t n) { (void)session; (void)p; (void)n; ++reads; return result; }
int64_t tls_retry_fixture_reads(void) { return reads; }
static void release_scripted(int64_t session) { (void)session; }
int64_t tls_retry_fixture_provider(void) {
    static const struct silly_tls_dispatch table = { .release = release_scripted, .read = read_scripted, .write = write_scripted };
    return (int64_t)(intptr_t)&table;
}
void tls_retry_fixture_result(int64_t r) { result = r; }
int64_t tls_retry_fixture_length(void) { return length; }
int64_t tls_retry_fixture_byte(int64_t i) { return i >= 0 && i < length ? bytes[i] : -1; }
int64_t tls_retry_fixture_calls(void) { return calls; }
int64_t tls_retry_fixture_address(void) { return (int64_t)address; }
int64_t tls_retry_fixture_trace(void) {
    const char *s = getenv("TLS_RETRY_TRACE");
    if (!s || !*s) return -1;
    char *end; long value = strtol(s, &end, 10);
    return *end || value < 0 || value >= 24 ? -2 : value;
}
