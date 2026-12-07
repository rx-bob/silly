#include "../../../../native/tls_provider.h"
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

typedef struct {
    int64_t result;
    uintptr_t address;
    uint8_t bytes[64];
    int64_t length;
    int64_t calls;
    int64_t reads;
} TlsRetryState;

static TlsRetryState *fixture_state(int64_t session) {
    return (TlsRetryState *)(intptr_t)session;
}

static int64_t write_scripted(int64_t session, const uint8_t *p, int64_t n) {
    TlsRetryState *state = fixture_state(session);
    if (!state || n < 0 || n > (int64_t)sizeof(state->bytes)) {
        return -4;
    }
    state->address = (uintptr_t)p;
    memcpy(state->bytes, p, (size_t)n);
    state->length = n;
    ++state->calls;
    return state->result;
}

static int64_t read_scripted(int64_t session, uint8_t *p, int64_t n) {
    TlsRetryState *state = fixture_state(session);
    (void)p;
    (void)n;
    if (!state) {
        return -4;
    }
    ++state->reads;
    return state->result;
}

int64_t tls_retry_fixture_create(void) {
    return (int64_t)(intptr_t)calloc(1, sizeof(TlsRetryState));
}

void tls_retry_fixture_free(int64_t session) {
    free(fixture_state(session));
}

int64_t tls_retry_fixture_reads(int64_t session) {
    TlsRetryState *state = fixture_state(session);
    if (!state) {
        return -1;
    }
    return state->reads;
}

static void release_scripted(int64_t session) {
    (void)session;
}

int64_t tls_retry_fixture_provider(void) {
    static const struct silly_tls_dispatch table = {
        .release = release_scripted, .read = read_scripted, .write = write_scripted
    };
    return (int64_t)(intptr_t)&table;
}

void tls_retry_fixture_result(int64_t session, int64_t result) {
    TlsRetryState *state = fixture_state(session);
    if (state) {
        state->result = result;
    }
}

int64_t tls_retry_fixture_length(int64_t session) {
    TlsRetryState *state = fixture_state(session);
    if (!state) {
        return -1;
    }
    return state->length;
}

int64_t tls_retry_fixture_byte(int64_t session, int64_t i) {
    TlsRetryState *state = fixture_state(session);
    if (state && i >= 0 && i < state->length) {
        return state->bytes[i];
    }
    return -1;
}

int64_t tls_retry_fixture_calls(int64_t session) {
    TlsRetryState *state = fixture_state(session);
    if (!state) {
        return -1;
    }
    return state->calls;
}

int64_t tls_retry_fixture_address(int64_t session) {
    TlsRetryState *state = fixture_state(session);
    if (!state) {
        return -1;
    }
    return (int64_t)state->address;
}

int64_t tls_retry_fixture_trace(void) {
    const char *s = getenv("TLS_RETRY_TRACE");
    if (!s || !*s) {
        return -1;
    }
    char *end;
    long value = strtol(s, &end, 10);
    if (*end || value < 0 || value >= 24) {
        return -2;
    }
    return value;
}
