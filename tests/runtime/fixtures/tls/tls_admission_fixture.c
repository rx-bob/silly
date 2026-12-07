#include "../../../../native/tls_provider.h"
#include <stdint.h>
static int created, released, retained, contexts_released;

enum { FAILING_TLS_CONTEXT = 2 };

static int64_t create(int64_t c, int32_t fd) {
    (void)fd;
    if (c == FAILING_TLS_CONTEXT) {
        return 0;
    }
    ++created;
    return created;
}

static void release(int64_t s) {
    (void)s;
    ++released;
}

static int64_t retain(int64_t c) {
    ++retained;
    return c;
}

static void context_release(int64_t c) {
    (void)c;
    ++contexts_released;
}

int64_t tls_admission_provider(void) {
    static const struct silly_tls_dispatch d = { .create = create,
        .release = release,
        .context_retain = retain,
        .context_release = context_release };
    return (int64_t)(intptr_t)&d;
}

int64_t tls_admission_created(void) {
    return created;
}

int64_t tls_admission_released(void) {
    return released;
}

int64_t tls_admission_retained(void) {
    return retained;
}

int64_t tls_admission_contexts_released(void) {
    return contexts_released;
}
