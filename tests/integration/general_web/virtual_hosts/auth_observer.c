#include "../../../../native/tls_provider.h"
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

static const struct silly_tls_dispatch *source;
static struct silly_tls_dispatch observed;

static int64_t observe_create(int64_t context, int32_t fd) {
    int64_t session = source->create(context, fd);
    fprintf(stderr, "AUTH_OBS create %lld %lld %lld\n", (long long)session,
        (long long)silly_tls_session_client_policy(session),
        (long long)silly_tls_session_selected_client_policy(session));
    fflush(stderr);
    return session;
}

static int64_t observe_handshake(int64_t session) {
    int64_t result = source->handshake(session);
    if (result == -1 || result == -2) {
        return result;
    }
    int api = 0;
    int admin = 0;
    if (result > 0 && source->scope_guard) {
        api = source->scope_guard(session, 1, (const uint8_t *)"api", 3) != 0;
        admin = source->scope_guard(session, 1, (const uint8_t *)"admin", 5) != 0;
    }
    fprintf(stderr, "AUTH_OBS handshake %lld %lld %lld %lld %d %d\n", (long long)session,
        (long long)result, (long long)silly_tls_session_client_policy(session),
        (long long)silly_tls_session_selected_client_policy(session), api, admin);
    fflush(stderr);
    return result;
}

static int64_t observe_scope(int64_t session, int64_t listener, const uint8_t *scope, int64_t len) {
    int64_t result = source->scope_guard(session, listener, scope, len);
    assert(len >= 0 && len <= INT_MAX);
    if (!scope) {
        assert(len == 0);
        scope = (const uint8_t *)"";
    }
    fprintf(stderr, "AUTH_OBS scope %lld %lld %.*s %lld\n", (long long)session, (long long)listener,
        (int)len, scope, (long long)result);
    fflush(stderr);
    return result;
}

int64_t auth_observed_provider(int64_t provider) {
    if (!getenv("SILLY_TEST_AUTH_OBSERVE")) {
        return provider;
    }
    assert(provider != 0 && source == NULL);
    source = (const struct silly_tls_dispatch *)(intptr_t)provider;
    assert(source->create && source->handshake && source->scope_guard);
    observed = *source;
    observed.create = observe_create;
    observed.handshake = observe_handshake;
    observed.scope_guard = observe_scope;
    return (int64_t)(intptr_t)&observed;
}
