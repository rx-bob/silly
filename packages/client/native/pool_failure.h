#ifndef SILLY_CLIENT_POOL_FAILURE_H
#define SILLY_CLIENT_POOL_FAILURE_H

#include <curl/curl.h>

enum silly_pool_failure_kind {
    SILLY_POOL_TERMINAL,
    SILLY_POOL_FRESH_FAILURE,
    SILLY_POOL_IDLE_MISS
};

typedef struct {
    int reuse_only;
    int reuse_failed;
    int capacity_blocked;
} SillyPoolAttempt;

static inline enum silly_pool_failure_kind silly_pool_failure_kind(
    CURLcode code, SillyPoolAttempt attempt) {
    if (attempt.capacity_blocked) {
        return SILLY_POOL_TERMINAL;
    }
    if (code == CURLE_COULDNT_RESOLVE_HOST || code == CURLE_COULDNT_CONNECT) {
        if (attempt.reuse_only) {
            return SILLY_POOL_IDLE_MISS;
        }
        return SILLY_POOL_FRESH_FAILURE;
    }
    if (attempt.reuse_only && attempt.reuse_failed && code == CURLE_ABORTED_BY_CALLBACK) {
        return SILLY_POOL_IDLE_MISS;
    }
    return SILLY_POOL_TERMINAL;
}

#endif
