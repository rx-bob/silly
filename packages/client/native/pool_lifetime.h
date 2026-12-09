#ifndef SILLY_POOL_LIFETIME_H
#define SILLY_POOL_LIFETIME_H

#include <stdint.h>
#include <limits.h>

enum { SILLY_IDLE_AVAILABLE = 0, SILLY_IDLE_ACTIVE = 1, SILLY_IDLE_IDLE = 2 };

typedef struct {
    int state;
    int64_t owner;
    int64_t member;
    uint64_t socket_generation;
    uint64_t ticket_generation;
    int64_t released_ms;
    int64_t expires_ms;
} SillyIdleRecord;

static inline void silly_idle_clear(SillyIdleRecord *record) {
    record->state = SILLY_IDLE_AVAILABLE;
    record->owner = -1;
    record->member = -1;
    record->socket_generation = 0;
    record->released_ms = -1;
    record->expires_ms = -1;
}

static inline int silly_idle_advance(SillyIdleRecord *record) {
    if (record->ticket_generation == UINT64_MAX) {
        return 0;
    }
    ++record->ticket_generation;
    return 1;
}

static inline int silly_idle_release(SillyIdleRecord *record, int64_t owner, int64_t member,
    uint64_t socket_generation, int64_t now_ms, int64_t ttl_ms) {
    if (!record || record->state != SILLY_IDLE_ACTIVE || owner < 0 || member < 0 ||
        !socket_generation || now_ms < 0 || ttl_ms < 0 || ttl_ms > INT_MAX ||
        record->owner != owner || record->member != member ||
        record->socket_generation != socket_generation || !silly_idle_advance(record)) {
        return 0;
    }
    if (!ttl_ms || now_ms > INT64_MAX - ttl_ms) {
        silly_idle_clear(record);
        return 1;
    }
    record->state = SILLY_IDLE_IDLE;
    record->released_ms = now_ms;
    record->expires_ms = now_ms + ttl_ms;
    return 1;
}

static inline int silly_idle_acquire(SillyIdleRecord *record, int64_t owner, int64_t member,
    uint64_t socket_generation, uint64_t ticket_generation, int64_t now_ms,
    int64_t caller_ttl_ms) {
    if (!record || record->state != SILLY_IDLE_IDLE || owner < 0 || member < 0 ||
        !socket_generation || now_ms < 0 || caller_ttl_ms <= 0 || caller_ttl_ms > INT_MAX ||
        record->owner != owner || record->member != member ||
        record->socket_generation != socket_generation ||
        record->ticket_generation != ticket_generation || now_ms < record->released_ms ||
        now_ms >= record->expires_ms ||
        now_ms - record->released_ms >= caller_ttl_ms || !silly_idle_advance(record)) {
        return 0;
    }
    record->state = SILLY_IDLE_ACTIVE;
    record->released_ms = -1;
    record->expires_ms = -1;
    return 1;
}

static inline int silly_idle_expired(const SillyIdleRecord *record, int64_t now_ms) {
    return record && record->state == SILLY_IDLE_IDLE && record->expires_ms >= 0 &&
           now_ms >= record->expires_ms;
}

static inline int silly_idle_close(SillyIdleRecord *record, uint64_t ticket_generation) {
    if (!record || record->state != SILLY_IDLE_IDLE ||
        record->ticket_generation != ticket_generation || !silly_idle_advance(record)) {
        return 0;
    }
    silly_idle_clear(record);
    return 1;
}

static inline int silly_idle_recycle(SillyIdleRecord *record, int64_t owner, int64_t member,
    uint64_t socket_generation) {
    if (!record || record->state != SILLY_IDLE_AVAILABLE || owner < 0 || member < 0 ||
        !socket_generation || !silly_idle_advance(record)) {
        return 0;
    }
    record->state = SILLY_IDLE_ACTIVE;
    record->owner = owner;
    record->member = member;
    record->socket_generation = socket_generation;
    record->released_ms = -1;
    record->expires_ms = -1;
    return 1;
}

static inline int silly_idle_cleanup(SillyIdleRecord *record, uint64_t ticket_generation) {
    if (!record || record->state == SILLY_IDLE_AVAILABLE ||
        record->ticket_generation != ticket_generation ||
        !silly_idle_advance(record)) {
        return 0;
    }
    silly_idle_clear(record);
    return 1;
}

#endif
