#ifndef SILLY_CLIENT_POOL_LEASE_H
#define SILLY_CLIENT_POOL_LEASE_H

#include <stdint.h>

typedef struct {
    int64_t member;
    uint64_t tried;
    int64_t dials;
    int64_t grants;
    int64_t terminal;
} SillyPoolLease;

static inline void silly_pool_lease_init(SillyPoolLease *slot) {
    *slot = (SillyPoolLease){ .member = -1 };
}

typedef struct {
    int64_t *counts;
    int64_t count;
} SillyPoolMembers;

static inline int silly_pool_reserve(
    SillyPoolLease *slot, SillyPoolMembers members, int64_t member, int fresh) {
    if (members.count < 1 || members.count > 64 || member < 0 || member >= members.count ||
        slot->member >= 0 || slot->grants || slot->terminal) {
        return 0;
    }
    uint64_t bit = ((uint64_t)1) << (uint64_t)member;
    if (slot->tried & bit) {
        return 0;
    }
    slot->member = member;
    members.counts[member]++;
    if (fresh) {
        slot->tried |= bit;
        slot->dials++;
    }
    return 1;
}

static inline int silly_pool_grant(SillyPoolLease *slot) {
    if (slot->member < 0 || slot->grants || slot->terminal) {
        return 0;
    }
    slot->grants = 1;
    return 1;
}

static inline int silly_pool_finish(SillyPoolLease *slot, SillyPoolMembers members, int64_t event) {
    if (event < 0 || event > 4 || slot->terminal || (slot->member < 0 && event == 0)) {
        return 0;
    }
    if (slot->member >= 0) {
        if (slot->member >= members.count || members.counts[slot->member] <= 0) {
            return 0;
        }
        members.counts[slot->member]--;
        slot->member = -1;
    }
    slot->terminal = event;
    if (event == 0 && slot->grants) {
        slot->terminal = 2;
    }
    return 1;
}

static inline int silly_pool_recycle(SillyPoolLease *slot) {
    if (!slot->terminal) {
        return 0;
    }
    silly_pool_lease_init(slot);
    return 1;
}

#endif
