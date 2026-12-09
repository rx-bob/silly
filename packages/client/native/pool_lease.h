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

static inline int silly_pool_reserve(
    SillyPoolLease *slot, int64_t *leases, int64_t count, int64_t member, int fresh) {
    if (count < 1 || count > 64 || member < 0 || member >= count || slot->member >= 0 ||
        slot->grants || slot->terminal) {
        return 0;
    }
    uint64_t bit = ((uint64_t)1) << (uint64_t)member;
    if (slot->tried & bit) {
        return 0;
    }
    slot->member = member;
    leases[member]++;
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

static inline int silly_pool_finish(
    SillyPoolLease *slot, int64_t *leases, int64_t count, int64_t event) {
    if (event < 0 || event > 4 || slot->terminal || (slot->member < 0 && event == 0)) {
        return 0;
    }
    if (slot->member >= 0) {
        if (slot->member >= count || leases[slot->member] <= 0) {
            return 0;
        }
        leases[slot->member]--;
        slot->member = -1;
    }
    slot->terminal = event == 0 && slot->grants ? 2 : event;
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
