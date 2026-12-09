#include "../../../../packages/client/native/pool_failure.h"
#include "../../../../packages/client/native/pool_lease.h"

typedef struct {
    int64_t *data;
    int64_t len;
} LeaseFields;

static SillyPoolLease decode_slot(const int64_t *fields) {
    return (SillyPoolLease){ .member = fields[0] - 1,
        .tried = (uint64_t)fields[1],
        .dials = fields[2],
        .grants = fields[3],
        .terminal = fields[4] };
}

static void encode_slot(int64_t *fields, SillyPoolLease slot) {
    fields[0] = slot.member + 1;
    fields[1] = (int64_t)slot.tried;
    fields[2] = slot.dials;
    fields[3] = slot.grants;
    fields[4] = slot.terminal;
}

int64_t silly_pool_replay_action(
    LeaseFields fields, int64_t index, int64_t action, int64_t member, int64_t argument) {
    if (fields.len != 14 || index < 0 || index > 1) {
        return -1;
    }
    int64_t *counts = fields.data;
    int64_t *encoded = fields.data + 3 + index * 5;
    SillyPoolLease slot = decode_slot(encoded);
    int accepted = 0;
    switch (action) {
    case 0:
        accepted = silly_pool_reserve(
            &slot, (SillyPoolMembers){ .counts = counts, .count = 3 }, member - 1, argument != 0);
        break;
    case 1:
        accepted = silly_pool_grant(&slot);
        break;
    case 2:
        accepted =
            silly_pool_finish(&slot, (SillyPoolMembers){ .counts = counts, .count = 3 }, argument);
        break;
    case 3:
        accepted = silly_pool_recycle(&slot);
        break;
    default:
        return -1;
    }
    encode_slot(encoded, slot);
    fields.data[13] = accepted;
    return 0;
}

int64_t silly_pool_replay_idle(uint64_t mask, int64_t member, int64_t count) {
    SillyPoolLease slot;
    silly_pool_lease_init(&slot);
    slot.tried = mask;
    int64_t leases[64] = { 0 };
    return silly_pool_reserve(
        &slot, (SillyPoolMembers){ .counts = leases, .count = count }, member - 1, 0);
}

int64_t silly_pool_failure_cases(void) {
    static const struct {
        CURLcode code;
        int reuse_only;
        int reuse_failed;
        int capacity_blocked;
        enum silly_pool_failure_kind expected;
    } cases[] = {
        { CURLE_COULDNT_RESOLVE_HOST, 0, 0, 0, SILLY_POOL_FRESH_FAILURE },
        { CURLE_COULDNT_CONNECT, 0, 0, 0, SILLY_POOL_FRESH_FAILURE },
        { CURLE_COULDNT_RESOLVE_HOST, 1, 0, 0, SILLY_POOL_IDLE_MISS },
        { CURLE_COULDNT_CONNECT, 1, 0, 0, SILLY_POOL_IDLE_MISS },
        { CURLE_ABORTED_BY_CALLBACK, 1, 1, 0, SILLY_POOL_IDLE_MISS },
        { CURLE_ABORTED_BY_CALLBACK, 1, 0, 0, SILLY_POOL_TERMINAL },
        { CURLE_ABORTED_BY_CALLBACK, 0, 1, 0, SILLY_POOL_TERMINAL },
        { CURLE_COULDNT_CONNECT, 0, 0, 1, SILLY_POOL_TERMINAL },
        { CURLE_COULDNT_CONNECT, 1, 1, 1, SILLY_POOL_TERMINAL },
        { CURLE_SSL_CONNECT_ERROR, 0, 0, 0, SILLY_POOL_TERMINAL },
        { CURLE_PEER_FAILED_VERIFICATION, 0, 0, 0, SILLY_POOL_TERMINAL },
        { CURLE_RECV_ERROR, 1, 1, 0, SILLY_POOL_TERMINAL },
        { CURLE_OPERATION_TIMEDOUT, 1, 1, 0, SILLY_POOL_TERMINAL },
        { CURLE_HTTP_RETURNED_ERROR, 0, 0, 0, SILLY_POOL_TERMINAL },
        { CURLE_OK, 1, 0, 0, SILLY_POOL_TERMINAL },
    };

    size_t count = sizeof cases / sizeof cases[0];
    for (size_t i = 0; i < count; ++i) {
        if (silly_pool_failure_kind(cases[i].code,
                (SillyPoolAttempt){ .reuse_only = cases[i].reuse_only,
                    .reuse_failed = cases[i].reuse_failed,
                    .capacity_blocked = cases[i].capacity_blocked }) != cases[i].expected) {
            return -(int64_t)(i + 1);
        }
    }
    return (int64_t)count;
}
