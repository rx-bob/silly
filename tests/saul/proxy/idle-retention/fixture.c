#include "../../../../packages/client/native/pool_lifetime.h"

typedef struct {
    int64_t *data;
    int64_t len;
} IdleFields;

int64_t silly_idle_replay(IdleFields fields, int64_t event, IdleFields args) {
    if (fields.len != 8 || event < 0 || event > 5) {
        return -1;
    }
    int64_t *v = fields.data;
    SillyIdleRecord record = { .state = (int)v[0],
        .owner = v[1] - 1,
        .member = v[2] - 1,
        .socket_generation = (uint64_t)v[3],
        .ticket_generation = (uint64_t)v[4],
        .released_ms = -1,
        .expires_ms = -1 };
    if (record.state == SILLY_IDLE_IDLE) {
        record.released_ms = v[5];
        record.expires_ms = v[6];
    }
    const int64_t arities[] = { 3, 5, 6, 2, 1, 1 };
    if (args.len != arities[event]) {
        return -1;
    }
    const int64_t *a = args.data;
    int accepted;
    switch (event) {
    case 0:
        accepted = silly_idle_recycle(&record, a[0] - 1, a[1] - 1, (uint64_t)a[2]);
        break;
    case 1:
        accepted = silly_idle_release(&record, a[0] - 1, a[1] - 1, (uint64_t)a[2], a[3], a[4]);
        break;
    case 2:
        accepted = silly_idle_acquire(
            &record, a[0] - 1, a[1] - 1, (uint64_t)a[2], (uint64_t)a[3], a[4], a[5]);
        break;
    case 3:
        accepted = silly_idle_expired(&record, a[1]) && silly_idle_close(&record, (uint64_t)a[0]);
        break;
    case 4:
        accepted = silly_idle_close(&record, (uint64_t)a[0]);
        break;
    case 5:
        accepted = silly_idle_cleanup(&record, (uint64_t)a[0]);
        break;
    default:
        return -1;
    }
    v[0] = record.state;
    v[1] = record.owner + 1;
    v[2] = record.member + 1;
    v[3] = (int64_t)record.socket_generation;
    v[4] = (int64_t)record.ticket_generation;
    v[5] = 0;
    v[6] = 0;
    if (record.released_ms >= 0) {
        v[5] = record.released_ms;
    }
    if (record.expires_ms >= 0) {
        v[6] = record.expires_ms;
    }
    v[7] = accepted;
    return 0;
}
