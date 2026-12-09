#include "../../../packages/tls/native/tickets.h"
#include <stdlib.h>

typedef struct {
    TicketActivity activity;
    TicketOwner *owner;
} ActivityProbe;

int64_t ticket_activity_new(int64_t context, int64_t fault) {
    ActivityProbe *probe = calloc(1, sizeof(*probe));
    if (!probe) {
        return 0;
    }
    atomic_init(&probe->activity.scopes, 0);
    atomic_init(&probe->activity.callbacks, 0);
    atomic_init(&probe->activity.lookups, 0);
    atomic_init(&probe->activity.slots, 0);
    atomic_init(&probe->activity.generations, 0);
    atomic_init(&probe->activity.ivs, 0);
    atomic_init(&probe->activity.publications, 0);
    probe->activity.fail_scope = fault == 1;
    probe->activity.fail_clock = fault == 2;
    probe->activity.fail_clock_after_scope = fault == 3;
    atomic_init(&probe->activity.clock_reads, 0);
    probe->owner = tls_ticket_owner_of((SSL_CTX *)(intptr_t)context);
    if (probe->owner) {
        probe->owner->activity = &probe->activity;
    }
    return (int64_t)(intptr_t)probe;
}

void ticket_activity_free(int64_t handle) {
    ActivityProbe *probe = (ActivityProbe *)(intptr_t)handle;
    if (probe) {
        if (probe->owner) {
            probe->owner->activity = NULL;
        }
        free(probe);
    }
}

typedef struct {
    int64_t *data;
    int64_t len;
} Counts;

int64_t ticket_activity_read(int64_t handle, Counts output) {
    ActivityProbe *probe = (ActivityProbe *)(intptr_t)handle;
    if (!probe || output.len != 8) {
        return 0;
    }
    output.data[0] = probe->owner != NULL;
    output.data[1] = (int64_t)atomic_load(&probe->activity.scopes);
    output.data[2] = (int64_t)atomic_load(&probe->activity.callbacks);
    output.data[3] = (int64_t)atomic_load(&probe->activity.lookups);
    output.data[4] = (int64_t)atomic_load(&probe->activity.slots);
    output.data[5] = (int64_t)atomic_load(&probe->activity.generations);
    output.data[6] = (int64_t)atomic_load(&probe->activity.ivs);
    output.data[7] = (int64_t)atomic_load(&probe->activity.publications);
    return 1;
}
