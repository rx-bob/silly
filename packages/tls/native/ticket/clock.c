#define _POSIX_C_SOURCE 200809L
#include "../tickets.h"
#include <time.h>

static int64_t clock_ms(clockid_t clock) {
    struct timespec now;
    if (clock_gettime(clock, &now) != 0 || now.tv_sec < 0 || now.tv_sec >= INT64_MAX / 1000 ||
        now.tv_nsec < 0 || now.tv_nsec >= 1000000000) {
        return -1;
    }
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

int64_t tls_ticket_monotonic_ms(void) {
    return clock_ms(CLOCK_MONOTONIC);
}

int64_t tls_ticket_realtime_ms(void) {
    return clock_ms(CLOCK_REALTIME);
}

int64_t tls_ticket_set_clock(const TicketSet *set) {
    int64_t monotonic = tls_ticket_monotonic_ms();
    if (monotonic < set->mono_anchor) {
        return -1;
    }
    if (!set->realtime) {
        return monotonic;
    }
    int64_t wall = tls_ticket_realtime_ms();
    int64_t elapsed = monotonic - set->mono_anchor;
    if (wall < 0 || set->wall_anchor < 0 || elapsed > INT64_MAX - set->wall_anchor) {
        return -1;
    }
    int64_t anchored = set->wall_anchor + elapsed;
    return wall > anchored ? wall : anchored;
}

int tls_ticket_session_clock(
    SSL_CTX *context, unsigned char *kind, int64_t *now, int64_t *lifetime) {
    TicketOwner *owner = tls_ticket_owner_of(context);
    if (!owner || !kind || !now || !lifetime || (owner->activity && owner->activity->fail_clock)) {
        return 0;
    }
    if (owner->activity && owner->activity->fail_clock_after_scope &&
        atomic_fetch_add(&owner->activity->clock_reads, 1) > 0) {
        return 0;
    }
    *lifetime = owner->lifetime;
    *kind = owner->realtime_clock ? 2 : 1;
    if (!owner->realtime_clock) {
        *now = tls_ticket_owner_clock_floor(owner, tls_ticket_monotonic_ms());
        return *now >= 0;
    }
    int64_t monotonic = tls_ticket_monotonic_ms();
    int64_t wall = tls_ticket_realtime_ms();
    if (monotonic < owner->clock_mono_anchor || wall < 0 || owner->clock_wall_anchor < 0 ||
        monotonic - owner->clock_mono_anchor > INT64_MAX - owner->clock_wall_anchor) {
        return 0;
    }
    int64_t anchored = owner->clock_wall_anchor + (monotonic - owner->clock_mono_anchor);
    *now = tls_ticket_owner_clock_floor(owner, wall > anchored ? wall : anchored);
    return *now >= 0;
}

int64_t tls_ticket_owner_clock_floor(TicketOwner *owner, int64_t now) {
    if (!owner || now < 0) {
        return -1;
    }
    if (owner->reader && owner->realtime_clock) {
        int64_t floor = atomic_load(&owner->reader->clock_floor);
        if (floor > now) {
            now = floor;
        }
    }
    int64_t seen = atomic_load(&owner->last_clock);
    for (size_t attempt = 0; attempt < 2; ++attempt) {
        if (seen >= now) {
            return seen;
        }
        if (atomic_compare_exchange_weak(&owner->last_clock, &seen, now)) {
            return now;
        }
    }
    return seen >= now ? seen : -1;
}
