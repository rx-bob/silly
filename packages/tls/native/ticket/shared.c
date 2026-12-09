#define _POSIX_C_SOURCE 200809L
#include "../tickets.h"
#include <openssl/rand.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

int tls_ticket_region_publish(TicketRegion *region, const TicketSet *set) {
    if (!region) {
        return 1;
    }
    uint64_t version = atomic_load(&region->version);
    if ((version & UINT64_C(1)) || version > UINT64_MAX - 2) {
        return 0;
    }
    TicketSnapshot snapshot = { 0 };
    snapshot.set = *set;
    atomic_store(&region->version, version + 1);
    for (size_t i = 0; i < TICKET_WORDS; ++i) {
        atomic_store(&region->words[i], snapshot.words[i]);
    }
    atomic_store(&region->version, version + 2);
    OPENSSL_cleanse(&snapshot, sizeof(snapshot));
    return 1;
}

int tls_ticket_region_read(const TicketRegion *region, TicketSnapshot *snapshot) {
    if (!region || region->magic != TICKET_REGION_MAGIC) {
        return 0;
    }
    for (size_t attempt = 0; attempt < 2; ++attempt) {
        uint64_t before = atomic_load(&region->version);
        if (!before || (before & UINT64_C(1))) {
            continue;
        }
        for (size_t i = 0; i < TICKET_WORDS; ++i) {
            snapshot->words[i] = atomic_load(&region->words[i]);
        }
        uint64_t after = atomic_load(&region->version);
        if (before == after && snapshot->set.count <= TICKET_CAP) {
            return 1;
        }
    }
    OPENSSL_cleanse(snapshot, sizeof(*snapshot));
    return 0;
}

int64_t silly_tls_ticket_file_set_new(void) {
    TicketSet *set = calloc(1, sizeof(*set));
    if (set) {
        set->realtime = 1;
    }
    return (int64_t)(intptr_t)set;
}

int64_t silly_tls_ticket_file_set_add(
    int64_t handle, tls_bytes name, tls_bytes material, int64_t not_before, int64_t not_after) {
    TicketSet *set = (TicketSet *)(intptr_t)handle;
    if (!set || set->count >= TICKET_CAP || !name.data || name.len != TICKET_NAME_BYTES ||
        !material.data ||
        (material.len != (int64_t)TICKET_CIPHER_BYTES * 2 &&
            material.len != TICKET_CIPHER_BYTES + TICKET_MAC_BYTES) ||
        not_before < 0 || not_after <= not_before) {
        return 0;
    }
    for (size_t i = 0; i < set->count; ++i) {
        if (set->keys[i].start == not_before ||
            CRYPTO_memcmp(set->keys[i].name, name.data, TICKET_NAME_BYTES) == 0) {
            return 0;
        }
    }
    TicketKey *key = &set->keys[set->count++];
    key->start = not_before;
    key->issue_end = not_after;
    key->accept_end = not_after;
    key->mac_length = (size_t)material.len - TICKET_CIPHER_BYTES;
    memcpy(key->name, name.data, TICKET_NAME_BYTES);
    memcpy(key->cipher, material.data, TICKET_CIPHER_BYTES);
    memcpy(key->mac, material.data + TICKET_CIPHER_BYTES, key->mac_length);
    return 1;
}

void silly_tls_ticket_file_set_free(int64_t handle) {
    TicketSet *set = (TicketSet *)(intptr_t)handle;
    if (set) {
        OPENSSL_cleanse(set, sizeof(*set));
        free(set);
    }
}

size_t tls_ticket_region_file_size(void) {
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || (uint64_t)page > SIZE_MAX - sizeof(TicketRegion)) {
        return 0;
    }
    return (sizeof(TicketRegion) + (size_t)page - 1) / (size_t)page * (size_t)page;
}

static int64_t make_shared_region(TicketOwner *owner) {
    unsigned char random[10];
    if (RAND_bytes(random, sizeof(random)) != 1) {
        return 0;
    }
    char name[] = "/silly-t-00000000000000000000";
    const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(random); ++i) {
        name[9 + i * 2] = hex[(unsigned)random[i] >> 4U];
        name[10 + i * 2] = hex[(unsigned)random[i] & 15U];
    }
    int fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        return 0;
    }
    size_t size = tls_ticket_region_file_size();
    int ok = size && ftruncate(fd, (off_t)size) == 0;
    int reader = ok ? shm_open(name, O_RDONLY | O_CLOEXEC, 0) : -1;
    if (shm_unlink(name) != 0) {
        ok = 0;
    }
    TicketRegion *region = MAP_FAILED;
    if (ok && reader >= 0) {
        region = mmap(NULL, sizeof(TicketRegion), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    }
    close(fd);
    if (region == MAP_FAILED) {
        if (reader >= 0) {
            close(reader);
        }
        return 0;
    }
    region->magic = TICKET_REGION_MAGIC;
    region->lifetime = owner->lifetime;
    atomic_init(&region->version, 0);
    atomic_init(&region->clock_floor, 0);
    for (size_t i = 0; i < TICKET_WORDS; ++i) {
        atomic_init(&region->words[i], 0);
    }
    if (!atomic_is_lock_free(&region->version) || !atomic_is_lock_free(&region->clock_floor) ||
        !atomic_is_lock_free(&region->words[0])) {
        munmap(region, sizeof(*region));
        close(reader);
        return 0;
    }
    owner->writer = region;
    owner->reader_fd = reader;
    return 1;
}

int64_t silly_tls_managed_initialize(void);

int64_t silly_tls_ticket_shared_new(int64_t lifetime) {
    if (!silly_tls_managed_initialize()) {
        return 0;
    }
    TicketOwner *owner = tls_ticket_owner_new(lifetime);
    if (!owner) {
        return 0;
    }
    if (!make_shared_region(owner)) {
        tls_ticket_owner_destroy(owner);
        return 0;
    }
    return (int64_t)(intptr_t)owner;
}

int32_t silly_tls_ticket_shared_fd(int64_t handle) {
    TicketOwner *owner = (TicketOwner *)(intptr_t)handle;
    return owner && owner->writer ? owner->reader_fd : -1;
}

int64_t silly_tls_ticket_shared_state(int64_t handle, struct silly_ticket_rotation *state) {
    return tls_ticket_owner_state((TicketOwner *)(intptr_t)handle, state);
}

int64_t silly_tls_ticket_shared_rotate(
    int64_t handle, int64_t expected, int64_t start, int64_t issue_end, int64_t accept_end) {
    return tls_ticket_owner_rotate(
        (TicketOwner *)(intptr_t)handle, expected, start, issue_end, accept_end);
}

int64_t silly_tls_ticket_shared_tick_clock(int64_t handle) {
    TicketOwner *owner = (TicketOwner *)(intptr_t)handle;
    if (!owner || !owner->writer || pthread_mutex_trylock(&owner->lock) != 0) {
        return 0;
    }
    int64_t now =
        owner->set.realtime ? tls_ticket_set_clock(&owner->set) : tls_ticket_realtime_ms();
    int64_t floor = atomic_load(&owner->writer->clock_floor);
    if (now > floor) {
        atomic_store(&owner->writer->clock_floor, now);
    }
    pthread_mutex_unlock(&owner->lock);
    return now >= 0;
}

int64_t silly_tls_ticket_shared_file(int64_t handle, int64_t staged_handle) {
    TicketOwner *owner = (TicketOwner *)(intptr_t)handle;
    TicketSet *set = (TicketSet *)(intptr_t)staged_handle;
    if (!owner || !owner->writer || !set || !set->realtime || !set->count ||
        pthread_mutex_trylock(&owner->lock) != 0) {
        return 0;
    }
    int64_t monotonic = tls_ticket_monotonic_ms();
    int64_t now = tls_ticket_realtime_ms();
    if (owner->set.realtime) {
        int64_t previous = tls_ticket_set_clock(&owner->set);
        if (previous > now) {
            now = previous;
        }
    }
    int64_t floor = atomic_load(&owner->writer->clock_floor);
    if (floor > now && now >= 0) {
        now = floor;
    }
    if (now > floor) {
        atomic_store(&owner->writer->clock_floor, now);
    }
    int ok = 0;
    if (owner->publication_version < UINT64_MAX && now >= 0 && monotonic >= 0) {
        for (size_t i = 0; i < set->count; ++i) {
            if (set->keys[i].start <= now && now < set->keys[i].issue_end) {
                ok = 1;
                break;
            }
        }
    }
    if (ok && owner->set.realtime && owner->set.count == set->count &&
        CRYPTO_memcmp(owner->set.keys, set->keys, set->count * sizeof(set->keys[0])) == 0) {
        pthread_mutex_unlock(&owner->lock);
        return 1;
    }
    TicketSet next = { 0 };
    if (ok) {
        next = *set;
        next.wall_anchor = now;
        next.mono_anchor = monotonic;
        ok = tls_ticket_region_publish(owner->writer, &next);
    }
    if (ok) {
        OPENSSL_cleanse(&owner->set, sizeof(owner->set));
        owner->set = next;
        owner->publication_version++;
    }
    OPENSSL_cleanse(&next, sizeof(next));
    pthread_mutex_unlock(&owner->lock);
    return ok;
}

void silly_tls_ticket_shared_free(int64_t handle) {
    tls_ticket_owner_destroy((TicketOwner *)(intptr_t)handle);
}

int64_t tls_ticket_attach_shared_context(SSL_CTX *context, int32_t fd, tls_bytes scope) {
    TicketOwner *owner = tls_ticket_owner_of(context);
    struct stat info;
    int flags = fcntl(fd, F_GETFL);
    if (!owner || owner->reader || owner->writer || fd < 0 || flags < 0 ||
        ((unsigned)flags & (unsigned)O_ACCMODE) != (unsigned)O_RDONLY || fstat(fd, &info) != 0 ||
        info.st_size < 0 || (uint64_t)info.st_size != tls_ticket_region_file_size()) {
        return 0;
    }
    const TicketRegion *region = mmap(NULL, sizeof(TicketRegion), PROT_READ, MAP_SHARED, fd, 0);
    if (region == MAP_FAILED) {
        return 0;
    }
    TicketSnapshot snapshot = { 0 };
    int ok = region->lifetime == owner->lifetime && atomic_is_lock_free(&region->version) &&
             atomic_is_lock_free(&region->clock_floor) && atomic_is_lock_free(&region->words[0]) &&
             tls_ticket_region_read(region, &snapshot) && snapshot.set.count > 0 &&
             tls_ticket_bind_admin_scope(context, scope);
    if (ok) {
        owner->realtime_clock = snapshot.set.realtime != 0;
        owner->clock_wall_anchor = snapshot.set.wall_anchor;
        owner->clock_mono_anchor = snapshot.set.mono_anchor;
    }
    OPENSSL_cleanse(&snapshot, sizeof(snapshot));
    if (!ok) {
        munmap((void *)region, sizeof(*region));
        return 0;
    }
    owner->reader = region;
    OPENSSL_cleanse(&owner->set, sizeof(owner->set));
    return 1;
}
