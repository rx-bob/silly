#include <dlfcn.h>

static struct backend_pool *tunnel_lock_pool(
    int64_t epoch, int64_t pool_id, SillyPoolLease *lease, int64_t *fields) {
    pthread_mutex_lock(&client_lock);
    if (epoch != client_pool.epoch || !epoch || client_pool.stopping || pool_id < 1 ||
        (size_t)pool_id > client_pool.backend_count) {
        pthread_mutex_unlock(&client_lock);
        return NULL;
    }
    if (lease && fields) {
        *lease = (SillyPoolLease){ fields[0], (uint64_t)fields[1], fields[2], fields[3], fields[4] };
    }
    return client_pool.backends[pool_id - 1];
}

static void tunnel_store_lease(int64_t *f, const SillyPoolLease *l) {
    f[0] = l->member;
    f[1] = (int64_t)l->tried;
    f[2] = l->dials;
    f[3] = l->grants;
    f[4] = l->terminal;
}

int64_t silly_client_tunnel_pool_info(
    int64_t epoch, int64_t pool_id, client_ints fields, client_ints weights, client_ints leases) {
    if (fields.len < 5 || weights.len < 64 || leases.len < 64) {
        return -C_INVALID;
    }
    struct backend_pool *pool = tunnel_lock_pool(epoch, pool_id, NULL, NULL);
    if (!pool) {
        return -C_STALE;
    }
    fields.data[0] = pool->mode;
    fields.data[1] = pool->count;
    fields.data[2] = pool->cursor;
    fields.data[3] = pool->remaining;
    fields.data[4] = pool->revision;
    memcpy(weights.data, pool->weights, (size_t)pool->count * sizeof(int64_t));
    memcpy(leases.data, pool->leases, (size_t)pool->count * sizeof(int64_t));
    pthread_mutex_unlock(&client_lock);
    return pool->count;
}

int64_t silly_client_tunnel_pool_reserve(int64_t epoch, int64_t pool_id, client_ints lease_fields,
    client_ints cursor_fields, client_bytes url_out, client_bytes unix_out) {
    if (lease_fields.len < 5 || cursor_fields.len < 4) {
        return -C_INVALID;
    }
    SillyPoolLease lease;
    struct backend_pool *pool = tunnel_lock_pool(epoch, pool_id, &lease, lease_fields.data);
    if (!pool) {
        return -C_STALE;
    }
    if (cursor_fields.data[0] != pool->revision) {
        pthread_mutex_unlock(&client_lock);
        return 0;
    }
    int64_t member = cursor_fields.data[1];
    SillyPoolMembers members = { .counts = pool->leases, .count = pool->count };
    if (!silly_pool_reserve(&lease, members, member, 1)) {
        pthread_mutex_unlock(&client_lock);
        return -C_INVALID;
    }
    size_t ulen = pool->lengths[member];
    size_t xlen = pool->unix_lengths[member];
    if (ulen > (size_t)url_out.len || xlen > (size_t)unix_out.len) {
        silly_pool_finish(&lease, members, 0);
        pthread_mutex_unlock(&client_lock);
        return -C_INVALID;
    }
    memcpy(url_out.data, pool->urls + pool->offsets[member], ulen);
    if (xlen > 0) {
        memcpy(unix_out.data, pool->unix_paths + pool->unix_offsets[member], xlen);
    }
    ++pool->leased;
    pool->cursor = cursor_fields.data[2];
    pool->remaining = cursor_fields.data[3];
    ++pool->revision;
    tunnel_store_lease(lease_fields.data, &lease);
    cursor_fields.data[0] = (int64_t)ulen;
    cursor_fields.data[1] = (int64_t)xlen;
    pthread_mutex_unlock(&client_lock);
    return 1;
}

int64_t silly_client_tunnel_pool_grant(int64_t epoch, int64_t pool_id, client_ints lease_fields) {
    if (lease_fields.len < 5) {
        return -C_INVALID;
    }
    SillyPoolLease lease;
    struct backend_pool *pool = tunnel_lock_pool(epoch, pool_id, &lease, lease_fields.data);
    if (!pool) {
        return -C_STALE;
    }
    int ok = silly_pool_grant(&lease);
    tunnel_store_lease(lease_fields.data, &lease);
    pthread_mutex_unlock(&client_lock);
    return ok ? 1 : -C_INVALID;
}

int64_t silly_client_tunnel_pool_finish(
    int64_t epoch, int64_t pool_id, client_ints lease_fields, int64_t event) {
    if (lease_fields.len < 5) {
        return -C_INVALID;
    }
    SillyPoolLease lease;
    struct backend_pool *pool = tunnel_lock_pool(epoch, pool_id, &lease, lease_fields.data);
    if (!pool) {
        return -C_STALE;
    }
    int claimed = lease.member >= 0;
    int ok = silly_pool_finish(
        &lease, (SillyPoolMembers){ .counts = pool->leases, .count = pool->count }, event);
    if (ok) {
        if (claimed) {
            --pool->leased;
        }
        ++pool->revision;
        tunnel_store_lease(lease_fields.data, &lease);
    }
    pthread_mutex_unlock(&client_lock);
    return ok ? 1 : -C_INVALID;
}

int64_t silly_client_tunnel_tls_dispatch(
    client_bytes sni_host, client_bytes ca_file, int64_t verify, client_ints out) {
    if (out.len < 2) {
        return -C_INVALID;
    }
    typedef int64_t (*ctx_create_fn)(client_bytes, client_bytes, int64_t);
    typedef int64_t (*tls_dispatch_fn)(void);
#ifdef __APPLE__
    void *scope = (void *)-2;
#else
    void *scope = RTLD_DEFAULT;
#endif
    ctx_create_fn ctx_fn = (ctx_create_fn)dlsym(scope, "silly_tls_client_context_create");
    tls_dispatch_fn disp_fn = (tls_dispatch_fn)dlsym(scope, "silly_tls_client_dispatch");
    if (!ctx_fn || !disp_fn) {
        return 0;
    }
    int64_t ctx = ctx_fn(sni_host, ca_file, verify);
    if (ctx == 0) {
        return 0;
    }
    out.data[0] = disp_fn();
    out.data[1] = ctx;
    return out.data[0] != 0 ? 1 : 0;
}
