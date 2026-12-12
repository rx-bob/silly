static void backend_release_lease(struct client_slot *slot, int64_t event) {
    struct backend_pool *pool = slot->backend;
    int claimed = slot->lease.member >= 0;
    if (silly_pool_finish(&slot->lease,
            (SillyPoolMembers){ .counts = pool->leases, .count = pool->count }, event)) {
        if (claimed) {
            --pool->leased;
        }
        ++pool->revision;
    }
}

static void backend_finish_slot(struct client_slot *slot, int error) {
    if (!slot->backend) {
        return;
    }
    int event = 1;
    if (error == C_CANCELLED) {
        event = 3;
    } else if (error) {
        event = 2;
    }
    backend_release_lease(slot, event);
    slot->suffix = NULL;
}

static int backend_may_use_h2(const struct client_slot *slot) {
    int64_t ratio = client_pool.root_h2_ratio;
    if (slot->h2_ratio_config >= 0) {
        ratio = slot->h2_ratio_config;
    }
    return ratio > 0;
}

static void backend_plan(struct client_slot *slot) {
    struct backend_pool *pool = slot->backend;
    if (slot->direct_backend && slot->lease.terminal) {
        silly_pool_recycle(&slot->lease);
    }
    for (int i = 0;
        !slot->proxy_protocol && !backend_may_use_h2(slot) && slot->keepalive_timeout_ms > 0 &&
        client_pool.idle_count && i < 3 * client_pool.options[0];
        ++i) {
        struct backend_ticket *ticket = &client_pool.tickets[i];
        if (ticket->pool != pool || ticket->member < 0 ||
            ticket->tls_verify_id != slot->tls_verify_id ||
            (slot->direct_backend && ticket->member != 0)) {
            continue;
        }
        if (!silly_pool_reserve(&slot->lease,
                (SillyPoolMembers){ .counts = pool->leases, .count = pool->count }, ticket->member,
                0)) {
            continue;
        }
        ++pool->leased;
        CURLSH *share = backend_take_idle(slot, ticket, client_now());
        if (!share) {
            backend_release_lease(slot, 0);
            continue;
        }
        slot->reuse_only = 1;
        slot->reuse_failed = 0;
        slot->expected_socket = ticket->socket;
        slot->expected_generation = ticket->generation;
        slot->share = share;
        ticket->pool = NULL;
        --client_pool.idle_count;
        ++pool->revision;
        slot->selection_ready = 1;
        return;
    }
    if (slot->direct_backend) {
        if (silly_pool_reserve(&slot->lease,
                (SillyPoolMembers){ .counts = pool->leases, .count = pool->count }, 0, 1)) {
            ++pool->leased;
            ++pool->revision;
            slot->selection_ready = 1;
            return;
        }
        slot->selection_ready = 1;
        return;
    }
    slot->selection_needed = 1;
    client_notify();
}

typedef struct {
    uint64_t *data;
    int64_t len;
} ClientUints;

int64_t silly_client_pool_selection(
    int64_t epoch, client_ints fields, client_ints weights, client_ints leases, ClientUints tried) {
    if (fields.len < 5 || weights.len < 64 || leases.len < 64 || tried.len < 1) {
        return -C_INVALID;
    }
    pthread_mutex_lock(&client_lock);
    if (epoch != client_pool.epoch || !epoch || client_pool.stopping) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    for (int i = 0; i < client_pool.capacity; ++i) {
        struct client_slot *slot = &client_pool.slots[i];
        if (slot->status != C_ACTIVE || !slot->selection_needed || slot->cancelled ||
            client_expired(slot, client_now())) {
            continue;
        }
        struct backend_pool *pool = slot->backend;
        fields.data[0] = pool->mode;
        fields.data[1] = pool->count;
        fields.data[2] = pool->cursor;
        fields.data[3] = pool->remaining;
        fields.data[4] = pool->revision;
        memcpy(weights.data, pool->weights, (size_t)pool->count * sizeof(int64_t));
        memcpy(leases.data, pool->leases, (size_t)pool->count * sizeof(int64_t));
        tried.data[0] = slot->lease.tried;
#ifdef SILLY_CLIENT_POOL_METRICS
        ++client_pool.metrics_events;
#endif
        int64_t token = slot->token;
        pthread_mutex_unlock(&client_lock);
        return token;
    }
    pthread_mutex_unlock(&client_lock);
    return 0;
}

int64_t silly_client_pool_selected(int64_t epoch, int64_t token, client_ints fields) {
    if (fields.len != 4) {
        return -C_INVALID;
    }
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    if (!slot || !slot->selection_needed || slot->cancelled || client_pool.stopping ||
        client_expired(slot, client_now())) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    struct backend_pool *pool = slot->backend;
    if (fields.data[0] != pool->revision) {
        pthread_mutex_unlock(&client_lock);
        return 0;
    }
    int64_t member = fields.data[1];
    if (member >= 0) {
        if (!silly_pool_reserve(&slot->lease,
                (SillyPoolMembers){ .counts = pool->leases, .count = pool->count }, member, 1)) {
            pthread_mutex_unlock(&client_lock);
            return -C_INVALID;
        }
        ++pool->leased;
#ifdef SILLY_CLIENT_POOL_METRICS
        ++client_pool.metrics_fresh;
#endif
        pool->cursor = fields.data[2];
        pool->remaining = fields.data[3];
        ++pool->revision;
    } else {
        backend_release_lease(slot, 4);
    }
    slot->selection_needed = 0;
    slot->selection_ready = 1;
    client_wakeup();
    pthread_mutex_unlock(&client_lock);
    return 1;
}
