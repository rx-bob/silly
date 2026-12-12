static struct backend_socket *backend_socket_entry(
    struct backend_pool *pool, curl_socket_t socket, uint64_t generation) {
    for (int i = 0; i < 3 * client_pool.options[0]; ++i) {
        struct backend_socket *entry = &client_pool.backend_sockets[i];
        if (entry->pool == pool && entry->socket == socket &&
            (!generation || entry->generation == generation)) {
            return entry;
        }
    }
    return NULL;
}

static uint64_t backend_generation(struct backend_pool *pool, curl_socket_t socket) {
    struct backend_socket *entry = backend_socket_entry(pool, socket, 0);
    if (entry) {
        return entry->generation;
    }
    return 0;
}

static int64_t backend_owner_id(struct backend_pool *pool) {
    return (int64_t)(intptr_t)pool;
}

static int backend_close_socket(void *opaque, curl_socket_t socket) {
    struct backend_pool *pool = opaque;
    for (int i = 0; i < 3 * client_pool.options[0]; ++i) {
        if (client_pool.tickets[i].pool == pool && client_pool.tickets[i].socket == socket) {
            client_pool.tickets[i].pool = NULL;
            --client_pool.idle_count;
        }
    }
    for (int i = 0; i < 3 * client_pool.options[0]; ++i) {
        struct backend_socket *entry = &client_pool.backend_sockets[i];
        if (entry->pool == pool && entry->socket == socket) {
            silly_idle_cleanup(&entry->lifetime, entry->lifetime.ticket_generation);
            entry->share = NULL;
            entry->pool = NULL;
            --pool->sockets;
            --client_pool.backend_socket_count;
#ifdef SILLY_CLIENT_POOL_METRICS
            atomic_store(&client_pool.metrics_sockets, client_pool.backend_socket_count);
#endif
            break;
        }
    }
    return close(socket);
}

static curl_socket_t backend_open_socket(
    void *opaque, curlsocktype purpose, struct curl_sockaddr *address) {
    struct client_slot *slot = opaque;
    if (purpose != CURLSOCKTYPE_IPCXN || slot->reuse_only) {
        slot->reuse_failed = 1;
        return CURL_SOCKET_BAD;
    }
    if (client_pool.backend_socket_count >= 3 * client_pool.options[0] ||
        client_pool.socket_generation == UINT64_MAX) {
        slot->capacity_blocked = 1;
        return CURL_SOCKET_BAD;
    }
    for (int i = 0; i < 3 * client_pool.options[0]; ++i) {
        struct backend_socket *entry = &client_pool.backend_sockets[i];
        if (entry->pool) {
            continue;
        }
        curl_socket_t created = socket(address->family, address->socktype, address->protocol);
        if (created != CURL_SOCKET_BAD) {
            uint64_t ticket_generation = entry->lifetime.ticket_generation;
            *entry = (struct backend_socket){ .pool = slot->backend,
                .socket = created,
                .generation = ++client_pool.socket_generation,
                .lifetime = { .state = SILLY_IDLE_AVAILABLE,
                    .owner = -1,
                    .member = -1,
                    .ticket_generation = ticket_generation,
                    .released_ms = -1,
                    .expires_ms = -1 } };
            if (!silly_idle_recycle(&entry->lifetime, backend_owner_id(slot->backend),
                    slot->lease.member, entry->generation)) {
                close(created);
                entry->pool = NULL;
                entry->socket = CURL_SOCKET_BAD;
                return CURL_SOCKET_BAD;
            }
            ++slot->backend->sockets;
            ++client_pool.backend_socket_count;
#ifdef SILLY_CLIENT_POOL_METRICS
            atomic_store(&client_pool.metrics_sockets, client_pool.backend_socket_count);
            int peak_sockets = atomic_load(&client_pool.metrics_peak_backend_sockets);
            if (client_pool.backend_socket_count > peak_sockets) {
                atomic_store(
                    &client_pool.metrics_peak_backend_sockets, client_pool.backend_socket_count);
            }
#endif
            if (slot->proxy_protocol && !client_connect_and_send_proxy(slot, created, address)) {
                silly_idle_cleanup(&entry->lifetime, entry->lifetime.ticket_generation);
                entry->share = NULL;
                entry->pool = NULL;
                --slot->backend->sockets;
                --client_pool.backend_socket_count;
                close(created);
                return CURL_SOCKET_BAD;
            }
        }
        return created;
    }
    slot->capacity_blocked = 1;
    return CURL_SOCKET_BAD;
}

static void backend_remember(struct client_slot *slot) {
    if (slot->h2_session_id > 0 || (slot->body_mode && !slot->upload_done)) {
        return;
    }
    curl_socket_t socket = CURL_SOCKET_BAD;
    if (!slot->backend || slot->lease.member < 0 || !slot->lease.grants ||
        curl_easy_getinfo(slot->easy, CURLINFO_ACTIVESOCKET, &socket) != CURLE_OK ||
        socket == CURL_SOCKET_BAD) {
        return;
    }
    struct backend_socket *entry = backend_socket_entry(slot->backend, socket, 0);
    if (slot->proxy_protocol || !entry || !entry->generation || entry->share ||
        entry->lifetime.state != SILLY_IDLE_ACTIVE || slot->keepalive_timeout_ms <= 0 ||
        slot->keepalive_timeout_ms > INT_MAX) {
        return;
    }
    uint64_t generation = entry->generation;
    int64_t now = client_now();
    if (!silly_idle_release(&entry->lifetime, backend_owner_id(slot->backend), slot->lease.member,
            generation, now, slot->keepalive_timeout_ms)) {
        return;
    }
    for (int i = 0; i < 3 * client_pool.options[0]; ++i) {
        if (!client_pool.tickets[i].pool) {
            client_pool.tickets[i] =
                (struct backend_ticket){ slot->backend, slot->lease.member, socket, generation,
                    entry->lifetime.ticket_generation, now, now + slot->keepalive_timeout_ms,
                    slot->tls_verify_id };
            entry->share = slot->share;
            slot->share = NULL;
            ++client_pool.idle_count;
#ifdef SILLY_CLIENT_POOL_METRICS
            int peak_idle = atomic_load(&client_pool.metrics_peak_idle);
            if (client_pool.idle_count > peak_idle) {
                atomic_store(&client_pool.metrics_peak_idle, client_pool.idle_count);
            }
#endif
            return;
        }
    }
    silly_idle_cleanup(&entry->lifetime, entry->lifetime.ticket_generation);
}

static int backend_retire_ticket(
    struct backend_ticket *ticket, int64_t now_ms, int require_expired) {
    if (!ticket || !ticket->pool) {
        return 0;
    }
    struct backend_socket *entry =
        backend_socket_entry(ticket->pool, ticket->socket, ticket->generation);
    if (!entry || (require_expired && !silly_idle_expired(&entry->lifetime, now_ms)) ||
        !silly_idle_close(&entry->lifetime, ticket->ticket_generation)) {
        ticket->pool = NULL;
        --client_pool.idle_count;
        return 0;
    }
    CURLSH *share = entry->share;
    entry->share = NULL;
    ticket->pool = NULL;
    --client_pool.idle_count;
    if (share) {
        curl_share_cleanup(share);
    }
    return 1;
}

static int64_t backend_next_expiry(void) {
    if (!client_pool.idle_count) {
        return -1;
    }
    int64_t nearest = -1;
    for (int i = 0; i < 3 * client_pool.options[0]; ++i) {
        struct backend_ticket *ticket = &client_pool.tickets[i];
        if (ticket->pool && (nearest < 0 || ticket->expires_ms < nearest)) {
            nearest = ticket->expires_ms;
        }
    }
    return nearest;
}

static void backend_expire_idle(int64_t now_ms) {
    client_h2_session_expire_idle(client_pool.h2_sessions, now_ms);
    if (!client_pool.idle_count) {
        return;
    }
    for (int i = 0; i < 3 * client_pool.options[0]; ++i) {
        struct backend_ticket *ticket = &client_pool.tickets[i];
        if (!ticket->pool || now_ms < ticket->expires_ms) {
            continue;
        }
        backend_retire_ticket(ticket, now_ms, 1);
    }
}

static CURLSH *backend_take_idle(
    struct client_slot *slot, struct backend_ticket *ticket, int64_t now_ms) {
    struct backend_socket *entry =
        backend_socket_entry(ticket->pool, ticket->socket, ticket->generation);
    if (!entry || !entry->share ||
        !silly_idle_acquire(&entry->lifetime, backend_owner_id(slot->backend), slot->lease.member,
            ticket->generation, ticket->ticket_generation, now_ms, slot->keepalive_timeout_ms)) {
        return NULL;
    }
    CURLSH *share = entry->share;
    entry->share = NULL;
    return share;
}

static int backend_url(struct client_slot *slot) {
    if (slot->direct_backend) {
        return 1;
    }
    struct backend_pool *pool = slot->backend;
    int64_t member = slot->lease.member;
    slot->selected_member = member;
    const char *base = pool->urls + pool->offsets[member];
    const char *suffix = slot->suffix;
    size_t length = pool->lengths[member];
    size_t suffix_len = strlen(suffix);
    size_t authority = pool->authorities[member];
    size_t skip = 0;
    int slash = 0;
    if (suffix_len && suffix[0] == '/' && base[length - 1] == '/') {
        skip = 1;
    } else if ((suffix_len && suffix[0] != '/' && suffix[0] != '?' && base[length - 1] != '/') ||
               ((!suffix_len || suffix[0] == '?') && authority == length)) {
        slash = 1;
    }
    if (length + (size_t)slash + suffix_len - skip > CLIENT_URL) {
        return 0;
    }
    memcpy(slot->url, base, length);
    if (slash) {
        slot->url[length++] = '/';
    }
    memcpy(slot->url + length, suffix + skip, suffix_len - skip + 1);
    return 1;
}

struct backend_endpoint {
    const char *address;
    int port;
    int peer;
};

static int backend_socket_matches(curl_socket_t socket, struct backend_endpoint expected) {
    struct sockaddr_storage value;
    socklen_t length = sizeof value;
    int result;
    if (expected.peer) {
        result = getpeername(socket, (struct sockaddr *)&value, &length);
    } else {
        result = getsockname(socket, (struct sockaddr *)&value, &length);
    }
    if (result) {
        return 0;
    }
    char numeric[INET6_ADDRSTRLEN];
    if (value.ss_family == AF_INET) {
        const struct sockaddr_in *v4 = (const struct sockaddr_in *)&value;
        return ntohs(v4->sin_port) == expected.port &&
               inet_ntop(AF_INET, &v4->sin_addr, numeric, sizeof numeric) &&
               !strcmp(numeric, expected.address);
    }
    if (value.ss_family == AF_INET6) {
        const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)&value;
        return ntohs(v6->sin6_port) == expected.port &&
               inet_ntop(AF_INET6, &v6->sin6_addr, numeric, sizeof numeric) &&
               !strcmp(numeric, expected.address);
    }
    return 0;
}

static int backend_unix_socket_matches(curl_socket_t socket, const char *expected_path) {
    struct sockaddr_storage value;
    socklen_t length = sizeof value;
    if (getpeername(socket, (struct sockaddr *)&value, &length) != 0 ||
        value.ss_family != AF_UNIX) {
        return 0;
    }
    size_t expected_len = strlen(expected_path);
    size_t prefix = offsetof(struct sockaddr_un, sun_path);
    if ((size_t)length < prefix + expected_len) {
        return 0;
    }
    const struct sockaddr_un *un = (const struct sockaddr_un *)&value;
    if (memcmp(un->sun_path, expected_path, expected_len) != 0) {
        return 0;
    }
    return (size_t)length == prefix + expected_len || un->sun_path[expected_len] == '\0';
}

static CURLcode backend_configure_transport(struct client_slot *slot) {
    CURL *easy = slot->easy;
    CURLcode code;
    if (slot->h2_session_id <= 0 && slot->tls_share_mode != CLIENT_TLS_SHARE_SESSION) {
        code = curl_easy_setopt(easy, CURLOPT_SHARE, slot->proxy_protocol ? NULL : slot->share);
        if (code != CURLE_OK) {
            return code;
        }
    }
    if (slot->backend->unix_lengths[slot->lease.member] > 0) {
        code = curl_easy_setopt(easy, CURLOPT_UNIX_SOCKET_PATH,
            slot->backend->unix_paths + slot->backend->unix_offsets[slot->lease.member]);
        if (code != CURLE_OK) {
            return code;
        }
    }
    if (!slot->direct_backend) {
        code = curl_easy_setopt(easy, CURLOPT_REQUEST_TARGET,
            slot->url + slot->backend->authorities[slot->lease.member]);
        if (code != CURLE_OK) {
            return code;
        }
        code = curl_easy_setopt(easy, CURLOPT_PATH_AS_IS, 1L);
        if (code != CURLE_OK) {
            return code;
        }
    }
    long fresh = 1L;
    if ((slot->reuse_only || slot->h2_session_id > 0) && !slot->proxy_protocol) {
        fresh = 0L;
    }
    code = curl_easy_setopt(easy, CURLOPT_FRESH_CONNECT, fresh);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_OPENSOCKETFUNCTION, backend_open_socket);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_OPENSOCKETDATA, slot);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_CLOSESOCKETFUNCTION, backend_close_socket);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_CLOSESOCKETDATA, slot->backend);
    if (code != CURLE_OK) {
        return code;
    }
    return CURLE_OK;
}

static struct backend_ticket *backend_oldest_ticket(void) {
    struct backend_ticket *oldest = NULL;
    for (int i = 0; i < 3 * client_pool.options[0]; ++i) {
        struct backend_ticket *ticket = &client_pool.tickets[i];
        if (ticket->pool && (!oldest || ticket->released_ms < oldest->released_ms)) {
            oldest = ticket;
        }
    }
    return oldest;
}

static void backend_trim_idle(void) {
    int64_t threshold = 2 * client_pool.options[0];
    while (client_pool.backend_socket_count >= threshold && client_pool.idle_count) {
        struct backend_ticket *oldest = backend_oldest_ticket();
        if (!oldest) {
            break;
        }
        backend_retire_ticket(oldest, client_now(), 0);
    }
}

static int backend_share_prepare(struct client_slot *slot) {
    if (slot->proxy_protocol || slot->keepalive_timeout_ms == 0 || slot->share ||
        slot->http_version_mode != CLIENT_HTTP_VER_1_1) {
        return 1;
    }
    if (!slot->reuse_only) {
        backend_trim_idle();
    }
    slot->share = curl_share_init();
    if (!slot->share ||
        curl_share_setopt(slot->share, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT) != CURLSHE_OK) {
        backend_drop_share(slot);
        return 0;
    }
    return 1;
}
