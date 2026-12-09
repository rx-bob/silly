static uint64_t backend_generation(struct backend_pool *pool, curl_socket_t socket) {
    for (int i = 0; i < 3 * client_pool.options[0]; ++i) {
        struct backend_socket *entry = &client_pool.backend_sockets[i];
        if (entry->pool == pool && entry->socket == socket) {
            return entry->generation;
        }
    }
    return 0;
}

static int backend_close_socket(void *opaque, curl_socket_t socket) {
    struct backend_pool *pool = opaque;
    for (int i = 0; i < 3 * client_pool.options[0]; ++i) {
        if (client_pool.tickets[i].pool == pool && client_pool.tickets[i].socket == socket) {
            client_pool.tickets[i].pool = NULL;
        }
    }
    for (int i = 0; i < 3 * client_pool.options[0]; ++i) {
        struct backend_socket *entry = &client_pool.backend_sockets[i];
        if (entry->pool == pool && entry->socket == socket) {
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
            *entry =
                (struct backend_socket){ slot->backend, created, ++client_pool.socket_generation };
            ++slot->backend->sockets;
            ++client_pool.backend_socket_count;
#ifdef SILLY_CLIENT_POOL_METRICS
            atomic_store(&client_pool.metrics_sockets, client_pool.backend_socket_count);
#endif
        }
        return created;
    }
    slot->capacity_blocked = 1;
    return CURL_SOCKET_BAD;
}

static void backend_remember(struct client_slot *slot) {
    curl_socket_t socket = CURL_SOCKET_BAD;
    if (!slot->backend || slot->lease.member < 0 || !slot->lease.grants ||
        curl_easy_getinfo(slot->easy, CURLINFO_ACTIVESOCKET, &socket) != CURLE_OK ||
        socket == CURL_SOCKET_BAD) {
        return;
    }
    uint64_t generation = backend_generation(slot->backend, socket);
    if (!generation) {
        return;
    }
    for (int i = 0; i < 3 * client_pool.options[0]; ++i) {
        if (!client_pool.tickets[i].pool) {
            client_pool.tickets[i] =
                (struct backend_ticket){ slot->backend, slot->lease.member, socket, generation };
            return;
        }
    }
}

static int backend_url(struct client_slot *slot) {
    struct backend_pool *pool = slot->backend;
    int64_t member = slot->lease.member;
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

static CURLcode backend_configure_transport(struct client_slot *slot) {
    CURL *easy = slot->easy;
    CURLcode code;
    code = curl_easy_setopt(easy, CURLOPT_SHARE, slot->backend->share);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(
        easy, CURLOPT_REQUEST_TARGET, slot->url + slot->backend->authorities[slot->lease.member]);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_PATH_AS_IS, 1L);
    if (code != CURLE_OK) {
        return code;
    }
    long fresh = 1L;
    if (slot->reuse_only) {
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

static int backend_share_prepare(struct client_slot *slot) {
    struct backend_pool *selected = slot->backend;
    pthread_mutex_lock(&client_lock);
    if (!slot->reuse_only) {
        for (int i = 0; i < 3 * client_pool.options[0] &&
                        client_pool.backend_socket_count >= 2 * client_pool.options[0];
            ++i) {
            struct backend_pool *candidate = client_pool.backend_sockets[i].pool;
            if (!candidate || candidate == selected || !candidate->sockets || !candidate->share ||
                candidate->leased) {
                continue;
            }
            if (curl_share_cleanup(candidate->share) == CURLSHE_OK) {
                candidate->share = NULL;
            }
        }
    }
    if (!selected->share) {
        selected->share = curl_share_init();
        if (selected->share && curl_share_setopt(selected->share, CURLSHOPT_SHARE,
                                   CURL_LOCK_DATA_CONNECT) != CURLSHE_OK) {
            curl_share_cleanup(selected->share);
            selected->share = NULL;
        }
    }
    int ready = selected->share != NULL;
    pthread_mutex_unlock(&client_lock);
    return ready;
}
