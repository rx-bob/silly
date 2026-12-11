static int backend_parse_unix(
    const char *url, size_t *socket_start, size_t *socket_len, size_t *path_start, int *https) {
    size_t scheme = 0;
    int is_https = 0;
    if (!strncmp(url, "http://", 7)) {
        scheme = 7;
    } else if (!strncmp(url, "https://", 8)) {
        scheme = 8;
        is_https = 1;
    } else {
        return -1;
    }
    if (strncmp(url + scheme, "[unix:", 6) != 0) {
        return 0;
    }
    const char *start = url + scheme + 6;
    const char *close = strchr(start, ']');
    if (!close || close == start) {
        return -1;
    }
    size_t len = (size_t)(close - start);
    if (start[0] != '/' || len >= sizeof(((struct sockaddr_un *)0)->sun_path) ||
        memchr(start, '[', len) || memchr(start, '?', len) || memchr(start, '#', len) ||
        memchr(start, '\\', len)) {
        return -1;
    }
    for (size_t i = 0; i < len; ++i) {
        if ((uint8_t)start[i] <= 32 || (uint8_t)start[i] == 127) {
            return -1;
        }
    }
    if (close[1] != '\0' && close[1] != '/' && close[1] != '?') {
        return -1;
    }
    if (socket_start) {
        *socket_start = scheme + 6;
    }
    if (socket_len) {
        *socket_len = len;
    }
    if (path_start) {
        *path_start = (size_t)((close + 1) - url);
    }
    if (https) {
        *https = is_https;
    }
    return 1;
}

static int backend_logical_unix_url(const char *url, size_t path_start, int https, char *out) {
    const char *prefix = https ? "https://localhost" : "http://localhost";
    size_t prefix_len = https ? 17 : 16;
    size_t tail_len = strlen(url + path_start);
    if (prefix_len + tail_len > CLIENT_URL) {
        return 0;
    }
    memcpy(out, prefix, prefix_len);
    memcpy(out + prefix_len, url + path_start, tail_len + 1);
    return 1;
}

int64_t silly_client_validate_backend(client_bytes url) {
#ifdef SILLY_CLIENT_POOL_METRICS
    pthread_mutex_lock(&client_lock);
    if (client_pool.epoch) {
        ++client_pool.metrics_validations;
    }
    pthread_mutex_unlock(&client_lock);
#endif
    char copied[CLIENT_URL + 1];
    if (!client_copy_string(copied, url, 0) ||
        (strncmp(copied, "http://", 7) != 0 && strncmp(copied, "https://", 8) != 0) ||
        strpbrk(copied, "?#\\ ")) {
        return 0;
    }
    size_t authority = 7;
    if (copied[4] == 's') {
        authority = 8;
    }
    if (url.len <= (int64_t)authority || copied[authority] == '/') {
        return 0;
    }
    size_t path_start = 0;
    int https = 0;
    int is_unix = backend_parse_unix(copied, NULL, NULL, &path_start, &https);
    if (is_unix < 0) {
        return 0;
    }
    char logical[CLIENT_URL + 1];
    const char *check_url = copied;
    if (is_unix > 0) {
        if (!backend_logical_unix_url(copied, path_start, https, logical)) {
            return 0;
        }
        check_url = logical;
    }
    if (!silly_curl_ready()) {
        return 0;
    }
    CURLU *parsed = curl_url();
    if (!parsed) {
        return 0;
    }
    CURLUcode result = curl_url_set(parsed, CURLUPART_URL, check_url, CURLU_DISALLOW_USER);
    char *host = NULL;
    int valid = result == CURLUE_OK &&
                curl_url_get(parsed, CURLUPART_HOST, &host, 0) == CURLUE_OK && host && host[0];
    curl_free(host);
    curl_url_cleanup(parsed);
    return valid;
}

static void backend_destroy(struct backend_pool *pool) {
    if (!pool) {
        return;
    }
    free(pool->urls);
    free(pool->unix_paths);
    free(pool->offsets);
    free(pool->name);
    free(pool->lengths);
    free(pool->authorities);
    free(pool->unix_offsets);
    free(pool->unix_lengths);
    free(pool->weights);
    free(pool->leases);
    free(pool);
}

typedef struct {
    size_t name_length;
    size_t url_bytes;
    size_t unix_bytes;
    size_t count;
} BackendStorage;

static struct backend_pool *backend_storage(BackendStorage sizes) {
    struct backend_pool *pool = calloc(1, sizeof *pool);
    if (!pool) {
        return NULL;
    }
    atomic_init(&pool->sockets, 0);
    pool->name = calloc(sizes.name_length + 1, 1);
    pool->urls = calloc(sizes.url_bytes, 1);
    pool->unix_paths = calloc(sizes.unix_bytes ? sizes.unix_bytes : 1, 1);
    pool->offsets = calloc(sizes.count, sizeof *pool->offsets);
    pool->lengths = calloc(sizes.count, sizeof *pool->lengths);
    pool->authorities = calloc(sizes.count, sizeof *pool->authorities);
    pool->unix_offsets = calloc(sizes.count, sizeof *pool->unix_offsets);
    pool->unix_lengths = calloc(sizes.count, sizeof *pool->unix_lengths);
    pool->weights = calloc(sizes.count, sizeof *pool->weights);
    pool->leases = calloc(sizes.count, sizeof *pool->leases);
    if (!pool->name || !pool->urls || !pool->unix_paths || !pool->offsets || !pool->lengths ||
        !pool->authorities || !pool->unix_offsets || !pool->unix_lengths || !pool->weights ||
        !pool->leases) {
        backend_destroy(pool);
        return NULL;
    }
    return pool;
}

static size_t backend_origin_key(const char *url, char *origin) {
    size_t url_length = strlen(url);
    size_t scheme_length;
    const char *scheme;
    if (!strncasecmp(url, "http://", 7)) {
        scheme = "http://";
        scheme_length = 7;
    } else if (!strncasecmp(url, "https://", 8)) {
        scheme = "https://";
        scheme_length = 8;
    } else {
        return 0;
    }
    size_t unix_start = 0;
    size_t unix_len = 0;
    size_t unix_path_start = 0;
    int unix_https = 0;
    int is_unix =
        backend_parse_unix(url, &unix_start, &unix_len, &unix_path_start, &unix_https);
    if (is_unix < 0) {
        return 0;
    }
    if (is_unix > 0) {
        size_t key_len = scheme_length + 6 + unix_len + 1;
        if (key_len > CLIENT_URL) {
            return 0;
        }
        memcpy(origin, scheme, scheme_length);
        memcpy(origin + scheme_length, "[unix:", 6);
        memcpy(origin + scheme_length + 6, url + unix_start, unix_len);
        origin[key_len - 1] = ']';
        origin[key_len] = 0;
        return key_len;
    }
    size_t authority_end = scheme_length;
    size_t host_start = scheme_length;
    while (authority_end < url_length && url[authority_end] != '/' && url[authority_end] != '?' &&
           url[authority_end] != '#') {
        if ((uint8_t)url[authority_end] < 33) {
            return 0;
        }
        if (url[authority_end] == '@') {
            host_start = authority_end + 1;
        }
        ++authority_end;
    }
    if (host_start >= authority_end) {
        return 0;
    }
    memcpy(origin, scheme, scheme_length);
    size_t origin_length = scheme_length;
    for (size_t i = scheme_length; i < host_start; ++i) {
        origin[origin_length++] = url[i];
    }
    for (size_t i = host_start; i < authority_end; ++i) {
        origin[origin_length++] = (char)tolower((unsigned char)url[i]);
    }
    origin[origin_length] = 0;
    return origin_length;
}

static size_t backend_direct_index(void) {
    if (client_pool.direct_backend_count < CLIENT_SLOTS) {
        return client_pool.direct_backend_count;
    }
    for (size_t i = 0; i < client_pool.direct_backend_count; ++i) {
        struct backend_pool *candidate = client_pool.direct_backends[i];
        if (candidate && (candidate->direct_refs || candidate->leased || candidate->sockets)) {
            continue;
        }
        backend_destroy(candidate);
        client_pool.direct_backends[i] = NULL;
        return i;
    }
    return CLIENT_SLOTS;
}

static struct backend_pool *backend_direct_origin(const char *url) {
    char origin[CLIENT_URL + 1];
    size_t origin_length = backend_origin_key(url, origin);
    if (!origin_length) {
        return NULL;
    }
    for (size_t i = 0; i < client_pool.direct_backend_count; ++i) {
        struct backend_pool *pool = client_pool.direct_backends[i];
        if (pool && strlen(pool->name) == origin_length &&
            !memcmp(pool->name, origin, origin_length)) {
            return pool;
        }
    }
    size_t owner_index = backend_direct_index();
    if (owner_index >= CLIENT_SLOTS) {
        return NULL;
    }
    size_t unix_start = 0;
    size_t unix_len = 0;
    size_t unix_path_start = 0;
    int unix_https = 0;
    int is_unix = backend_parse_unix(origin, &unix_start, &unix_len, &unix_path_start, &unix_https);
    size_t logical_len = origin_length;
    char logical_origin[CLIENT_URL + 1];
    const char *stored_origin = origin;
    if (is_unix > 0) {
        if (!backend_logical_unix_url(origin, unix_path_start, unix_https, logical_origin)) {
            return NULL;
        }
        stored_origin = logical_origin;
        logical_len = strlen(logical_origin);
    }
    struct backend_pool *pool = backend_storage((BackendStorage){ .name_length = origin_length,
        .url_bytes = logical_len + 2,
        .unix_bytes = is_unix > 0 ? unix_len + 1 : 0,
        .count = 1 });
    if (!pool) {
        return NULL;
    }
    memcpy(pool->name, origin, origin_length);
    memcpy(pool->urls, stored_origin, logical_len);
    pool->count = 1;
    pool->offsets[0] = 0;
    pool->lengths[0] = logical_len;
    pool->authorities[0] = logical_len;
    if (is_unix > 0) {
        memcpy(pool->unix_paths, origin + unix_start, unix_len);
        pool->unix_offsets[0] = 0;
        pool->unix_lengths[0] = unix_len;
    }
    pool->weights[0] = 1;
    client_pool.direct_backends[owner_index] = pool;
    if (owner_index == client_pool.direct_backend_count) {
        ++client_pool.direct_backend_count;
    }
    return pool;
}

static struct backend_pool *backend_allocate(
    client_bytes name, client_bytes urls, client_ints fields, int64_t count) {
    struct backend_pool *pool = backend_storage((BackendStorage){ .name_length = (size_t)name.len,
        .url_bytes = (size_t)(urls.len + count),
        .unix_bytes = (size_t)(urls.len + count),
        .count = (size_t)count });
    if (!pool) {
        return NULL;
    }
    pool->count = count;
    pool->mode = fields.data[0];
    memcpy(pool->name, name.data, (size_t)name.len);
    size_t source = 0;
    size_t target = 0;
    size_t unix_target = 0;
    for (int64_t i = 0; i < count; ++i) {
        size_t length = (size_t)fields.data[1 + 2 * i];
        char raw[CLIENT_URL + 1];
        if (length > CLIENT_URL) {
            backend_destroy(pool);
            return NULL;
        }
        memcpy(raw, urls.data + source, length);
        raw[length] = 0;
        size_t unix_start = 0;
        size_t unix_len = 0;
        size_t unix_path_start = 0;
        int unix_https = 0;
        int is_unix =
            backend_parse_unix(raw, &unix_start, &unix_len, &unix_path_start, &unix_https);
        if (is_unix < 0) {
            backend_destroy(pool);
            return NULL;
        }
        char *url = pool->urls + target;
        if (is_unix > 0) {
            char logical[CLIENT_URL + 1];
            if (!backend_logical_unix_url(raw, unix_path_start, unix_https, logical)) {
                backend_destroy(pool);
                return NULL;
            }
            size_t logical_len = strlen(logical);
            memcpy(url, logical, logical_len);
            pool->offsets[i] = target;
            pool->lengths[i] = logical_len;
            pool->authorities[i] = unix_https ? 17 : 16;
            memcpy(pool->unix_paths + unix_target, raw + unix_start, unix_len);
            pool->unix_offsets[i] = unix_target;
            pool->unix_lengths[i] = unix_len;
            unix_target += unix_len + 1;
            target += logical_len + 1;
        } else {
            memcpy(url, raw, length);
            pool->offsets[i] = target;
            pool->lengths[i] = length;
            size_t scheme_length = 7;
            if (url[4] == 's') {
                scheme_length = 8;
            }
            const char *path = strchr(url + scheme_length, '/');
            pool->authorities[i] = length;
            if (path) {
                pool->authorities[i] = (size_t)(path - url);
            }
            target += length + 1;
        }
        pool->weights[i] = fields.data[2 + 2 * i];
        source += length;
    }
    return pool;
}

static int64_t backend_spec_count(client_bytes name, client_bytes urls, client_ints fields) {
    if (!name.data || name.len < 1 || name.len > 64 || !urls.data || urls.len < 1 ||
        urls.len > 262144 || !fields.data || fields.len < 3 || fields.len > 129 ||
        fields.len % 2 == 0 || fields.data[0] < 0 || fields.data[0] > 1) {
        return -C_INVALID;
    }
    int64_t count = (fields.len - 1) / 2;
    int64_t offset = 0;
    for (int64_t i = 0; i < count; ++i) {
        int64_t length = fields.data[1 + 2 * i];
        int64_t weight = fields.data[2 + 2 * i];
        if (length < 8 || length > CLIENT_URL || length > urls.len - offset || weight < 1 ||
            weight > 256) {
            return -C_INVALID;
        }
        const uint8_t *url = urls.data + offset;
        if (memcmp(url, "http://", 7) != 0 && (length < 9 || memcmp(url, "https://", 8) != 0)) {
            return -C_INVALID;
        }
        offset += length;
    }
    if (offset != urls.len) {
        return -C_INVALID;
    }
    return count;
}

int64_t silly_client_register_pool(
    int64_t epoch, client_bytes name, client_bytes urls, client_ints fields) {
    int64_t count = backend_spec_count(name, urls, fields);
    if (count < 0) {
        return count;
    }
    pthread_mutex_lock(&client_lock);
    if (!epoch || epoch != client_pool.epoch || client_pool.stopping) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    if (client_pool.backend_count >= 64 || (size_t)count > 1024 - client_pool.backend_members ||
        (size_t)(name.len + urls.len) > 262144 - client_pool.backend_bytes) {
        pthread_mutex_unlock(&client_lock);
        return -C_LIMIT;
    }
    for (size_t i = 0; i < client_pool.backend_count; ++i) {
#ifdef SILLY_CLIENT_POOL_METRICS
        ++client_pool.metrics_names;
#endif
        if (strlen(client_pool.backends[i]->name) == (size_t)name.len &&
            !memcmp(client_pool.backends[i]->name, name.data, (size_t)name.len)) {
            pthread_mutex_unlock(&client_lock);
            return -C_INVALID;
        }
    }
    struct backend_pool *pool = backend_allocate(name, urls, fields, count);
    if (!pool) {
        pthread_mutex_unlock(&client_lock);
        return -C_INTERNAL;
    }
    if (!client_pool.suffix_storage) {
        client_pool.suffix_storage = calloc((size_t)client_pool.capacity, CLIENT_URL + 1);
        if (!client_pool.suffix_storage) {
            backend_destroy(pool);
            pthread_mutex_unlock(&client_lock);
            return -C_INTERNAL;
        }
    }
    client_pool.backends[client_pool.backend_count++] = pool;
    client_pool.backend_members += (size_t)count;
    client_pool.backend_bytes += (size_t)(name.len + urls.len);
    int64_t id = (int64_t)client_pool.backend_count;
    pthread_mutex_unlock(&client_lock);
    return id;
}

int64_t silly_client_pool_test_metrics(int64_t epoch, client_ints output) {
#ifdef SILLY_CLIENT_POOL_METRICS
    if (!output.data || output.len < 12) {
        return -C_INVALID;
    }
    pthread_mutex_lock(&client_lock);
    if (!epoch || epoch != client_pool.epoch) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    output.data[0] = (int64_t)client_pool.backend_count;
    output.data[1] = (int64_t)client_pool.backend_bytes;
    output.data[2] = client_pool.metrics_validations;
    output.data[3] = client_pool.metrics_names;
    output.data[4] = client_pool.metrics_fresh;
    output.data[5] = client_pool.metrics_idle;
    output.data[6] = client_pool.metrics_events;
    output.data[7] = client_pool.metrics_peak_upload;
    output.data[8] = sizeof(struct client_slot);
    output.data[9] = sizeof(struct client_pool);
    output.data[10] = 0;
    if (client_pool.suffix_storage) {
        output.data[10] = client_pool.capacity * (CLIENT_URL + 1);
    }
    output.data[11] = atomic_load(&client_pool.metrics_sockets);
    if (output.len >= 16) {
        output.data[12] = client_pool.metrics_grants;
        output.data[13] = client_pool.metrics_pregrant_retry;
        output.data[14] = client_pool.metrics_postgrant_failure;
        output.data[15] = client_pool.metrics_idle_miss;
    }
    if (output.len >= 18) {
        output.data[16] = atomic_load(&client_pool.metrics_peak_idle);
        output.data[17] = atomic_load(&client_pool.metrics_peak_backend_sockets);
    }
    pthread_mutex_unlock(&client_lock);
    return 1;
#else
    (void)epoch;
    (void)output;
    return -1;
#endif
}
