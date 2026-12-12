#define CLIENT_TLS_TOMBSTONE ((struct client_tls_share_box *)(uintptr_t)1)

struct client_tls_share_box {
    CURLSH *share;
    pthread_mutex_t lock;
    int32_t refs;
    int64_t created_ms;
    int32_t policy_id;
    uint64_t policy_gen;
    int32_t slab_index;
    uint8_t populated;
    uint8_t in_table;
    uint64_t hash;
    char *origin;
    struct client_tls_share_box *lru_prev;
    struct client_tls_share_box *lru_next;
};

struct client_tls_policy_partition {
    uint64_t generation;
    struct client_tls_share_box **buckets;
    size_t bucket_cap;
    size_t count;
    size_t tombstones;
    struct client_tls_share_box *lru_head;
    struct client_tls_share_box *lru_tail;
};

struct client_tls_session_cache {
    pthread_mutex_t lock;
    struct client_tls_policy_partition partitions[CLIENT_TLS_POLICY_MAX];
    struct client_tls_share_box **boxes;
    size_t boxes_cap;
    int64_t cache_lookups;
    int64_t cache_hits;
    int64_t cache_misses;
    int64_t cache_evictions;
    int64_t cache_expiries;
    int64_t entries_live;
};

static void client_tls_share_lock(
    CURL *handle, curl_lock_data data, curl_lock_access access, void *userptr) {
    (void)handle;
    (void)data;
    (void)access;
    struct client_tls_share_box *box = (struct client_tls_share_box *)userptr;
    pthread_mutex_lock(&box->lock);
}

static void client_tls_share_unlock(CURL *handle, curl_lock_data data, void *userptr) {
    (void)handle;
    (void)data;
    struct client_tls_share_box *box = (struct client_tls_share_box *)userptr;
    pthread_mutex_unlock(&box->lock);
}

static uint64_t client_tls_hash_str(const char *s) {
    uint64_t h = UINT64_C(14695981039346656037);
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        h ^= (uint64_t)*p;
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static int client_tls_extract_origin(const char *url, char *out, size_t cap) {
    if (!url || strncasecmp(url, "https://", 8) != 0) {
        return 0;
    }
    const char *auth = url + 8;
    const char *end = auth;
    while (*end && *end != '/' && *end != '?' && *end != '#') {
        ++end;
    }
    if (end == auth) {
        return 0;
    }
    int has_port = 0;
    size_t auth_len = (size_t)(end - auth);
    if (*auth == '[') {
        const char *close = (const char *)memchr(auth, ']', auth_len);
        if (!close) {
            return 0;
        }
        has_port = (close + 1 < end && close[1] == ':');
    } else {
        has_port = (memchr(auth, ':', auth_len) != NULL);
    }
    size_t pos = 8 + auth_len;
    size_t needed = pos + (has_port ? 0 : 4) + 1;
    if (needed > cap) {
        return 0;
    }
    memcpy(out, "https://", 8);
    for (size_t i = 0; i < auth_len; ++i) {
        unsigned char c = (unsigned char)auth[i];
        out[8 + i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : (char)c;
    }
    if (!has_port) {
        memcpy(out + pos, ":443", 4);
        pos += 4;
    }
    out[pos] = '\0';
    return 1;
}

static void client_tls_lru_unlink(
    struct client_tls_policy_partition *part, struct client_tls_share_box *box) {
    if (box->lru_prev) {
        box->lru_prev->lru_next = box->lru_next;
    } else if (part->lru_head == box) {
        part->lru_head = box->lru_next;
    }
    if (box->lru_next) {
        box->lru_next->lru_prev = box->lru_prev;
    } else if (part->lru_tail == box) {
        part->lru_tail = box->lru_prev;
    }
    box->lru_prev = NULL;
    box->lru_next = NULL;
}

static void client_tls_lru_push_front(
    struct client_tls_policy_partition *part, struct client_tls_share_box *box) {
    box->lru_prev = NULL;
    box->lru_next = part->lru_head;
    if (part->lru_head) {
        part->lru_head->lru_prev = box;
    } else {
        part->lru_tail = box;
    }
    part->lru_head = box;
}

static void client_tls_box_unref_locked(
    struct client_tls_session_cache *cache, struct client_tls_share_box *box) {
    if (!box || --box->refs > 0) {
        return;
    }
    if (box->slab_index > 0 && (size_t)box->slab_index < cache->boxes_cap) {
        cache->boxes[box->slab_index] = NULL;
    }
    if (box->share) {
        curl_share_cleanup(box->share);
        box->share = NULL;
    }
    pthread_mutex_destroy(&box->lock);
    free(box->origin);
    free(box);
}

static int client_tls_partition_rehash(struct client_tls_policy_partition *part, size_t new_cap) {
    struct client_tls_share_box **nb = (struct client_tls_share_box **)calloc(new_cap, sizeof *nb);
    if (!nb) {
        return 0;
    }
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < part->bucket_cap; ++i) {
        struct client_tls_share_box *b = part->buckets[i];
        if (!b || b == CLIENT_TLS_TOMBSTONE) {
            continue;
        }
        size_t idx = (size_t)b->hash & mask;
        while (nb[idx]) {
            idx = (idx + 1) & mask;
        }
        nb[idx] = b;
    }
    free((void *)part->buckets);
    part->buckets = nb;
    part->bucket_cap = new_cap;
    part->tombstones = 0;
    return 1;
}

static void client_tls_set_slot_out(size_t *slot_out, size_t val) {
    if (slot_out) {
        *slot_out = val;
    }
}

static struct client_tls_share_box *client_tls_partition_find(
    struct client_tls_policy_partition *part, const char *origin, uint64_t hash, size_t *slot_out) {
    if (!part->bucket_cap) {
        return NULL;
    }
    size_t mask = part->bucket_cap - 1;
    size_t idx = (size_t)hash & mask;
    size_t first_tomb = (size_t)-1;
    for (size_t step = 0; step < part->bucket_cap; ++step) {
        struct client_tls_share_box *b = part->buckets[idx];
        if (!b) {
            client_tls_set_slot_out(slot_out, (first_tomb != (size_t)-1) ? first_tomb : idx);
            return NULL;
        }
        if (b == CLIENT_TLS_TOMBSTONE) {
            if (first_tomb == (size_t)-1) {
                first_tomb = idx;
            }
        } else if (b->hash == hash && strcmp(b->origin, origin) == 0) {
            client_tls_set_slot_out(slot_out, idx);
            return b;
        }
        idx = (idx + 1) & mask;
    }
    client_tls_set_slot_out(slot_out, first_tomb);
    return NULL;
}

static void client_tls_partition_remove_locked(struct client_tls_session_cache *cache,
    struct client_tls_policy_partition *part, struct client_tls_share_box *box) {
    if (!box->in_table) {
        return;
    }
    size_t idx = 0;
    if (client_tls_partition_find(part, box->origin, box->hash, &idx) == box) {
        part->buckets[idx] = CLIENT_TLS_TOMBSTONE;
        ++part->tombstones;
    }
    client_tls_lru_unlink(part, box);
    box->in_table = 0;
    --part->count;
    --cache->entries_live;
    client_tls_box_unref_locked(cache, box);
}

static void client_tls_partition_flush_locked(
    struct client_tls_session_cache *cache, struct client_tls_policy_partition *part) {
    struct client_tls_share_box *cur = part->lru_head;
    while (cur) {
        struct client_tls_share_box *next = cur->lru_next;
        cur->lru_prev = NULL;
        cur->lru_next = NULL;
        if (cur->in_table) {
            cur->in_table = 0;
            --cache->entries_live;
        }
        client_tls_box_unref_locked(cache, cur);
        cur = next;
    }
    part->lru_head = NULL;
    part->lru_tail = NULL;
    free((void *)part->buckets);
    part->buckets = NULL;
    part->bucket_cap = 0;
    part->count = 0;
    part->tombstones = 0;
    part->generation = 0;
}

static int32_t client_tls_alloc_slab_locked(
    struct client_tls_session_cache *cache, struct client_tls_share_box *box) {
    for (size_t i = 1; i < cache->boxes_cap; ++i) {
        if (!cache->boxes[i]) {
            cache->boxes[i] = box;
            box->slab_index = (int32_t)i;
            return (int32_t)i;
        }
    }
    size_t new_cap = cache->boxes_cap ? cache->boxes_cap * 2 : 64;
    struct client_tls_share_box **nb =
        (struct client_tls_share_box **)realloc((void *)cache->boxes, new_cap * sizeof *nb);
    if (!nb) {
        return 0;
    }
    memset((void *)(nb + cache->boxes_cap), 0, (new_cap - cache->boxes_cap) * sizeof *nb);
    size_t idx = cache->boxes_cap ? cache->boxes_cap : 1;
    cache->boxes = nb;
    cache->boxes_cap = new_cap;
    cache->boxes[idx] = box;
    box->slab_index = (int32_t)idx;
    return (int32_t)idx;
}

static struct client_tls_share_box *client_tls_box_create_locked(
    struct client_tls_session_cache *cache, int32_t policy_id, uint64_t policy_gen,
    const char *origin, uint64_t hash, int64_t now_ms) {
    struct client_tls_share_box *box = (struct client_tls_share_box *)calloc(1, sizeof *box);
    if (!box) {
        return NULL;
    }
    if (pthread_mutex_init(&box->lock, NULL) != 0) {
        free(box);
        return NULL;
    }
    size_t olen = strlen(origin);
    box->origin = (char *)malloc(olen + 1);
    if (!box->origin) {
        goto fail_mutex;
    }
    memcpy(box->origin, origin, olen + 1);
    box->share = curl_share_init();
    if (!box->share ||
        curl_share_setopt(box->share, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION) != CURLSHE_OK ||
        curl_share_setopt(box->share, CURLSHOPT_LOCKFUNC, client_tls_share_lock) != CURLSHE_OK ||
        curl_share_setopt(box->share, CURLSHOPT_UNLOCKFUNC, client_tls_share_unlock) !=
            CURLSHE_OK ||
        curl_share_setopt(box->share, CURLSHOPT_USERDATA, box) != CURLSHE_OK ||
        !client_tls_alloc_slab_locked(cache, box)) {
        goto fail_share;
    }
    box->refs = 2;
    box->created_ms = now_ms;
    box->policy_id = policy_id;
    box->policy_gen = policy_gen;
    box->hash = hash;
    return box;

fail_share:
    if (box->share) {
        curl_share_cleanup(box->share);
    }
    free(box->origin);
fail_mutex:
    pthread_mutex_destroy(&box->lock);
    free(box);
    return NULL;
}

static struct client_tls_session_cache *client_tls_cache_lazy_init(
    struct client_tls_session_cache **cache_ptr) {
    if (*cache_ptr) {
        return *cache_ptr;
    }
    struct client_tls_session_cache *c = (struct client_tls_session_cache *)calloc(1, sizeof *c);
    if (!c) {
        return NULL;
    }
    if (pthread_mutex_init(&c->lock, NULL) != 0) {
        free(c);
        return NULL;
    }
    *cache_ptr = c;
    return c;
}

static int32_t client_tls_cache_lookup_locked(struct client_tls_session_cache *cache,
    struct client_tls_policy_partition *part, const struct client_tls_policy *policy,
    const char *origin, uint64_t hash, int64_t now_ms) {
    struct client_tls_share_box *found = client_tls_partition_find(part, origin, hash, NULL);
    if (!found) {
        return 0;
    }
    if (now_ms >= found->created_ms + policy->lifetime_ms) {
        ++cache->cache_expiries;
        client_tls_partition_remove_locked(cache, part, found);
        return 0;
    }
    client_tls_lru_unlink(part, found);
    client_tls_lru_push_front(part, found);
    if (found->populated) {
        ++cache->cache_hits;
    } else {
        ++cache->cache_misses;
    }
    ++found->refs;
    return found->slab_index;
}

static int client_tls_cache_prepare_bucket_locked(struct client_tls_session_cache *cache,
    struct client_tls_policy_partition *part, int64_t capacity) {
    while (part->count >= (size_t)capacity && part->lru_tail) {
        ++cache->cache_evictions;
        client_tls_partition_remove_locked(cache, part, part->lru_tail);
    }
    if (!part->bucket_cap || (part->count + part->tombstones + 1) * 2 > part->bucket_cap) {
        size_t next_cap = part->bucket_cap ? part->bucket_cap * 2 : 16;
        if (part->tombstones > part->count && part->bucket_cap >= 16) {
            next_cap = part->bucket_cap;
        }
        if (!client_tls_partition_rehash(part, next_cap)) {
            return 0;
        }
    }
    return 1;
}

static int32_t client_tls_cache_acquire(struct client_tls_session_cache **cache_ptr,
    int32_t policy_id, const struct client_tls_policy *policy, const char *url, int64_t now_ms) {
    char origin[CLIENT_URL + 1];
    if (!policy || policy->cache_mode != CLIENT_TLS_CACHE_ENABLED ||
        !client_tls_extract_origin(url, origin, sizeof origin)) {
        return 0;
    }
    struct client_tls_session_cache *cache = client_tls_cache_lazy_init(cache_ptr);
    if (!cache) {
        return 0;
    }
    uint64_t hash = client_tls_hash_str(origin);
    pthread_mutex_lock(&cache->lock);
    struct client_tls_policy_partition *part = &cache->partitions[policy_id];
    if (part->generation != policy->generation) {
        client_tls_partition_flush_locked(cache, part);
        part->generation = policy->generation;
    }
    ++cache->cache_lookups;
    int32_t hit_idx = client_tls_cache_lookup_locked(cache, part, policy, origin, hash, now_ms);
    if (hit_idx > 0) {
        pthread_mutex_unlock(&cache->lock);
        return hit_idx;
    }
    ++cache->cache_misses;
    if (!client_tls_cache_prepare_bucket_locked(cache, part, policy->capacity)) {
        pthread_mutex_unlock(&cache->lock);
        return 0;
    }
    size_t slot_idx = 0;
    client_tls_partition_find(part, origin, hash, &slot_idx);
    struct client_tls_share_box *box =
        client_tls_box_create_locked(cache, policy_id, policy->generation, origin, hash, now_ms);
    if (!box) {
        pthread_mutex_unlock(&cache->lock);
        return 0;
    }
    if (part->buckets[slot_idx] == CLIENT_TLS_TOMBSTONE) {
        --part->tombstones;
    }
    part->buckets[slot_idx] = box;
    box->in_table = 1;
    ++part->count;
    ++cache->entries_live;
    client_tls_lru_push_front(part, box);
    int32_t sidx = box->slab_index;
    pthread_mutex_unlock(&cache->lock);
    return sidx;
}

static CURLSH *client_tls_cache_box_share(
    struct client_tls_session_cache *cache, int32_t slab_index) {
    if (!cache || slab_index <= 0 || (size_t)slab_index >= cache->boxes_cap ||
        !cache->boxes[slab_index]) {
        return NULL;
    }
    return cache->boxes[slab_index]->share;
}

static void client_tls_cache_mark_result(
    struct client_tls_session_cache *cache, int32_t slab_index, uint8_t succeeded) {
    if (!cache || slab_index <= 0) {
        return;
    }
    pthread_mutex_lock(&cache->lock);
    if ((size_t)slab_index < cache->boxes_cap && cache->boxes[slab_index]) {
        struct client_tls_share_box *box = cache->boxes[slab_index];
        if (succeeded) {
            box->populated = 1;
        } else if (!box->populated && box->in_table) {
            struct client_tls_policy_partition *part = &cache->partitions[box->policy_id];
            if (part->generation == box->policy_gen) {
                client_tls_partition_remove_locked(cache, part, box);
            }
        }
    }
    pthread_mutex_unlock(&cache->lock);
}

static void client_tls_cache_release(struct client_tls_session_cache *cache, int32_t slab_index) {
    if (!cache || slab_index <= 0) {
        return;
    }
    pthread_mutex_lock(&cache->lock);
    if ((size_t)slab_index < cache->boxes_cap && cache->boxes[slab_index]) {
        client_tls_box_unref_locked(cache, cache->boxes[slab_index]);
    }
    pthread_mutex_unlock(&cache->lock);
}

static void client_tls_cache_destroy(struct client_tls_session_cache **cache_ptr) {
    struct client_tls_session_cache *cache = *cache_ptr;
    if (!cache) {
        return;
    }
    pthread_mutex_lock(&cache->lock);
    for (int i = 0; i < CLIENT_TLS_POLICY_MAX; ++i) {
        client_tls_partition_flush_locked(cache, &cache->partitions[i]);
    }
    free((void *)cache->boxes);
    cache->boxes = NULL;
    cache->boxes_cap = 0;
    pthread_mutex_unlock(&cache->lock);
    pthread_mutex_destroy(&cache->lock);
    free(cache);
    *cache_ptr = NULL;
}
