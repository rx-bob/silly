static uint8_t client_h2_select_mode(
    int is_https, int64_t ratio, int force_cleartext, int64_t *acc) {
    if (ratio <= 0) {
        return CLIENT_HTTP_VER_1_1;
    }
    if (!is_https) {
        if (ratio == 100 && force_cleartext) {
            return CLIENT_HTTP_VER_2_PRIOR_KNOWLEDGE;
        }
        return CLIENT_HTTP_VER_1_1;
    }
    if (ratio >= 100) {
        return CLIENT_HTTP_VER_2TLS;
    }
    *acc += ratio;
    if (*acc >= 100) {
        *acc -= 100;
        return CLIENT_HTTP_VER_2TLS;
    }
    return CLIENT_HTTP_VER_1_1;
}

#ifndef CLIENT_H2_TEST_NO_CURL
static void client_h2_share_lock(
    CURL *handle, curl_lock_data data, curl_lock_access access, void *userptr) {
    (void)handle;
    (void)data;
    (void)access;
    struct client_h2_session *sess = userptr;
    pthread_mutex_lock(&sess->lock);
}

static void client_h2_share_unlock(CURL *handle, curl_lock_data data, void *userptr) {
    (void)handle;
    (void)data;
    struct client_h2_session *sess = userptr;
    pthread_mutex_unlock(&sess->lock);
}

static CURLSH *client_h2_create_share(struct client_h2_session *sess) {
    CURLSH *share = curl_share_init();
    if (!share) {
        return NULL;
    }
    if (curl_share_setopt(share, CURLSHOPT_LOCKFUNC, client_h2_share_lock) != CURLSHE_OK ||
        curl_share_setopt(share, CURLSHOPT_UNLOCKFUNC, client_h2_share_unlock) != CURLSHE_OK ||
        curl_share_setopt(share, CURLSHOPT_USERDATA, sess) != CURLSHE_OK ||
        curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT) != CURLSHE_OK ||
        curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION) != CURLSHE_OK) {
        curl_share_cleanup(share);
        return NULL;
    }
    return share;
}

static void client_h2_destroy_share(CURLSH *share) {
    if (share) {
        curl_share_cleanup(share);
    }
}
#else
static void *client_h2_create_share(struct client_h2_session *sess) {
    return sess;
}

static void client_h2_destroy_share(void *share) {
    (void)share;
}
#endif

static void client_h2_retire_session(
    struct client_h2_session_table *table, struct client_h2_session *sess) {
    if (!sess->in_use) {
        return;
    }
    if (sess->protocol != CLIENT_H2_PROTO_DEAD) {
        sess->protocol = CLIENT_H2_PROTO_DEAD;
        if (table->sessions_live > 0) {
            --table->sessions_live;
        }
    }
    if (sess->refs > 0) {
        return;
    }
    client_h2_destroy_share(sess->share);
    sess->share = NULL;
    if (sess->lock_ready) {
        pthread_mutex_destroy(&sess->lock);
        sess->lock_ready = 0;
    }
    sess->in_use = 0;
    sess->id = 0;
}

static struct client_h2_session_table *client_h2_table_ensure(
    struct client_h2_session_table **slot, int32_t capacity) {
    if (*slot) {
        return *slot;
    }
    struct client_h2_session_table *table = calloc(1, sizeof *table);
    if (!table) {
        return NULL;
    }
    if (pthread_mutex_init(&table->lock, NULL) != 0) {
        free(table);
        return NULL;
    }
    table->capacity =
        (capacity > 0 && capacity <= CLIENT_H2_MAX_SESSIONS) ? capacity : CLIENT_H2_MAX_SESSIONS;
    *slot = table;
    return table;
}

static void client_h2_table_destroy(struct client_h2_session_table **slot) {
    struct client_h2_session_table *table = *slot;
    if (!table) {
        return;
    }
    *slot = NULL;
    for (int32_t i = 0; i < table->capacity; ++i) {
        struct client_h2_session *sess = &table->sessions[i];
        sess->refs = 0;
        sess->active_streams = 0;
        client_h2_retire_session(table, sess);
    }
    pthread_mutex_destroy(&table->lock);
    free(table);
}

static int client_h2_session_matches(
    const struct client_h2_session *sess, const struct client_h2_acquire_req *req) {
    return sess->in_use && sess->protocol != CLIENT_H2_PROTO_DEAD &&
           sess->backend == req->backend && sess->member == req->member &&
           sess->tls_verify_id == req->tls_verify_id &&
           sess->force_cleartext == req->force_cleartext &&
           strncmp(sess->origin, req->origin, CLIENT_H2_ORIGIN_MAX) == 0;
}

static int32_t client_h2_session_acquire(
    struct client_h2_session_table *table, const struct client_h2_acquire_req *req) {
    if (!table || !req || !req->origin || req->max_streams < 1) {
        return 0;
    }
    pthread_mutex_lock(&table->lock);
    int saw_full = 0;
    struct client_h2_session *free_slot = NULL;
    struct client_h2_session *oldest_idle = NULL;
    for (int32_t i = 0; i < table->capacity; ++i) {
        struct client_h2_session *sess = &table->sessions[i];
        if (!sess->in_use) {
            if (!free_slot) {
                free_slot = sess;
            }
            continue;
        }
        if (sess->active_streams == 0 && sess->refs == 0 &&
            (sess->protocol == CLIENT_H2_PROTO_DEAD || sess->forbid_idle ||
                (sess->idle_expires_ms >= 0 && req->now_ms >= sess->idle_expires_ms))) {
            client_h2_retire_session(table, sess);
            if (!free_slot) {
                free_slot = sess;
            }
            continue;
        }
        if (sess->active_streams == 0 && sess->refs == 0 &&
            (!oldest_idle || sess->idle_released_ms < oldest_idle->idle_released_ms)) {
            oldest_idle = sess;
        }
        if (!client_h2_session_matches(sess, req)) {
            continue;
        }
        int32_t cap = sess->max_streams;
        if (req->max_streams < cap) {
            cap = req->max_streams;
        }
        if (sess->protocol == CLIENT_H2_PROTO_H1_FALLBACK) {
            cap = 1;
        }
        if (sess->active_streams >= cap) {
            saw_full = 1;
            continue;
        }
        if (sess->active_streams > 0) {
            ++table->streams_multiplexed;
        }
        ++sess->active_streams;
        ++sess->refs;
        sess->idle_released_ms = -1;
        sess->idle_expires_ms = -1;
        if (req->forbid_idle) {
            sess->forbid_idle = 1;
        }
        int32_t id = sess->id;
        pthread_mutex_unlock(&table->lock);
        return id;
    }
    if (!free_slot && oldest_idle) {
        client_h2_retire_session(table, oldest_idle);
        free_slot = oldest_idle;
    }
    if (!free_slot) {
        pthread_mutex_unlock(&table->lock);
        return 0;
    }
    memset(free_slot, 0, sizeof *free_slot);
    if (pthread_mutex_init(&free_slot->lock, NULL) != 0) {
        pthread_mutex_unlock(&table->lock);
        return 0;
    }
    free_slot->lock_ready = 1;
    free_slot->share = client_h2_create_share(free_slot);
    if (!free_slot->share) {
        pthread_mutex_destroy(&free_slot->lock);
        free_slot->lock_ready = 0;
        pthread_mutex_unlock(&table->lock);
        return 0;
    }
    int32_t idx = (int32_t)(free_slot - table->sessions);
    free_slot->id = idx + 1;
    free_slot->in_use = 1;
    free_slot->backend = req->backend;
    free_slot->member = req->member;
    snprintf(free_slot->origin, CLIENT_H2_ORIGIN_MAX, "%s", req->origin);
    free_slot->tls_verify_id = req->tls_verify_id;
    free_slot->force_cleartext = req->force_cleartext;
    free_slot->protocol = CLIENT_H2_PROTO_UNKNOWN;
    free_slot->forbid_idle = req->forbid_idle ? 1 : 0;
    free_slot->max_streams = req->max_streams;
    free_slot->active_streams = 1;
    free_slot->refs = 1;
    free_slot->idle_released_ms = -1;
    free_slot->idle_expires_ms = -1;
    ++table->sessions_live;
    ++table->sessions_created;
    if (saw_full) {
        ++table->session_overflows;
    }
    int32_t id = free_slot->id;
    pthread_mutex_unlock(&table->lock);
    return id;
}

static struct client_h2_session *client_h2_session_lookup(
    struct client_h2_session_table *table, int32_t id) {
    if (!table || id <= 0 || id > table->capacity) {
        return NULL;
    }
    struct client_h2_session *sess = &table->sessions[id - 1];
    return sess->in_use ? sess : NULL;
}

static void client_h2_session_release(struct client_h2_session_table *table, int32_t id,
    uint8_t actual_ver, int ok, int64_t keepalive_ms, int64_t now_ms) {
    if (!table || id <= 0 || id > table->capacity) {
        return;
    }
    pthread_mutex_lock(&table->lock);
    struct client_h2_session *sess = &table->sessions[id - 1];
    if (!sess->in_use) {
        pthread_mutex_unlock(&table->lock);
        return;
    }
    if (actual_ver == CLIENT_ACTUAL_HTTP_2) {
        sess->protocol = CLIENT_H2_PROTO_H2;
        ++table->h2_requests;
    } else if (actual_ver == CLIENT_ACTUAL_HTTP_1_1 || actual_ver == CLIENT_ACTUAL_HTTP_1_0) {
        if (sess->protocol != CLIENT_H2_PROTO_H1_FALLBACK) {
            ++table->h1_fallbacks;
        }
        sess->protocol = CLIENT_H2_PROTO_H1_FALLBACK;
        sess->max_streams = 1;
    } else if (!ok) {
        sess->protocol = CLIENT_H2_PROTO_DEAD;
    }
    if (sess->active_streams > 0) {
        --sess->active_streams;
    }
    if (sess->refs > 0) {
        --sess->refs;
    }
    if (sess->active_streams == 0) {
        if (sess->forbid_idle || sess->protocol == CLIENT_H2_PROTO_DEAD || keepalive_ms <= 0) {
            client_h2_retire_session(table, sess);
        } else {
            sess->idle_released_ms = now_ms;
            sess->idle_expires_ms = now_ms + keepalive_ms;
        }
    }
    pthread_mutex_unlock(&table->lock);
}

static void client_h2_session_expire_idle(
    struct client_h2_session_table *table, int64_t now_ms) {
    if (!table) {
        return;
    }
    pthread_mutex_lock(&table->lock);
    for (int32_t i = 0; i < table->capacity; ++i) {
        struct client_h2_session *sess = &table->sessions[i];
        if (!sess->in_use || sess->active_streams > 0 || sess->refs > 0) {
            continue;
        }
        if (sess->protocol == CLIENT_H2_PROTO_DEAD || sess->forbid_idle ||
            (sess->idle_expires_ms >= 0 && now_ms >= sess->idle_expires_ms)) {
            client_h2_retire_session(table, sess);
        }
    }
    pthread_mutex_unlock(&table->lock);
}
