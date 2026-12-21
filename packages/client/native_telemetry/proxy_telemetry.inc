#ifndef SILLY_CLIENT_PROXY_TELEMETRY_INC
#define SILLY_CLIENT_PROXY_TELEMETRY_INC

#define CLIENT_TLS_CACHE_ENTRIES 16

struct client_telemetry_slot {
    uint8_t capture_bytes;
    uint8_t capture_tls;
    uint8_t tls_session_reused;
    uint8_t tls_handshake_seen;
    int64_t req_header_bytes;
    int64_t req_body_bytes;
    int64_t resp_header_bytes;
    int64_t resp_body_bytes;
    char tls_protocol[32];
    char tls_cipher[64];
};

struct client_telemetry_tls_entry {
    char origin[128];
    char tls_protocol[32];
    char tls_cipher[64];
    uint8_t valid;
};

static struct client_telemetry_tls_entry client_telemetry_tls_ring[CLIENT_TLS_CACHE_ENTRIES];
static size_t client_telemetry_tls_ring_next = 0;

static void telemetry_origin_key(const char *url, char *out, size_t cap) {
    if (!url || cap == 0) {
        if (cap > 0) {
            out[0] = '\0';
        }
        return;
    }
    const char *scheme_end = strstr(url, "://");
    const char *start = scheme_end ? scheme_end + 3 : url;
    const char *slash = strchr(start, '/');
    size_t len = slash ? (size_t)(slash - url) : strlen(url);
    if (len >= cap) {
        len = cap - 1;
    }
    memcpy(out, url, len);
    out[len] = '\0';
}

static void telemetry_cache_tls(const char *url, const char *proto, const char *cipher) {
    if (!url || !proto || !proto[0]) {
        return;
    }
    char origin[128];
    telemetry_origin_key(url, origin, sizeof origin);
    if (!origin[0]) {
        return;
    }
    for (size_t i = 0; i < CLIENT_TLS_CACHE_ENTRIES; ++i) {
        if (client_telemetry_tls_ring[i].valid &&
            strcmp(client_telemetry_tls_ring[i].origin, origin) == 0) {
            snprintf(client_telemetry_tls_ring[i].tls_protocol,
                sizeof client_telemetry_tls_ring[i].tls_protocol, "%s", proto);
            snprintf(client_telemetry_tls_ring[i].tls_cipher,
                sizeof client_telemetry_tls_ring[i].tls_cipher, "%s", cipher ? cipher : "");
            return;
        }
    }
    struct client_telemetry_tls_entry *e =
        &client_telemetry_tls_ring[client_telemetry_tls_ring_next++ % CLIENT_TLS_CACHE_ENTRIES];
    e->valid = 1;
    snprintf(e->origin, sizeof e->origin, "%s", origin);
    snprintf(e->tls_protocol, sizeof e->tls_protocol, "%s", proto);
    snprintf(e->tls_cipher, sizeof e->tls_cipher, "%s", cipher ? cipher : "");
}

static void telemetry_lookup_tls(const char *url, struct client_telemetry_slot *t) {
    if (!url || !t || t->tls_protocol[0]) {
        return;
    }
    char origin[128];
    telemetry_origin_key(url, origin, sizeof origin);
    if (!origin[0]) {
        return;
    }
    for (size_t i = 0; i < CLIENT_TLS_CACHE_ENTRIES; ++i) {
        if (client_telemetry_tls_ring[i].valid &&
            strcmp(client_telemetry_tls_ring[i].origin, origin) == 0) {
            snprintf(t->tls_protocol, sizeof t->tls_protocol, "%s",
                client_telemetry_tls_ring[i].tls_protocol);
            snprintf(
                t->tls_cipher, sizeof t->tls_cipher, "%s", client_telemetry_tls_ring[i].tls_cipher);
            return;
        }
    }
}

static struct client_telemetry_slot *telemetry_slot_for(
    struct client_pool *pool, struct client_slot *slot) {
    if (!pool || !pool->telemetry || !slot) {
        return NULL;
    }
    ptrdiff_t idx = slot - pool->slots;
    return (idx >= 0 && idx < CLIENT_SLOTS) ? &pool->telemetry[idx] : NULL;
}

static void telemetry_prepare_slot(
    struct client_pool *pool, struct client_slot *slot, uint64_t flags) {
    uint8_t want_bytes = (flags & (uint64_t)CLIENT_CAPTURE_PROXY_BYTES) != 0;
    uint8_t want_tls = (flags & (uint64_t)CLIENT_CAPTURE_PROXY_TLS) != 0;
    if ((want_bytes || want_tls) && !pool->telemetry) {
        pool->telemetry = calloc(CLIENT_SLOTS, sizeof(struct client_telemetry_slot));
    }
    struct client_telemetry_slot *t = telemetry_slot_for(pool, slot);
    if (!t) {
        return;
    }
    memset(t, 0, sizeof *t);
    t->capture_bytes = want_bytes;
    t->capture_tls = want_tls;
}

static void telemetry_copy_token(const char *src, const char *end, char *dst, size_t cap) {
    size_t len = (size_t)(end - src);
    while (len > 0 && (src[len - 1] == '\r' || src[len - 1] == '\n' || src[len - 1] == ' ')) {
        --len;
    }
    if (len >= cap) {
        len = cap - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void telemetry_debug_text(
    struct client_pool *pool, struct client_slot *slot, const char *data, size_t length) {
    struct client_telemetry_slot *t = telemetry_slot_for(pool, slot);
    if (!t || !t->capture_tls || !data || length == 0) {
        return;
    }
    char line[256];
    size_t copy_len = length < sizeof(line) - 1 ? length : sizeof(line) - 1;
    memcpy(line, data, copy_len);
    line[copy_len] = '\0';

    const char *ssl_prefix = "SSL connection using ";
    const char *pos = strstr(line, ssl_prefix);
    if (pos) {
        const char *proto_start = pos + strlen(ssl_prefix);
        const char *sep = strstr(proto_start, " / ");
        if (sep) {
            pthread_mutex_lock(&client_lock);
            telemetry_copy_token(proto_start, sep, t->tls_protocol, sizeof t->tls_protocol);
            const char *cipher_start = sep + 3;
            const char *cipher_end = cipher_start + strlen(cipher_start);
            telemetry_copy_token(cipher_start, cipher_end, t->tls_cipher, sizeof t->tls_cipher);
            t->tls_handshake_seen = 1;
            telemetry_cache_tls(slot->url, t->tls_protocol, t->tls_cipher);
            pthread_mutex_unlock(&client_lock);
        }
        return;
    }
    if (strstr(line, "SSL re-using session ID") || strstr(line, "Re-using existing connection")) {
        pthread_mutex_lock(&client_lock);
        t->tls_session_reused = 1;
        pthread_mutex_unlock(&client_lock);
    }
}

static void telemetry_record_complete(
    struct client_pool *pool, struct client_slot *slot, long connects) {
    struct client_telemetry_slot *t = telemetry_slot_for(pool, slot);
    if (!t || (!t->capture_bytes && !t->capture_tls)) {
        return;
    }
    if (t->capture_bytes && slot->easy) {
        long req_size = 0;
        long hdr_size = 0;
        curl_off_t ul = 0;
        curl_off_t dl = 0;
        curl_easy_getinfo(slot->easy, CURLINFO_REQUEST_SIZE, &req_size);
        curl_easy_getinfo(slot->easy, CURLINFO_HEADER_SIZE, &hdr_size);
        curl_easy_getinfo(slot->easy, CURLINFO_SIZE_UPLOAD_T, &ul);
        curl_easy_getinfo(slot->easy, CURLINFO_SIZE_DOWNLOAD_T, &dl);
        t->req_header_bytes = req_size > 0 ? (int64_t)req_size : 0;
        t->req_body_bytes = ul > 0 ? (int64_t)ul : (int64_t)slot->upload_sent;
        t->resp_header_bytes = hdr_size > 0 ? (int64_t)hdr_size : (int64_t)slot->header_total;
        t->resp_body_bytes = dl > 0 ? (int64_t)dl : (int64_t)slot->total;
    }
    if (t->capture_tls) {
        if (!t->tls_handshake_seen && connects == 0) {
            t->tls_session_reused = 1;
            telemetry_lookup_tls(slot->url, t);
        }
    }
}

static void telemetry_free_pool(struct client_pool *pool) {
    if (pool && pool->telemetry) {
        free(pool->telemetry);
        pool->telemetry = NULL;
    }
}

int64_t silly_client_proxy_telemetry(
    int64_t epoch, int64_t token, client_ints out_i64, client_bytes out_text) {
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    struct client_telemetry_slot *t = telemetry_slot_for(&client_pool, slot);
    if (!t || (!t->capture_bytes && !t->capture_tls)) {
        pthread_mutex_unlock(&client_lock);
        return 0;
    }
    size_t proto_len = strlen(t->tls_protocol);
    size_t cipher_len = strlen(t->tls_cipher);
    if (out_i64.data && out_i64.len >= 8) {
        out_i64.data[0] = t->req_header_bytes;
        out_i64.data[1] = t->req_body_bytes;
        out_i64.data[2] = t->resp_header_bytes;
        out_i64.data[3] = t->resp_body_bytes;
        out_i64.data[4] = (int64_t)t->tls_session_reused;
        out_i64.data[5] = (int64_t)proto_len;
        out_i64.data[6] = (int64_t)cipher_len;
        out_i64.data[7] = (int64_t)((t->capture_bytes ? 1 : 0) | (t->capture_tls ? 2 : 0));
    }
    if (out_text.data && out_text.len > 0) {
        size_t cap = (size_t)out_text.len;
        size_t p_copy = proto_len < cap ? proto_len : cap;
        if (p_copy > 0) {
            memcpy(out_text.data, t->tls_protocol, p_copy);
        }
        size_t rem = cap - p_copy;
        size_t c_copy = cipher_len < rem ? cipher_len : rem;
        if (c_copy > 0) {
            memcpy(out_text.data + p_copy, t->tls_cipher, c_copy);
        }
    }
    pthread_mutex_unlock(&client_lock);
    return 1;
}

#endif
