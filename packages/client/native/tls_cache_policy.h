#ifndef SILLY_TLS_CACHE_POLICY_H
#define SILLY_TLS_CACHE_POLICY_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum {
    CLIENT_TLS_VERIFY_INHERIT = -1,
    CLIENT_TLS_VERIFY_SKIP = 0,
    CLIENT_TLS_VERIFY_PEER = 1,
};

enum {
    CLIENT_TLS_CACHE_INHERIT = -1,
    CLIENT_TLS_CACHE_DISABLED = 0,
    CLIENT_TLS_CACHE_ENABLED = 1,
};

enum {
    CLIENT_TLS_SCOPE_DEFAULT = 0,
    CLIENT_TLS_SCOPE_CLIENT = 1,
    CLIENT_TLS_SCOPE_LISTENER = 2,
    CLIENT_TLS_SCOPE_HOST = 3,
    CLIENT_TLS_SCOPE_PATH = 4,
};

enum {
    CLIENT_TLS_SHARE_NONE = 0,
    CLIENT_TLS_SHARE_SESSION = 1,
};

#define CLIENT_TLS_POLICY_MAX 128
#define CLIENT_TLS_DEFAULT_CAPACITY 4096
#define CLIENT_TLS_DEFAULT_LIFETIME_MS (INT64_C(86400) * 1000)

struct client_tls_verify_entry {
    int32_t verify_peer;
    char *ca_file;
    uint8_t in_use;
};

struct client_tls_policy {
    int32_t verify_peer;
    int32_t cache_mode;
    int64_t capacity;
    int64_t lifetime_ms;
    int32_t scope;
    int64_t scope_id;
    int32_t verify_id;
    int32_t refs;
    uint64_t generation;
    char *ca_file;
    uint8_t in_use;
};

struct client_tls_policy_table {
    struct client_tls_policy policies[CLIENT_TLS_POLICY_MAX];
    struct client_tls_verify_entry verifies[CLIENT_TLS_POLICY_MAX];
    uint64_t next_generation;
};

static inline int client_tls_str_eq(const char *a, const char *b) {
    const char *sa = a ? a : "";
    const char *sb = b ? b : "";
    return strcmp(sa, sb) == 0;
}

static inline char *client_tls_strdup_nonempty(const char *s) {
    if (!s || !s[0]) {
        return NULL;
    }
    size_t len = strlen(s);
    char *copy = (char *)malloc(len + 1);
    if (!copy) {
        return NULL;
    }
    memcpy(copy, s, len + 1);
    return copy;
}

static inline int32_t client_tls_intern_verify(
    struct client_tls_policy_table *table, int32_t verify_peer, const char *ca_file) {
    const char *norm_ca = (ca_file && ca_file[0]) ? ca_file : NULL;
    for (int32_t i = 0; i < CLIENT_TLS_POLICY_MAX; ++i) {
        if (table->verifies[i].in_use && table->verifies[i].verify_peer == verify_peer &&
            client_tls_str_eq(table->verifies[i].ca_file, norm_ca)) {
            return i;
        }
    }
    for (int32_t i = 0; i < CLIENT_TLS_POLICY_MAX; ++i) {
        if (!table->verifies[i].in_use) {
            char *dup = NULL;
            if (norm_ca) {
                dup = client_tls_strdup_nonempty(norm_ca);
                if (!dup) {
                    return -1;
                }
            }
            table->verifies[i].verify_peer = verify_peer;
            table->verifies[i].ca_file = dup;
            table->verifies[i].in_use = 1;
            return i;
        }
    }
    return -1;
}

static inline int client_tls_policy_init(struct client_tls_policy_table *table, int32_t verify_peer,
    const char *ca_file, int32_t cache_mode, int64_t capacity, int64_t lifetime_seconds,
    int32_t scope, int64_t scope_id) {
    memset(table, 0, sizeof *table);
    table->next_generation = 1;
    int32_t v =
        (verify_peer == CLIENT_TLS_VERIFY_SKIP) ? CLIENT_TLS_VERIFY_SKIP : CLIENT_TLS_VERIFY_PEER;
    int32_t cm = (cache_mode == CLIENT_TLS_CACHE_DISABLED) ? CLIENT_TLS_CACHE_DISABLED
                                                           : CLIENT_TLS_CACHE_ENABLED;
    int64_t cap =
        (cm == CLIENT_TLS_CACHE_ENABLED && capacity > 0) ? capacity : CLIENT_TLS_DEFAULT_CAPACITY;
    int64_t life_ms = (cm == CLIENT_TLS_CACHE_ENABLED && lifetime_seconds > 0)
                          ? (lifetime_seconds * 1000)
                          : CLIENT_TLS_DEFAULT_LIFETIME_MS;
    if (cm == CLIENT_TLS_CACHE_DISABLED) {
        cap = 0;
        life_ms = 0;
    }
    int32_t vid = client_tls_intern_verify(table, v, ca_file);
    if (vid < 0) {
        return 0;
    }
    char *dup = NULL;
    if (ca_file && ca_file[0]) {
        dup = client_tls_strdup_nonempty(ca_file);
        if (!dup) {
            return 0;
        }
    }
    struct client_tls_policy *root = &table->policies[0];
    root->verify_peer = v;
    root->cache_mode = cm;
    root->capacity = cap;
    root->lifetime_ms = life_ms;
    root->scope = scope;
    root->scope_id = scope_id;
    root->verify_id = vid;
    root->refs = 1;
    root->generation = table->next_generation++;
    root->ca_file = dup;
    root->in_use = 1;
    return 1;
}

static inline int32_t client_tls_policy_find(const struct client_tls_policy_table *table,
    int32_t verify_peer, const char *ca_file, int32_t cache_mode, int64_t capacity,
    int64_t lifetime_ms, int32_t scope, int64_t scope_id) {
    for (int32_t i = 0; i < CLIENT_TLS_POLICY_MAX; ++i) {
        const struct client_tls_policy *p = &table->policies[i];
        if (p->in_use && p->verify_peer == verify_peer && p->cache_mode == cache_mode &&
            p->capacity == capacity && p->lifetime_ms == lifetime_ms && p->scope == scope &&
            p->scope_id == scope_id && client_tls_str_eq(p->ca_file, ca_file)) {
            return i;
        }
    }
    return -1;
}

static inline int32_t client_tls_policy_alloc_slot(const struct client_tls_policy_table *table) {
    for (int32_t i = 1; i < CLIENT_TLS_POLICY_MAX; ++i) {
        if (!table->policies[i].in_use) {
            return i;
        }
    }
    for (int32_t i = 1; i < CLIENT_TLS_POLICY_MAX; ++i) {
        if (table->policies[i].in_use && table->policies[i].refs == 0) {
            return i;
        }
    }
    return -1;
}

static inline int32_t client_tls_policy_intern(struct client_tls_policy_table *table,
    int32_t verify_peer, const char *ca_file, int32_t cache_mode, int64_t capacity,
    int64_t lifetime_seconds, int32_t scope, int64_t scope_id, int32_t *evicted_slot,
    uint64_t *evicted_gen) {
    const struct client_tls_policy *root = &table->policies[0];
    int32_t v = (verify_peer == CLIENT_TLS_VERIFY_INHERIT) ? root->verify_peer : verify_peer;
    const char *eff_ca = (ca_file && ca_file[0]) ? ca_file : root->ca_file;
    int32_t cm = (cache_mode == CLIENT_TLS_CACHE_INHERIT) ? root->cache_mode : cache_mode;
    int64_t cap = root->capacity;
    int64_t life_ms = root->lifetime_ms;
    int32_t sc = root->scope;
    int64_t sid = root->scope_id;
    if (cache_mode != CLIENT_TLS_CACHE_INHERIT) {
        cap = (cm == CLIENT_TLS_CACHE_ENABLED) ? capacity : 0;
        life_ms = (cm == CLIENT_TLS_CACHE_ENABLED) ? (lifetime_seconds * 1000) : 0;
        sc = scope;
        sid = scope_id;
    }
    int32_t existing = client_tls_policy_find(table, v, eff_ca, cm, cap, life_ms, sc, sid);
    if (existing >= 0) {
        return existing;
    }
    int32_t target = client_tls_policy_alloc_slot(table);
    if (target < 0) {
        return -1;
    }
    int32_t vid = client_tls_intern_verify(table, v, eff_ca);
    if (vid < 0) {
        return -1;
    }
    char *dup = client_tls_strdup_nonempty(eff_ca);
    if (eff_ca && eff_ca[0] && !dup) {
        return -1;
    }
    struct client_tls_policy *slot = &table->policies[target];
    if (slot->in_use) {
        if (evicted_slot) {
            *evicted_slot = target;
        }
        if (evicted_gen) {
            *evicted_gen = slot->generation;
        }
        free(slot->ca_file);
        slot->ca_file = NULL;
    }
    slot->verify_peer = v;
    slot->cache_mode = cm;
    slot->capacity = cap;
    slot->lifetime_ms = life_ms;
    slot->scope = sc;
    slot->scope_id = sid;
    slot->verify_id = vid;
    slot->refs = 0;
    slot->generation = table->next_generation++;
    slot->ca_file = dup;
    slot->in_use = 1;
    return target;
}

static inline void client_tls_policy_retain(struct client_tls_policy_table *table, int32_t id) {
    if (id >= 0 && id < CLIENT_TLS_POLICY_MAX && table->policies[id].in_use) {
        ++table->policies[id].refs;
    }
}

static inline void client_tls_policy_release(struct client_tls_policy_table *table, int32_t id) {
    if (id > 0 && id < CLIENT_TLS_POLICY_MAX && table->policies[id].in_use &&
        table->policies[id].refs > 0) {
        --table->policies[id].refs;
    }
}

static inline void client_tls_policy_destroy(struct client_tls_policy_table *table) {
    for (int32_t i = 0; i < CLIENT_TLS_POLICY_MAX; ++i) {
        if (table->policies[i].in_use) {
            free(table->policies[i].ca_file);
            table->policies[i].ca_file = NULL;
            table->policies[i].in_use = 0;
        }
        if (table->verifies[i].in_use) {
            free(table->verifies[i].ca_file);
            table->verifies[i].ca_file = NULL;
            table->verifies[i].in_use = 0;
        }
    }
}

#endif
