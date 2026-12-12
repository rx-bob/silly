#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define CLIENT_URL 4096

typedef void CURL;
typedef void CURLSH;
typedef int CURLSHcode;
typedef int curl_lock_data;
typedef int curl_lock_access;

enum {
    CURLSHE_OK = 0,
    CURL_LOCK_DATA_SSL_SESSION = 3,
    CURLSHOPT_SHARE = 1,
    CURLSHOPT_LOCKFUNC = 3,
    CURLSHOPT_UNLOCKFUNC = 4,
    CURLSHOPT_USERDATA = 5,
};

static CURLSH *curl_share_init(void) {
    return calloc(1, sizeof(int));
}

static void curl_share_cleanup(CURLSH *sh) {
    free(sh);
}

static CURLSHcode curl_share_setopt(CURLSH *sh, int opt, ...) {
    (void)sh;
    (void)opt;
    return CURLSHE_OK;
}

#include "../../../../packages/client/native/tls_cache_policy.h"
#include "../../../../packages/client/native/tls_session_cache.inc"

typedef struct {
    int64_t *data;
    int64_t len;
} saul_ints;

typedef struct {
    uint8_t *data;
    int64_t len;
} saul_bytes;

static struct client_tls_policy_table g_policies;
static struct client_tls_session_cache *g_cache = NULL;
static int g_initialized = 0;

static int fault_is(const char *name) {
    const char *f = getenv("SAUL_FAULT");
    return f && strcmp(f, name) == 0;
}

int64_t silly_upstream_tls_replay(
    saul_ints out, int64_t event, saul_ints args, saul_bytes url_bytes, saul_bytes ca_bytes) {
    if (!out.data || out.len < 15) {
        return -1;
    }
    char url[CLIENT_URL + 1];
    char ca[CLIENT_URL + 1];
    size_t ulen = (url_bytes.len > 0 && url_bytes.len <= CLIENT_URL) ? (size_t)url_bytes.len : 0;
    size_t clen = (ca_bytes.len > 0 && ca_bytes.len <= CLIENT_URL) ? (size_t)ca_bytes.len : 0;
    if (ulen) {
        memcpy(url, url_bytes.data, ulen);
    }
    url[ulen] = '\0';
    if (clen) {
        memcpy(ca, ca_bytes.data, clen);
    }
    ca[clen] = '\0';

    if (event == 0) {
        if (g_initialized) {
            client_tls_cache_destroy(&g_cache);
            client_tls_policy_destroy(&g_policies);
        }
        if (!args.data || args.len < 6) {
            return -1;
        }
        int32_t v = (int32_t)args.data[0];
        if (fault_is("verify_peer_default_disabled") && v == 2) {
            v = 0;
        } else if (v == 2) {
            v = 1;
        }
        int32_t cm = (int32_t)args.data[2];
        if (cm == 2) {
            cm = 1;
        }
        int64_t cap = (args.data[2] == 2) ? 4096 : args.data[3];
        int64_t life_ms = (args.data[2] == 2) ? (INT64_C(86400) * 1000) : args.data[4];
        client_tls_policy_init(
            &g_policies, v, ca, cm, cap, life_ms / 1000, CLIENT_TLS_SCOPE_CLIENT, args.data[5]);
        g_initialized = 1;
        const struct client_tls_policy *root = &g_policies.policies[0];
        out.data[0] = root->verify_peer;
        out.data[1] = args.data[1];
        out.data[2] = root->cache_mode;
        out.data[3] = root->capacity;
        out.data[4] = root->lifetime_ms;
        out.data[5] = root->scope_id;
        out.data[6] = 0;
        out.data[7] = 0;
        out.data[8] = 0;
        out.data[9] = 0;
        out.data[10] = 0;
        out.data[11] = 0;
        out.data[12] = 0;
        out.data[13] = 0;
        out.data[14] = (root->verify_peer == 1);
        return 0;
    }

    if (event == 1) {
        if (!g_initialized || !args.data || args.len < 10) {
            return -1;
        }
        int32_t req_verify = (int32_t)args.data[1];
        int32_t req_cache = (int32_t)args.data[3];
        int64_t req_scope = args.data[4];
        int64_t now_ms = args.data[6];
        int64_t keepalive_zero = args.data[7];
        const char *eff_ca = ca;
        int32_t eff_verify = req_verify;
        if (fault_is("cross_verify_policy_session_reused")) {
            eff_verify = 1;
        }
        if (fault_is("cross_cafile_session_reused")) {
            eff_ca = "";
        }
        int32_t pid = client_tls_policy_intern(&g_policies, eff_verify, eff_ca, req_cache,
            g_policies.policies[0].capacity, g_policies.policies[0].lifetime_ms / 1000,
            CLIENT_TLS_SCOPE_PATH, req_scope, NULL, NULL);
        if (pid < 0) {
            return -1;
        }
        const struct client_tls_policy *pol = &g_policies.policies[pid];
        int is_https = strncasecmp(url, "https://", 8) == 0;
        int should_lookup =
            is_https && pol->cache_mode == CLIENT_TLS_CACHE_ENABLED && keepalive_zero;
        if (fault_is("disabled_cache_performed_lookup") && pol->cache_mode == CLIENT_TLS_CACHE_DISABLED) {
            should_lookup = 1;
        }
        if (fault_is("plaintext_http_performed_tls_cache_lookup") && !is_https) {
            should_lookup = 1;
        }

        int64_t prev_hits = g_cache ? g_cache->cache_hits : 0;
        int64_t prev_lookups = g_cache ? g_cache->cache_lookups : 0;
        int32_t box_idx = 0;
        if (should_lookup) {
            if (fault_is("expired_session_resumed_at_equality") && now_ms == 2600) {
                now_ms -= 1;
            }
            struct client_tls_policy tmp_pol = *pol;
            if (fault_is("capacity_bound_exceeded_no_eviction")) {
                tmp_pol.capacity = pol->capacity + 1;
            }
            if (!is_https) {
                char synth[CLIENT_URL + 1];
                snprintf(synth, sizeof synth, "https://%s", url + 7);
                tmp_pol.cache_mode = CLIENT_TLS_CACHE_ENABLED;
                box_idx = client_tls_cache_acquire(&g_cache, pid, &tmp_pol, synth, now_ms);
            } else {
                tmp_pol.cache_mode = CLIENT_TLS_CACHE_ENABLED;
                box_idx = client_tls_cache_acquire(&g_cache, pid, &tmp_pol, url, now_ms);
            }
            if (box_idx > 0) {
                client_tls_cache_mark_result(g_cache, box_idx, 1);
                client_tls_cache_release(g_cache, box_idx);
            }
        }

        int64_t cur_lookups = g_cache ? g_cache->cache_lookups : 0;
        int64_t cur_hits = g_cache ? g_cache->cache_hits : 0;
        out.data[0] = g_policies.policies[0].verify_peer;
        out.data[1] = 0;
        out.data[2] = g_policies.policies[0].cache_mode;
        out.data[3] = g_policies.policies[0].capacity;
        out.data[4] = g_policies.policies[0].lifetime_ms;
        out.data[5] = g_policies.policies[0].scope_id;
        out.data[6] = g_cache ? g_cache->entries_live : 0;
        out.data[7] = cur_lookups;
        out.data[8] = cur_hits;
        out.data[9] = g_cache ? g_cache->cache_misses : 0;
        out.data[10] = g_cache ? g_cache->cache_evictions : 0;
        out.data[11] = g_cache ? g_cache->cache_expiries : 0;
        out.data[12] = (cur_hits > prev_hits) ? 1 : 0;
        out.data[13] = (cur_lookups > prev_lookups) ? 1 : 0;
        out.data[14] = (pol->verify_peer == 1);
        return 0;
    }

    return -1;
}
