#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define CLIENT_H2_TEST_NO_CURL 1
#include "../../../../packages/client/native_h2/h2_session.h"
#include "../../../../packages/client/native_h2/h2_session.inc"

typedef struct {
    int64_t *data;
    int64_t len;
} saul_ints;

typedef struct {
    uint8_t *data;
    int64_t len;
} saul_bytes;

static struct client_h2_session_table *g_table = NULL;
static int g_initialized = 0;
static int64_t g_ratio = 0;
static int g_force_cleartext = 0;
static int32_t g_max_streams = CLIENT_H2_DEFAULT_MAX_STREAMS;
static int64_t g_ratio_acc = 0;
static int32_t g_last_sid = 0;
static int32_t g_prev_sid = 0;
static uint8_t g_last_mode = 0;
static int g_last_lookup = 0;
static int g_last_reused = 0;
static int32_t g_last_streams = 0;
static int32_t g_last_smax = 0;
static int g_last_overflow = 0;

static int fault_is(const char *name) {
    const char *f = getenv("SAUL_FAULT");
    return f && strcmp(f, name) == 0;
}

static void reset_table(void) {
    if (g_initialized && g_table) {
        for (int32_t i = 0; i < g_table->capacity; ++i) {
            struct client_h2_session *sess = &g_table->sessions[i];
            sess->refs = 0;
            sess->active_streams = 0;
            client_h2_retire_session(g_table, sess);
        }
    } else {
        (void)client_h2_table_ensure(&g_table, CLIENT_H2_MAX_SESSIONS);
        g_initialized = 1;
    }
    g_ratio_acc = 0;
    g_last_sid = 0;
    g_prev_sid = 0;
}

static void write_state(
    saul_ints out, uint8_t mode, int lookup, int reused, int32_t streams, int32_t smax, int overflow) {
    out.data[0] = g_ratio;
    out.data[1] = g_force_cleartext;
    out.data[2] = g_max_streams;
    out.data[3] = g_ratio_acc;
    out.data[4] = g_table ? g_table->sessions_live : 0;
    out.data[5] = g_table ? g_table->sessions_created : 0;
    out.data[6] = g_table ? g_table->session_overflows : 0;
    out.data[7] = mode;
    out.data[8] = lookup ? 1 : 0;
    out.data[9] = reused ? 1 : 0;
    out.data[10] = streams;
    out.data[11] = smax;
    out.data[12] = overflow ? 1 : 0;
    g_last_mode = mode;
    g_last_lookup = lookup;
    g_last_reused = reused;
    g_last_streams = streams;
    g_last_smax = smax;
    g_last_overflow = overflow;
}

static int64_t replay_init(saul_ints out, saul_ints args) {
    if (!args.data || args.len < 3) {
        return -1;
    }
    reset_table();
    int64_t ratio_opt = args.data[0];
    int64_t force_opt = args.data[1];
    int64_t max_opt = args.data[2];
    if (fault_is("ratio_zero_enabled_h2") && ratio_opt == 101) {
        g_ratio = 10;
    } else {
        g_ratio = (ratio_opt == 101) ? 0 : ratio_opt;
    }
    g_force_cleartext = (force_opt == 1) ? 1 : 0;
    g_max_streams = (max_opt == 0) ? CLIENT_H2_DEFAULT_MAX_STREAMS : (int32_t)max_opt;
    write_state(out, g_last_mode, g_last_lookup, g_last_reused, g_last_streams, g_last_smax,
        g_last_overflow);
    return 0;
}

static void configure_existing_session(
    int32_t sid, int sess_active, int32_t sess_max, int sess_h1_fallback, int64_t idle_expires_ms) {
    struct client_h2_session *sess = client_h2_session_lookup(g_table, sid);
    if (!sess) {
        return;
    }
    sess->max_streams = sess_max;
    if (sess_h1_fallback) {
        sess->protocol = fault_is("h1_fallback_multiplexed")
            ? CLIENT_H2_PROTO_H2
            : CLIENT_H2_PROTO_H1_FALLBACK;
    } else {
        sess->protocol = CLIENT_H2_PROTO_H2;
    }
    if (sess_active == 0) {
        sess->active_streams = 0;
        sess->refs = 0;
        sess->idle_released_ms = 100;
        sess->idle_expires_ms = idle_expires_ms;
    }
}

static int64_t replay_step(saul_ints out, saul_ints args, const char *url, int is_session_step) {
    if (!g_initialized || !args.data || args.len < 13) {
        return -1;
    }
    int is_https = args.data[0] != 0;
    int64_t eff_ratio = args.data[1];
    int eff_force = args.data[2] != 0;
    int32_t eff_max = (int32_t)args.data[3];
    int proxy_protocol = args.data[4] != 0;
    int same_partition_open = args.data[5] != 0;
    int sess_active = (int)args.data[6];
    int32_t sess_max = (int32_t)args.data[7];
    int sess_h1_fallback = args.data[8] != 0;
    int64_t now_ms = args.data[9];
    int64_t idle_expires_ms = args.data[10];
    int release_prev = args.data[11] != 0;
    int32_t seed_sid = (int32_t)args.data[12];

    uint8_t mode = client_h2_select_mode(is_https, eff_ratio, eff_force, &g_ratio_acc);
    if (fault_is("ratio_zero_enabled_h2") && eff_ratio == 0) {
        mode = CLIENT_HTTP_VER_2TLS;
    }
    if (fault_is("cleartext_used_without_force") && !is_https && eff_ratio == 100 && !eff_force) {
        mode = CLIENT_HTTP_VER_2_PRIOR_KNOWLEDGE;
    }
    if (fault_is("cleartext_used_under_partial_ratio") && !is_https && eff_ratio > 0 && eff_ratio < 100) {
        mode = CLIENT_HTTP_VER_2_PRIOR_KNOWLEDGE;
    }
    int lookup = (mode != CLIENT_HTTP_VER_1_1) && (!proxy_protocol || fault_is("proxy_protocol_reused_session"));
    if (is_session_step) {
        lookup = 1;
        mode = CLIENT_HTTP_VER_2TLS;
    }

    if (release_prev && g_last_sid > 0) {
        int64_t ka = (idle_expires_ms > now_ms - 10) ? (idle_expires_ms - (now_ms - 10)) : 1;
        client_h2_session_release(g_table, g_last_sid, CLIENT_ACTUAL_HTTP_2, 1, ka, now_ms - 10);
    }
    if (seed_sid > 0) {
        configure_existing_session(seed_sid, sess_active, sess_max, sess_h1_fallback, idle_expires_ms);
    }
    if (fault_is("stream_cap_exceeded_no_overflow") && g_last_sid > 0 && sess_active == 2) {
        struct client_h2_session *s = client_h2_session_lookup(g_table, g_last_sid);
        if (s) {
            s->max_streams = eff_max + 1;
        }
    }

    int reused = 0;
    int overflow = 0;
    int32_t streams = 0;
    int32_t smax = 0;
    if (lookup) {
        int64_t prev_created = g_table->sessions_created;
        int64_t prev_overflows = g_table->session_overflows;
        struct client_h2_acquire_req req;
        memset(&req, 0, sizeof req);
        req.backend = (const void *)(uintptr_t)1;
        req.member = 1;
        req.origin = url;
        req.tls_verify_id = (same_partition_open || sess_active == 0 || fault_is("cross_tls_verify_session_shared")) ? 1 : 2;
        req.force_cleartext = eff_force ? 1 : 0;
        req.max_streams = fault_is("stream_cap_exceeded_no_overflow") ? eff_max + 1 : eff_max;
        req.forbid_idle = proxy_protocol && !fault_is("proxy_protocol_reused_session");
        req.now_ms = (fault_is("expired_idle_session_reused") && now_ms == idle_expires_ms)
            ? now_ms - 1
            : now_ms;
        int32_t sid = client_h2_session_acquire(g_table, &req);
        if (sid <= 0) {
            return -1;
        }
        g_prev_sid = g_last_sid;
        g_last_sid = sid;
        reused = (g_table->sessions_created == prev_created) ? 1 : 0;
        overflow = (g_table->session_overflows > prev_overflows) ? 1 : 0;
        struct client_h2_session *cur = client_h2_session_lookup(g_table, sid);
        if (!cur) {
            return -1;
        }
        if (!reused) {
            cur->protocol = CLIENT_H2_PROTO_H2;
            cur->max_streams = eff_max;
        }
        streams = cur->active_streams;
        int32_t cap = (eff_max < cur->max_streams) ? eff_max : cur->max_streams;
        smax = reused ? (sess_h1_fallback ? 1 : cap) : eff_max;
    }

    write_state(out, mode, lookup, reused, streams, smax, overflow);
    return 0;
}

int64_t silly_upstream_http2_replay(
    saul_ints out, int64_t event, saul_ints args, saul_bytes url_bytes) {
    if (!out.data || out.len < 13) {
        return -1;
    }
    char url[CLIENT_H2_ORIGIN_MAX];
    size_t ulen = (url_bytes.len > 0 && url_bytes.len < CLIENT_H2_ORIGIN_MAX)
        ? (size_t)url_bytes.len
        : 0;
    if (ulen) {
        memcpy(url, url_bytes.data, ulen);
    }
    url[ulen] = '\0';
    if (event == 0) {
        return replay_init(out, args);
    }
    if (event == 1) {
        return replay_step(out, args, url, 0);
    }
    if (event == 2) {
        return replay_step(out, args, url, 1);
    }
    return -1;
}
