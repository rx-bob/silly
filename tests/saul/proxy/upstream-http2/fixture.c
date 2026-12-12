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

struct replay_state_view {
    uint8_t mode;
    int lookup;
    int reused;
    int32_t streams;
    int32_t smax;
    int overflow;
};

struct replay_step_args {
    int is_https;
    int64_t eff_ratio;
    int eff_force;
    int32_t eff_max;
    int proxy_protocol;
    int same_partition_open;
    int sess_active;
    int32_t sess_max;
    int sess_h1_fallback;
    int64_t now_ms;
    int64_t idle_expires_ms;
    int release_prev;
    int32_t seed_sid;
};

static struct client_h2_session_table *g_table = NULL;
static int g_initialized = 0;
static int64_t g_ratio = 0;
static int g_force_cleartext = 0;
static int32_t g_max_streams = CLIENT_H2_DEFAULT_MAX_STREAMS;
static int64_t g_ratio_acc = 0;
static int32_t g_last_sid = 0;
static int32_t g_prev_sid = 0;
static struct replay_state_view g_last_state = { 0 };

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

static void write_state(saul_ints out, const struct replay_state_view *state) {
    out.data[0] = g_ratio;
    out.data[1] = g_force_cleartext;
    out.data[2] = g_max_streams;
    out.data[3] = g_ratio_acc;
    out.data[4] = 0;
    out.data[5] = 0;
    out.data[6] = 0;
    if (g_table) {
        out.data[4] = g_table->sessions_live;
        out.data[5] = g_table->sessions_created;
        out.data[6] = g_table->session_overflows;
    }
    out.data[7] = state->mode;
    out.data[8] = state->lookup != 0;
    out.data[9] = state->reused != 0;
    out.data[10] = state->streams;
    out.data[11] = state->smax;
    out.data[12] = state->overflow != 0;
    g_last_state = *state;
}

static int64_t replay_init(saul_ints out, const int64_t *args_data, int64_t args_len) {
    if (!args_data || args_len < 3) {
        return -1;
    }
    reset_table();
    int64_t ratio_opt = args_data[0];
    int64_t force_opt = args_data[1];
    int64_t max_opt = args_data[2];
    if (ratio_opt == 101) {
        if (fault_is("ratio_zero_enabled_h2")) {
            g_ratio = 10;
        } else {
            g_ratio = 0;
        }
    } else {
        g_ratio = ratio_opt;
    }
    g_force_cleartext = force_opt == 1;
    if (max_opt == 0) {
        g_max_streams = CLIENT_H2_DEFAULT_MAX_STREAMS;
    } else {
        g_max_streams = (int32_t)max_opt;
    }
    write_state(out, &g_last_state);
    return 0;
}

static void configure_existing_session(const struct replay_step_args *step) {
    struct client_h2_session *sess = client_h2_session_lookup(g_table, step->seed_sid);
    if (!sess) {
        return;
    }
    sess->max_streams = step->sess_max;
    if (step->sess_h1_fallback) {
        if (fault_is("h1_fallback_multiplexed")) {
            sess->protocol = CLIENT_H2_PROTO_H2;
        } else {
            sess->protocol = CLIENT_H2_PROTO_H1_FALLBACK;
        }
    } else {
        sess->protocol = CLIENT_H2_PROTO_H2;
    }
    if (step->sess_active == 0) {
        sess->active_streams = 0;
        sess->refs = 0;
        sess->idle_released_ms = 100;
        sess->idle_expires_ms = step->idle_expires_ms;
    }
}

static void replay_parse_args(const int64_t *data, struct replay_step_args *step) {
    step->is_https = data[0] != 0;
    step->eff_ratio = data[1];
    step->eff_force = data[2] != 0;
    step->eff_max = (int32_t)data[3];
    step->proxy_protocol = data[4] != 0;
    step->same_partition_open = data[5] != 0;
    step->sess_active = (int)data[6];
    step->sess_max = (int32_t)data[7];
    step->sess_h1_fallback = data[8] != 0;
    step->now_ms = data[9];
    step->idle_expires_ms = data[10];
    step->release_prev = data[11] != 0;
    step->seed_sid = (int32_t)data[12];
}

static uint8_t replay_select_mode(
    const struct replay_step_args *step, int is_session_step, int *out_lookup) {
    if (is_session_step) {
        *out_lookup = 1;
        return CLIENT_HTTP_VER_2TLS;
    }
    struct client_h2_mode_req mode_req = {
        .is_https = step->is_https,
        .force_cleartext = step->eff_force,
        .ratio = step->eff_ratio,
    };
    uint8_t mode = client_h2_select_mode(&mode_req, &g_ratio_acc);
    if (fault_is("ratio_zero_enabled_h2") && step->eff_ratio == 0) {
        mode = CLIENT_HTTP_VER_2TLS;
    }
    if (fault_is("cleartext_used_without_force") && !step->is_https && step->eff_ratio == 100 &&
        !step->eff_force) {
        mode = CLIENT_HTTP_VER_2_PRIOR_KNOWLEDGE;
    }
    if (fault_is("cleartext_used_under_partial_ratio") && !step->is_https && step->eff_ratio > 0 &&
        step->eff_ratio < 100) {
        mode = CLIENT_HTTP_VER_2_PRIOR_KNOWLEDGE;
    }
    *out_lookup = (mode != CLIENT_HTTP_VER_1_1) &&
                  (!step->proxy_protocol || fault_is("proxy_protocol_reused_session"));
    return mode;
}

static void replay_prepare_session(const struct replay_step_args *step) {
    if (step->release_prev && g_last_sid > 0) {
        int64_t ka = 1;
        if (step->idle_expires_ms > step->now_ms - 10) {
            ka = step->idle_expires_ms - (step->now_ms - 10);
        }
        struct client_h2_release_req rel_req = {
            .id = g_last_sid,
            .actual_ver = CLIENT_ACTUAL_HTTP_2,
            .ok = 1,
            .keepalive_ms = ka,
            .now_ms = step->now_ms - 10,
        };
        client_h2_session_release(g_table, &rel_req);
    }
    if (step->seed_sid > 0) {
        configure_existing_session(step);
    }
    if (fault_is("stream_cap_exceeded_no_overflow") && g_last_sid > 0 && step->sess_active == 2) {
        struct client_h2_session *s = client_h2_session_lookup(g_table, g_last_sid);
        if (s) {
            s->max_streams = step->eff_max + 1;
        }
    }
}

static int32_t replay_compute_smax(
    const struct replay_step_args *step, const struct client_h2_session *cur, int reused) {
    if (!reused) {
        return step->eff_max;
    }
    if (step->sess_h1_fallback) {
        return 1;
    }
    if (step->eff_max < cur->max_streams) {
        return step->eff_max;
    }
    return cur->max_streams;
}

static int replay_acquire_step(
    const struct replay_step_args *step, const char *url, struct replay_state_view *state) {
    int64_t prev_created = g_table->sessions_created;
    int64_t prev_overflows = g_table->session_overflows;
    struct client_h2_acquire_req req;
    memset(&req, 0, sizeof req);
    req.backend = (const void *)(uintptr_t)1;
    req.member = 1;
    req.origin = url;
    req.tls_verify_id = 2;
    if (step->same_partition_open || step->sess_active == 0 ||
        fault_is("cross_tls_verify_session_shared")) {
        req.tls_verify_id = 1;
    }
    req.force_cleartext = step->eff_force != 0;
    req.max_streams = step->eff_max;
    if (fault_is("stream_cap_exceeded_no_overflow")) {
        req.max_streams = step->eff_max + 1;
    }
    req.forbid_idle = step->proxy_protocol && !fault_is("proxy_protocol_reused_session");
    req.now_ms = step->now_ms;
    if (fault_is("expired_idle_session_reused") && step->now_ms == step->idle_expires_ms) {
        req.now_ms = step->now_ms - 1;
    }
    int32_t sid = client_h2_session_acquire(g_table, &req);
    if (sid <= 0) {
        return -1;
    }
    g_prev_sid = g_last_sid;
    g_last_sid = sid;
    state->reused = g_table->sessions_created == prev_created;
    state->overflow = g_table->session_overflows > prev_overflows;
    struct client_h2_session *cur = client_h2_session_lookup(g_table, sid);
    if (!cur) {
        return -1;
    }
    if (!state->reused) {
        cur->protocol = CLIENT_H2_PROTO_H2;
        cur->max_streams = step->eff_max;
    }
    state->streams = cur->active_streams;
    state->smax = replay_compute_smax(step, cur, state->reused);
    return 0;
}

static int64_t replay_step(saul_ints out, const int64_t *args_data, int64_t args_len,
    const char *url, int is_session_step) {
    if (!g_initialized || !args_data || args_len < 13) {
        return -1;
    }
    struct replay_step_args step;
    replay_parse_args(args_data, &step);
    struct replay_state_view state = { 0 };
    state.mode = replay_select_mode(&step, is_session_step, &state.lookup);
    replay_prepare_session(&step);
    if (state.lookup && replay_acquire_step(&step, url, &state) != 0) {
        return -1;
    }
    write_state(out, &state);
    return 0;
}

int64_t silly_upstream_http2_replay(
    saul_ints out, int64_t event, saul_ints args, saul_bytes url_bytes) {
    if (!out.data || out.len < 13) {
        return -1;
    }
    char url[CLIENT_H2_ORIGIN_MAX];
    size_t ulen = 0;
    if (url_bytes.len > 0 && url_bytes.len < CLIENT_H2_ORIGIN_MAX) {
        ulen = (size_t)url_bytes.len;
    }
    if (ulen) {
        memcpy(url, url_bytes.data, ulen);
    }
    url[ulen] = '\0';
    if (event == 0) {
        return replay_init(out, args.data, args.len);
    }
    if (event == 1) {
        return replay_step(out, args.data, args.len, url, 0);
    }
    if (event == 2) {
        return replay_step(out, args.data, args.len, url, 1);
    }
    return -1;
}
