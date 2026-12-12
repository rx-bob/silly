#ifndef SILLY_CLIENT_H2_SESSION_H
#define SILLY_CLIENT_H2_SESSION_H

#include <pthread.h>
#include <stdint.h>

#ifndef CLIENT_H2_TEST_NO_CURL
#include <curl/curl.h>
#endif

#define CLIENT_H2_DEFAULT_RATIO 0
#define CLIENT_H2_DEFAULT_MAX_STREAMS 100
#define CLIENT_H2_MAX_STREAMS 2147483647
#define CLIENT_H2_MAX_SESSIONS 192
#define CLIENT_H2_ORIGIN_MAX 512

#define CLIENT_H2_FLAG_SESSION_HELD (1u << 0)

enum client_http_version_mode {
    CLIENT_HTTP_VER_1_1 = 0,
    CLIENT_HTTP_VER_2TLS = 1,
    CLIENT_HTTP_VER_2_PRIOR_KNOWLEDGE = 2,
};

enum client_actual_http_version {
    CLIENT_ACTUAL_HTTP_UNKNOWN = 0,
    CLIENT_ACTUAL_HTTP_1_0 = 1,
    CLIENT_ACTUAL_HTTP_1_1 = 2,
    CLIENT_ACTUAL_HTTP_2 = 3,
};

enum client_h2_protocol {
    CLIENT_H2_PROTO_UNKNOWN = 0,
    CLIENT_H2_PROTO_H2 = 1,
    CLIENT_H2_PROTO_H1_FALLBACK = 2,
    CLIENT_H2_PROTO_DEAD = 3,
};

struct client_h2_session {
    int32_t id;
    int in_use;
#ifndef CLIENT_H2_TEST_NO_CURL
    CURLSH *share;
#else
    void *share;
#endif
    pthread_mutex_t lock;
    int lock_ready;
    const void *backend;
    int64_t member;
    char origin[CLIENT_H2_ORIGIN_MAX];
    int32_t tls_verify_id;
    uint8_t force_cleartext;
    uint8_t protocol;
    uint8_t forbid_idle;
    int32_t max_streams;
    int32_t active_streams;
    int32_t refs;
    int64_t idle_released_ms;
    int64_t idle_expires_ms;
};

struct client_h2_session_table {
    pthread_mutex_t lock;
    struct client_h2_session sessions[CLIENT_H2_MAX_SESSIONS];
    int32_t capacity;
    int64_t sessions_live;
    int64_t sessions_created;
    int64_t streams_multiplexed;
    int64_t h2_requests;
    int64_t h1_fallbacks;
    int64_t session_overflows;
};

struct client_h2_acquire_req {
    const void *backend;
    int64_t member;
    const char *origin;
    int32_t tls_verify_id;
    uint8_t force_cleartext;
    int32_t max_streams;
    int forbid_idle;
    int64_t now_ms;
};

struct client_h2_mode_req {
    int is_https;
    int force_cleartext;
    int64_t ratio;
};

struct client_h2_release_req {
    int32_t id;
    uint8_t actual_ver;
    int ok;
    int64_t keepalive_ms;
    int64_t now_ms;
};

#endif
