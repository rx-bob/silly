#define _POSIX_C_SOURCE 200809L
#include "curl_loader.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "pool_lease.h"
#include "pool_failure.h"
#include "pool_lifetime.h"
#include "tls_cache_policy.h"
#include "../native_h2/h2_session.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

typedef struct {
    uint8_t *data;
    int64_t len;
} client_bytes;

typedef struct {
    int64_t *data;
    int64_t len;
} client_ints;

enum {
    C_INVALID = 1,
    C_CAPACITY,
    C_UNSUPPORTED,
    C_DNS,
    C_CONNECT,
    C_TLS,
    C_TIMEOUT,
    C_CANCELLED,
    C_RESET,
    C_LIMIT,
    C_PROTOCOL,
    C_INTERNAL,
    C_STALE,
    C_BUSY,
    C_DECODING
};

enum { C_FREE = -1, C_QUEUED, C_ACTIVE, C_COMPLETED, C_FAILED };

enum { P_QUEUE, P_CONNECT, P_RESPONSE, P_BODY, P_COMPLETE, P_UPLOAD };

enum {
    CLIENT_SLOTS = 64,
    CLIENT_URL = 4096,
    CLIENT_HEADERS = 16384,
    CLIENT_RECEIPTS = 4096,
    CLIENT_INFORMATIONAL_MAX = 16
};

enum {
    CLIENT_LOG_MODES = 4,
    CLIENT_LOG_RECEIPT = 2,
    CLIENT_CAPTURE_INFORMATIONAL = 4,
    CLIENT_CAPTURE_TIMING = 8,
    CLIENT_CAPTURE_PROXY_BYTES = 16,
    CLIENT_CAPTURE_PROXY_TLS = 32
};

struct client_receipt {
    struct client_receipt *next;
    int64_t epoch;
    int64_t token;
    int64_t hops;
    int claimed;
    int status;
    int error;
    int phase;
    long http_status;
    size_t correlation_len;
    char correlation[128];
};

struct client_informational {
    struct client_informational *next;
    size_t length;
    uint8_t bytes[];
};

struct backend_pool {
    char *name;
    int64_t count;
    int64_t mode;
    int64_t cursor;
    int64_t remaining;
    int64_t revision;
    int64_t direct_refs;
    char *urls;
    char *unix_paths;
    size_t *offsets;
    size_t *lengths;
    size_t *authorities;
    size_t *unix_offsets;
    size_t *unix_lengths;
    int64_t *weights;
    int64_t *leases;
    _Atomic int sockets;
    int leased;
};

struct backend_ticket {
    struct backend_pool *pool;
    int64_t member;
    curl_socket_t socket;
    uint64_t generation;
    uint64_t ticket_generation;
    int64_t released_ms;
    int64_t expires_ms;
    int32_t tls_verify_id;
};

struct backend_socket {
    struct backend_pool *pool;
    curl_socket_t socket;
    uint64_t generation;
    CURLSH *share;
    SillyIdleRecord lifetime;
};

enum client_expect_state {
    CLIENT_EXPECT_NONE = 0,
    CLIENT_EXPECT_WAITING = 1,
    CLIENT_EXPECT_CONTINUE = 2,
    CLIENT_EXPECT_TIMED_OUT = 3,
    CLIENT_EXPECT_REJECTED = 4,
};

#define CLIENT_EXPECT_DEFAULT_TIMEOUT_MS 1000
#define CLIENT_EXPECT_MAX_TIMEOUT_MS 300000

struct client_slot {
    struct backend_pool *backend;
    char *suffix;
    SillyPoolLease lease;
    int64_t selected_member;
    int selection_needed;
    int selection_ready;
    int reuse_only;
    int reuse_failed;
    int direct_backend;
    int direct_uncached;
    int proxy_protocol;
    int32_t tls_policy_id;
    size_t proxy_header_len;
    char proxy_header[112];
    int64_t last_provider_code;
    curl_socket_t expected_socket;
    uint64_t expected_generation;
    CURLSH *share;
    int capacity_blocked;
    char unix_path[sizeof(((struct sockaddr_un *)0)->sun_path)];

    int log_claimed;
    int log_proxy_owned;
    int32_t tls_verify_id;
    struct client_receipt *receipt;
    int64_t log_hops;
    char log_correlation[129];
    uint8_t tls_share_mode;
    uint8_t http_version_mode;
    uint8_t actual_http_version;
    int32_t tls_cache_box;
    size_t log_correlation_len;
    int status;
    int error;
    int phase;
    int native_code;
    int cancelled;
    int paused;
    int send_paused;
    int abandoned;
    int body_mode;
    int decode;
    int upload_eof;
    int upload_done;
    int final_ready;
    int interim_count;
    uint8_t capture_informational;
    uint8_t capture_timing;
    uint8_t expect_active;
    uint8_t expect_state;
    int32_t expect_timeout_ms;
    int informational_pending;
    int32_t h2_session_id;
    struct client_informational *informational_first;
    struct client_informational *informational_last;
    int decoded;
    int bodyless;
    int head_open;
    int location_error;
    int64_t upload_length;
    int64_t upload_total;
    int64_t upload_sent;
    size_t upload_count;
    size_t upload_taken;
    size_t header_total;
    char method[33];
    char request_headers[CLIENT_HEADERS + 1];
    char location[CLIENT_URL + 1];
    uint8_t upload[65536];
    int32_t h2_max_streams;
    struct curl_slist *custom_headers;
    z_stream inflater;
    int encoding;
    int inflater_started;
    int decode_end;
    int network_done;
    size_t encoded_count;
    size_t encoded_taken;
    uint8_t encoded[CURL_MAX_WRITE_SIZE];
    int64_t token;
    int64_t admitted_ms;
    int64_t keepalive_timeout_ms;
    int64_t phase_ms;
    int64_t activity_ms;
    int64_t total;
    int64_t connects;
    int64_t pauses;
    int64_t timing_start_ms;
    int64_t timing_ready_ms;
    int64_t timing_send_event_ms;
    int64_t timing_sent_ms;
    int64_t timing_response_ms;
    int64_t timing_complete_ms;
    long http_status;
    size_t pending;
    size_t taken;
    size_t header_count;
    size_t trailer_count;
    char url[CLIENT_URL + 1];
    uint8_t body[CURL_MAX_WRITE_SIZE];
    uint8_t headers[CLIENT_HEADERS];
    int8_t h2_ratio_config;
    int8_t h2_force_cleartext;
    uint8_t h2_flags;
    CURL *easy;
};

struct client_pool {
    int64_t epoch;
    int64_t options[12];
    int capacity;
    int stopping;
    int exited;
    int active;
    int notification[2];
    char ca_file[CLIENT_URL + 1];
    struct client_tls_policy_table tls_policies;
    struct client_tls_session_cache *tls_cache;
    struct client_telemetry_slot *telemetry;
    int http2_supported;
    int64_t root_h2_ratio;
    int root_h2_force_cleartext;
    int32_t root_h2_max_streams;
    int32_t multi_h2_max_streams;
    int64_t h2_ratio_acc;
    int expect_default;
    int32_t expect_timeout_ms;
    struct client_h2_session_table *h2_sessions;
    CURLM *multi;
    struct backend_pool *backends[64];
    size_t backend_count;
    struct backend_pool *direct_backends[CLIENT_SLOTS];
    size_t direct_backend_count;
    size_t backend_members;
    size_t backend_bytes;
    char *suffix_storage;
    struct backend_ticket tickets[3 * CLIENT_SLOTS];
    struct backend_socket backend_sockets[3 * CLIENT_SLOTS];
    uint64_t socket_generation;
    int backend_socket_count;
    int idle_count;
    pthread_t worker;
#ifdef SILLY_CLIENT_POOL_METRICS
    int64_t metrics_validations;
    int64_t metrics_names;
    int64_t metrics_fresh;
    int64_t metrics_idle;
    int64_t metrics_events;
    int64_t metrics_peak_upload;
    int64_t metrics_grants;
    int64_t metrics_pregrant_retry;
    int64_t metrics_postgrant_failure;
    int64_t metrics_idle_miss;
    _Atomic int metrics_peak_idle;
    _Atomic int metrics_peak_backend_sockets;
    _Atomic int metrics_sockets;
#endif
    struct client_slot slots[CLIENT_SLOTS];
};

static void client_clear_informational(struct client_slot *slot);
static int client_expired(struct client_slot *slot, int64_t now);

static struct client_pool client_pool;
static pthread_mutex_t client_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t client_once = PTHREAD_ONCE_INIT;
static int client_global_error;
static int64_t client_epoch_counter;

#include "tls_session_cache.inc"
#include "../native_h2/h2_session.inc"
static int64_t client_token_counter;
static struct client_receipt *client_receipts;
static size_t client_receipt_count;

static void client_complete(struct client_slot *slot, int error, CURLcode code);

static void backend_drop_share(struct client_slot *slot) {
    if (slot->share) {
        curl_share_cleanup(slot->share);
        slot->share = NULL;
    }
}

static void backend_direct_release(struct client_slot *slot) {
    if (slot->direct_backend && slot->backend && slot->backend->direct_refs > 0) {
        --slot->backend->direct_refs;
    }
    slot->direct_backend = 0;
}

static void client_receipt_free(struct client_receipt *receipt) {
    if (receipt) {
        --client_receipt_count;
        free(receipt);
    }
}

static int64_t client_now(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value)) {
        return 0;
    }
    return (int64_t)value.tv_sec * 1000 + value.tv_nsec / 1000000;
}

static void client_notify(void) {
    uint8_t byte = 1;
    ssize_t result;
    do {
        result = write(client_pool.notification[1], &byte, 1);
    } while (result < 0 && errno == EINTR);
}

static void client_wakeup(void) {
    if (client_pool.multi && !client_pool.stopping) {
        curl_multi_wakeup(client_pool.multi);
    }
}

static struct client_slot *client_find(int64_t epoch, int64_t token) {
    if (!epoch || epoch != client_pool.epoch || token <= 0) {
        return NULL;
    }
    for (int i = 0; i < client_pool.capacity; ++i) {
        if (client_pool.slots[i].status != C_FREE && client_pool.slots[i].token == token) {
            return &client_pool.slots[i];
        }
    }
    return NULL;
}

#include "../native_telemetry/proxy_telemetry.inc"

static struct client_slot *client_log_unclaimed(void) {
    for (int i = 0; i < client_pool.capacity; i++) {
        struct client_slot *candidate = &client_pool.slots[i];
        if (candidate->status >= C_COMPLETED && !candidate->log_claimed &&
            !candidate->log_proxy_owned) {
            return candidate;
        }
    }
    return NULL;
}

static int64_t client_log_claim_receipt(
    int64_t epoch, int64_t token, client_ints fields, client_bytes correlation) {
    for (struct client_receipt *receipt = client_receipts; receipt; receipt = receipt->next) {
        if (receipt->epoch != epoch || receipt->token != token) {
            continue;
        }
        if (receipt->claimed) {
            return 0;
        }
        fields.data[0] = receipt->status;
        fields.data[1] = receipt->error;
        fields.data[2] = receipt->phase;
        fields.data[3] = receipt->http_status;
        fields.data[4] = receipt->hops;
        if (receipt->correlation_len && correlation.data &&
            correlation.len >= (int64_t)receipt->correlation_len) {
            memcpy(correlation.data, receipt->correlation, receipt->correlation_len);
        }
        receipt->claimed = 1;
        return (int64_t)receipt->correlation_len + 1;
    }
    return 0;
}

int64_t silly_client_log_claim(
    int64_t epoch, int64_t token, int64_t cancel, client_ints fields, client_bytes correlation) {
    if (!fields.data || fields.len < 5) {
        return -C_INVALID;
    }
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    if (!slot && token) {
        int64_t receipt_result = client_log_claim_receipt(epoch, token, fields, correlation);
        pthread_mutex_unlock(&client_lock);
        return receipt_result;
    }
    if (!token && epoch && epoch == client_pool.epoch) {
        slot = client_log_unclaimed();
    }
    if (!slot || slot->log_claimed || (slot->status < C_COMPLETED && !cancel)) {
        pthread_mutex_unlock(&client_lock);
        return 0;
    }
    int live = slot->status == C_QUEUED || slot->status == C_ACTIVE;
    if (live && cancel) {
        slot->cancelled = 1;
        client_clear_informational(slot);
        client_wakeup();
    }
    fields.data[0] = slot->status;
    fields.data[1] = slot->error;
    if (live) {
        fields.data[0] = C_FAILED;
        fields.data[1] = C_CANCELLED;
    }
    fields.data[2] = slot->phase;
    fields.data[3] = slot->http_status;
    fields.data[4] = slot->log_hops;
    if (correlation.data && correlation.len >= (int64_t)slot->log_correlation_len &&
        slot->log_correlation_len) {
        memcpy(correlation.data, slot->log_correlation, slot->log_correlation_len);
    }
    int64_t length = (int64_t)slot->log_correlation_len;
    slot->log_claimed = 1;
    pthread_mutex_unlock(&client_lock);
    return length + 1;
}

int64_t silly_client_log_discard(int64_t epoch, int64_t token, int64_t cancel) {
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    if (!token && epoch && epoch == client_pool.epoch) {
        slot = client_log_unclaimed();
    }
    if (!slot || slot->log_claimed || (slot->status < C_COMPLETED && !cancel)) {
        pthread_mutex_unlock(&client_lock);
        return 0;
    }
    if (slot->status < C_COMPLETED && cancel) {
        slot->cancelled = 1;
        client_clear_informational(slot);
        client_wakeup();
    }
    slot->log_claimed = 1;
    pthread_mutex_unlock(&client_lock);
    return 1;
}

int64_t silly_client_finished_worker(int64_t epoch) {
    pthread_mutex_lock(&client_lock);
    int64_t result = 0;
    if (!epoch || epoch != client_pool.epoch) {
        result = -C_STALE;
    } else if (client_pool.stopping && client_pool.exited) {
        result = 1;
    }
    pthread_mutex_unlock(&client_lock);
    return result;
}

static int client_curl_error(CURLcode code) {
    switch (code) {
    case CURLE_OK:
        return 0;
    case CURLE_COULDNT_RESOLVE_HOST:
    case CURLE_COULDNT_RESOLVE_PROXY:
        return C_DNS;
    case CURLE_COULDNT_CONNECT:
        return C_CONNECT;
    case CURLE_PEER_FAILED_VERIFICATION:
    case CURLE_SSL_CONNECT_ERROR:
    case CURLE_SSL_CERTPROBLEM:
    case CURLE_SSL_CIPHER:
    case CURLE_SSL_CACERT_BADFILE:
    case CURLE_SSL_ISSUER_ERROR:
        return C_TLS;
    case CURLE_OPERATION_TIMEDOUT:
        return C_TIMEOUT;
    case CURLE_RECV_ERROR:
    case CURLE_SEND_ERROR:
    case CURLE_PARTIAL_FILE:
    case CURLE_GOT_NOTHING:
        return C_RESET;
    case CURLE_UNSUPPORTED_PROTOCOL:
    case CURLE_URL_MALFORMAT:
        return C_INVALID;
    case CURLE_WEIRD_SERVER_REPLY:
        return C_PROTOCOL;
    case CURLE_BAD_CONTENT_ENCODING:
        return C_DECODING;
    default:
        return C_INTERNAL;
    }
}

static void client_global_init(void) {
    client_global_error = curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK;
}

static void client_decode_pump(struct client_slot *slot) {
    if (slot->error || !slot->encoding || slot->pending != slot->taken) {
        return;
    }
    if (slot->encoding > 2) {
        slot->error = C_DECODING;
        return;
    }
    size_t input = slot->encoded_count - slot->encoded_taken;
    if (slot->decode_end) {
        if (!input) {
            return;
        }
        if (slot->encoding != 1 || inflateReset2(&slot->inflater, 31) != Z_OK) {
            slot->error = C_DECODING;
            return;
        }
        slot->decode_end = 0;
    }
    if (!slot->inflater_started) {
        int window_bits = 15;
        if (slot->encoding == 1) {
            window_bits = 31;
        }
        int result = inflateInit2(&slot->inflater, window_bits);
        if (result != Z_OK) {
            slot->error = C_INTERNAL;
            return;
        }
        slot->inflater_started = 1;
    }
    slot->inflater.next_in = slot->encoded + slot->encoded_taken;
    slot->inflater.avail_in = (uInt)input;
    slot->inflater.next_out = slot->body;
    slot->inflater.avail_out = (uInt)sizeof slot->body;
    int flush = Z_NO_FLUSH;
    if (slot->network_done && !input) {
        flush = Z_FINISH;
    }
    int result = inflate(&slot->inflater, flush);
    slot->encoded_taken += input - slot->inflater.avail_in;
    size_t produced = sizeof slot->body - slot->inflater.avail_out;
    if ((int64_t)produced > client_pool.options[3] - slot->total) {
        slot->error = C_LIMIT;
        return;
    }
    if (produced) {
        slot->pending = produced;
        slot->taken = 0;
        slot->total += (int64_t)produced;
        slot->activity_ms = client_now();
        client_notify();
    }
    if (result == Z_STREAM_END) {
        slot->decode_end = 1;
    } else if ((result != Z_OK && result != Z_BUF_ERROR) ||
               (slot->network_done && slot->encoded_taken == slot->encoded_count && !produced)) {
        slot->error = C_DECODING;
    }
}

static size_t client_body(char *bytes, size_t size, size_t count, void *opaque) {
    struct client_slot *slot = opaque;
    if (size && count > SIZE_MAX / size) {
        return 0;
    }
    size_t length = size * count;
    pthread_mutex_lock(&client_lock);
    if (slot->cancelled) {
        pthread_mutex_unlock(&client_lock);
        return 0;
    }
    if (slot->decoded) {
        if (slot->encoded_count != slot->encoded_taken) {
            slot->paused = 1;
            ++slot->pauses;
            client_notify();
            pthread_mutex_unlock(&client_lock);
            return CURL_WRITEFUNC_PAUSE;
        }
        if (length > sizeof slot->encoded) {
            slot->error = C_LIMIT;
        } else {
            if (length) {
                memcpy(slot->encoded, bytes, length);
            }
            slot->encoded_count = length;
            slot->encoded_taken = 0;
            slot->activity_ms = client_now();
            client_decode_pump(slot);
        }
        int error = slot->error;
        pthread_mutex_unlock(&client_lock);
        if (error) {
            return 0;
        }
        return length;
    }
    if (slot->pending != slot->taken) {
        slot->paused = 1;
        ++slot->pauses;
        client_notify();
        pthread_mutex_unlock(&client_lock);
        return CURL_WRITEFUNC_PAUSE;
    }
    if (length > sizeof slot->body || (int64_t)length > client_pool.options[3] - slot->total) {
        slot->error = C_LIMIT;
        pthread_mutex_unlock(&client_lock);
        return 0;
    }
    if (length) {
        memcpy(slot->body, bytes, length);
    }
    slot->pending = length;
    slot->taken = 0;
    slot->total += (int64_t)length;
    slot->phase = P_BODY;
    slot->activity_ms = client_now();
    client_notify();
    pthread_mutex_unlock(&client_lock);
    return length;
}

static int client_header_is(const char *bytes, size_t length, const char *name) {
    size_t n = strlen(name);
    return length > n && !strncasecmp(bytes, name, n) && bytes[n] == ':';
}

static void client_header_trim(const char *bytes, size_t *first, size_t *last) {
    while (*first < *last && (bytes[*first] == ' ' || bytes[*first] == '\t')) {
        ++*first;
    }
    while (*last > *first && (bytes[*last - 1] == '\r' || bytes[*last - 1] == '\n' ||
                                 bytes[*last - 1] == ' ' || bytes[*last - 1] == '\t')) {
        --*last;
    }
}

static void client_record_response_timing(struct client_slot *slot) {
    if (!slot->capture_timing || slot->timing_response_ms >= 0) {
        return;
    }
    slot->timing_response_ms = client_now();
    if (slot->timing_send_event_ms >= 0 && (!slot->body_mode || slot->upload_done)) {
        slot->timing_sent_ms = slot->timing_send_event_ms;
    }
}

static void client_header_status(struct client_slot *slot, const char *bytes, size_t length) {
    int status_offset = -1;
    if (length >= 12 && !memcmp(bytes, "HTTP/1.", 7) &&
        (bytes[7] == '0' || bytes[7] == '1') && bytes[8] == ' ' &&
        (length == 12 || bytes[12] == ' ' || bytes[12] == '\r' || bytes[12] == '\n')) {
        status_offset = 9;
    } else if (length >= 10 && !memcmp(bytes, "HTTP/2 ", 7) &&
               (length == 10 || bytes[10] == ' ' || bytes[10] == '\r' || bytes[10] == '\n')) {
        status_offset = 7;
    }
    if (status_offset >= 0 && bytes[status_offset] >= '0' && bytes[status_offset] <= '9' &&
        bytes[status_offset + 1] >= '0' && bytes[status_offset + 1] <= '9' &&
        bytes[status_offset + 2] >= '0' && bytes[status_offset + 2] <= '9') {
        slot->http_status = (bytes[status_offset] - '0') * 100 +
                            (bytes[status_offset + 1] - '0') * 10 +
                            (bytes[status_offset + 2] - '0');
        slot->header_count = 0;
        slot->trailer_count = 0;
        slot->final_ready = 0;
        slot->head_open = 1;
        slot->decoded = 0;
        slot->encoding = 0;
        slot->location[0] = 0;
        slot->location_error = 0;
        slot->bodyless =
            !strcmp(slot->method, "HEAD") || slot->http_status == 204 || slot->http_status == 304;
        if (slot->http_status < 200) {
            ++slot->interim_count;
        } else {
            slot->phase = P_BODY;
            client_record_response_timing(slot);
        }
        if (slot->http_status == 101) {
            slot->error = C_PROTOCOL;
        }
        if (slot->expect_active) {
            if (slot->http_status == 100 && slot->expect_state == CLIENT_EXPECT_WAITING) {
                slot->expect_state = CLIENT_EXPECT_CONTINUE;
            } else if ((slot->http_status >= 200 && slot->expect_state == CLIENT_EXPECT_WAITING) ||
                       (slot->http_status >= 400 && !slot->upload_done)) {
                slot->expect_state = CLIENT_EXPECT_REJECTED;
            }
        }
    }
}

static void client_header_encoding(struct client_slot *slot, const char *bytes, size_t length) {
    if (!client_header_is(bytes, length, "Content-Encoding") || !slot->decode || slot->bodyless) {
        return;
    }
    size_t first = 17;
    size_t last = length;
    client_header_trim(bytes, &first, &last);
    if (last <= first || (last - first == 8 && strncasecmp(bytes + first, "identity", 8) == 0)) {
        return;
    }
    slot->decoded = 1;
    if (slot->encoding) {
        slot->encoding = 3;
        return;
    }
    if (last - first == 4 && strncasecmp(bytes + first, "gzip", 4) == 0) {
        slot->encoding = 1;
    } else if (last - first == 7 && strncasecmp(bytes + first, "deflate", 7) == 0) {
        slot->encoding = 2;
    } else {
        slot->encoding = 3;
    }
}

static void client_header_location(struct client_slot *slot, const char *bytes, size_t length) {
    if (client_header_is(bytes, length, "Location")) {
        size_t first = 9;
        size_t last = length;
        client_header_trim(bytes, &first, &last);
        for (size_t at = first; at < last; ++at) {
            if ((unsigned char)bytes[at] < 32 || (unsigned char)bytes[at] == 127) {
                slot->location_error = C_PROTOCOL;
            }
        }
        if (last - first > CLIENT_URL) {
            slot->location_error = C_LIMIT;
        } else if (slot->location[0]) {
            slot->location_error = C_PROTOCOL;
        } else {
            memcpy(slot->location, bytes + first, last - first);
            slot->location[last - first] = 0;
        }
    }
}

static void client_clear_informational(struct client_slot *slot) {
    while (slot->informational_first) {
        struct client_informational *block = slot->informational_first;
        slot->informational_first = block->next;
        free(block);
    }
    slot->informational_last = NULL;
    slot->informational_pending = 0;
}

static void client_capture_informational(struct client_slot *slot) {
    if (!slot->capture_informational || slot->http_status < 100 || slot->http_status == 101 ||
        slot->error) {
        return;
    }
    if (slot->informational_pending >= CLIENT_INFORMATIONAL_MAX) {
        slot->error = C_LIMIT;
        return;
    }
    struct client_informational *block = malloc(sizeof *block + slot->header_count);
    if (!block) {
        slot->error = C_INTERNAL;
        client_clear_informational(slot);
        return;
    }
    block->next = NULL;
    block->length = slot->header_count;
    memcpy(block->bytes, slot->headers, block->length);
    if (slot->informational_last) {
        slot->informational_last->next = block;
    } else {
        slot->informational_first = block;
    }
    slot->informational_last = block;
    ++slot->informational_pending;
}

static void client_record_open_head(struct client_slot *slot, const char *bytes, size_t length) {
    int end_of_head =
        (length == 2 && bytes[0] == '\r' && bytes[1] == '\n') || (length == 1 && bytes[0] == '\n');
    if (slot->http_status < 200 && !slot->capture_informational) {
        if (end_of_head) {
            slot->head_open = 0;
        }
        return;
    }
    if (length > sizeof slot->headers - slot->header_count) {
        slot->error = C_LIMIT;
        return;
    }
    memcpy(slot->headers + slot->header_count, bytes, length);
    slot->header_count += length;
    if (slot->http_status >= 200) {
        client_header_encoding(slot, bytes, length);
        client_header_location(slot, bytes, length);
    }
    if (!end_of_head) {
        return;
    }
    slot->head_open = 0;
    if (slot->http_status >= 200) {
        slot->final_ready = 1;
        slot->trailer_count = 0;
    } else {
        client_capture_informational(slot);
        slot->header_count = 0;
    }
}

static void client_header_record(struct client_slot *slot, const char *bytes, size_t length) {
    if (slot->head_open) {
        client_record_open_head(slot, bytes, length);
        return;
    }
    if (slot->final_ready && !slot->bodyless && slot->http_status >= 200) {
        size_t used = slot->header_count + slot->trailer_count;
        if (length > sizeof slot->headers - used) {
            slot->error = C_LIMIT;
            return;
        }
        memcpy(slot->headers + used, bytes, length);
        slot->trailer_count += length;
    }
}

static size_t client_header(char *bytes, size_t size, size_t count, void *opaque) {
    struct client_slot *slot = opaque;
    if (size && count > SIZE_MAX / size) {
        return 0;
    }
    size_t length = size * count;
    pthread_mutex_lock(&client_lock);
    if (slot->cancelled) {
        pthread_mutex_unlock(&client_lock);
        return 0;
    }
    if ((int64_t)length > client_pool.options[2] - (int64_t)slot->header_total) {
        slot->error = C_LIMIT;
        pthread_mutex_unlock(&client_lock);
        return 0;
    }
    slot->header_total += length;
    client_header_status(slot, bytes, length);
    client_header_record(slot, bytes, length);
    if (slot->final_ready) {
        slot->phase = P_BODY;
    }
    slot->activity_ms = client_now();
    int error = slot->error;
    int expect_notify = slot->expect_active &&
                        (slot->http_status == 100 || slot->expect_state == CLIENT_EXPECT_REJECTED);
    int unpause_rejected =
        (slot->expect_active && slot->expect_state == CLIENT_EXPECT_REJECTED &&
         slot->send_paused && slot->easy != NULL);
    if (unpause_rejected) {
        slot->send_paused = 0;
    }
    CURL *easy_handle = slot->easy;
    if (slot->http_status >= 200 || error || (slot->capture_informational && !slot->head_open) ||
        expect_notify) {
        client_notify();
    }
    pthread_mutex_unlock(&client_lock);
    if (unpause_rejected && !error) {
        curl_easy_pause(easy_handle, CURLPAUSE_CONT);
    }
    if (error) {
        return 0;
    }
    return length;
}

static size_t client_upload_read(char *out, size_t size, size_t count, void *opaque) {
    struct client_slot *slot = opaque;
    if (size && count > SIZE_MAX / size) {
        return CURL_READFUNC_ABORT;
    }
    size_t capacity = size * count;
    pthread_mutex_lock(&client_lock);
    if (slot->cancelled || slot->error || (slot->backend && !slot->lease.grants) ||
        (slot->expect_active && slot->expect_state == CLIENT_EXPECT_REJECTED)) {
        pthread_mutex_unlock(&client_lock);
        return CURL_READFUNC_ABORT;
    }
    if (slot->expect_active && slot->expect_state == CLIENT_EXPECT_WAITING) {
        slot->expect_state = CLIENT_EXPECT_TIMED_OUT;
        client_notify();
    }
    size_t available = slot->upload_count - slot->upload_taken;
    if (!available && !slot->upload_eof) {
        slot->send_paused = 1;
        client_notify();
        pthread_mutex_unlock(&client_lock);
        return CURL_READFUNC_PAUSE;
    }
    size_t amount = available;
    if (capacity < amount) {
        amount = capacity;
    }
    if (amount) {
        memcpy(out, slot->upload + slot->upload_taken, amount);
        slot->upload_taken += amount;
        slot->upload_sent += (int64_t)amount;
        slot->activity_ms = client_now();
    }
    if ((!amount && slot->upload_eof) ||
        (slot->upload_length >= 0 && slot->upload_sent == slot->upload_length)) {
        slot->upload_done = 1;
        if (!slot->final_ready) {
            slot->phase = P_RESPONSE;
            slot->phase_ms = client_now();
        }
    }
    client_notify();
    pthread_mutex_unlock(&client_lock);
    return amount;
}

static int client_debug(CURL *easy, curl_infotype type, char *data, size_t length, void *opaque) {
    (void)easy;
    struct client_slot *slot = opaque;
    if (type == CURLINFO_TEXT) {
        telemetry_debug_text(&client_pool, slot, data, length);
    }
    if (!slot->capture_timing || (type != CURLINFO_HEADER_OUT && type != CURLINFO_DATA_OUT)) {
        return 0;
    }
    pthread_mutex_lock(&client_lock);
    if (slot->status == C_ACTIVE && !slot->cancelled && slot->timing_sent_ms < 0) {
        slot->timing_send_event_ms = client_now();
    }
    pthread_mutex_unlock(&client_lock);
    return 0;
}

static CURLSH *backend_take_idle(
    struct client_slot *slot, struct backend_ticket *ticket, int64_t now_ms);

#include "pool_selection.inc"
#include "../native_tunnel/pool_tunnel.inc"
#include "../native_h3/quic_bridge.inc"
static int client_wait_writable(curl_socket_t fd, int64_t deadline_ms) {
    int64_t remaining = deadline_ms - client_now();
    if (remaining <= 0) {
        return 0;
    }
    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
    for (;;) {
        int rc = poll(&pfd, 1, (int)remaining);
        if (rc > 0) {
            return (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) ? 0 : 1;
        }
        if (rc < 0 && errno == EINTR) {
            remaining = deadline_ms - client_now();
            if (remaining <= 0) {
                return 0;
            }
            continue;
        }
        return 0;
    }
}

static int client_connect_and_send_proxy(
    struct client_slot *slot, curl_socket_t fd, const struct curl_sockaddr *address) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return 0;
    }
#ifdef SO_NOSIGPIPE
    int nosigpipe = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosigpipe, sizeof nosigpipe);
#endif
    int64_t timeout_ms = client_pool.options[5] > 0 ? client_pool.options[5] : 5000;
    int64_t deadline_ms = client_now() + timeout_ms;
    int rc = connect(fd, &address->addr, address->addrlen);
    if (rc < 0) {
        if (errno != EINPROGRESS || !client_wait_writable(fd, deadline_ms)) {
            return 0;
        }
        int err = 0;
        socklen_t errlen = sizeof err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) < 0 || err != 0) {
            return 0;
        }
    }
    size_t sent = 0;
    while (sent < slot->proxy_header_len) {
        ssize_t n = send(fd, slot->proxy_header + sent, slot->proxy_header_len - sent, 0);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) &&
            client_wait_writable(fd, deadline_ms)) {
            continue;
        }
        return 0;
    }
    return 1;
}

static curl_socket_t client_open_proxy_socket(
    void *opaque, curlsocktype purpose, struct curl_sockaddr *address) {
    struct client_slot *slot = opaque;
    if (purpose != CURLSOCKTYPE_IPCXN) {
        return CURL_SOCKET_BAD;
    }
    curl_socket_t created = socket(address->family, address->socktype, address->protocol);
    if (created == CURL_SOCKET_BAD) {
        return CURL_SOCKET_BAD;
    }
    if (slot->proxy_protocol && !client_connect_and_send_proxy(slot, created, address)) {
        close(created);
        return CURL_SOCKET_BAD;
    }
    return created;
}

static int client_sockopt_proxy(void *opaque, curl_socket_t curlfd, curlsocktype purpose) {
    (void)curlfd;
    struct client_slot *slot = opaque;
    if (slot && slot->proxy_protocol && purpose == CURLSOCKTYPE_IPCXN) {
        return CURL_SOCKOPT_ALREADY_CONNECTED;
    }
    return CURL_SOCKOPT_OK;
}

#include "pool_provider.inc"

static int backend_socket_matches_expected(struct client_slot *slot, char *primary, char *local,
    int port, int local_port) {
    struct backend_pool *pool = slot->backend;
    if (pool->unix_lengths[slot->lease.member] > 0) {
        return backend_unix_socket_matches(
            slot->expected_socket, pool->unix_paths + pool->unix_offsets[slot->lease.member]);
    }
    return backend_socket_matches(
               slot->expected_socket, (struct backend_endpoint){ local, local_port, 0 }) &&
           backend_socket_matches(
               slot->expected_socket, (struct backend_endpoint){ primary, port, 1 });
}

static int client_prereq(void *opaque, char *primary, char *local, int port, int local_port) {
    (void)primary;
    (void)local;
    (void)port;
    (void)local_port;
    struct client_slot *slot = opaque;
    pthread_mutex_lock(&client_lock);
    if (slot->backend) {
        int allowed =
            !slot->cancelled && !client_pool.stopping && !client_expired(slot, client_now()) &&
            (!slot->reuse_only || (slot->expected_socket != CURL_SOCKET_BAD &&
                                      backend_generation(slot->backend, slot->expected_socket) ==
                                          slot->expected_generation &&
                                      backend_socket_matches_expected(
                                          slot, primary, local, port, local_port)));
        if (!allowed || !silly_pool_grant(&slot->lease)) {
            if (slot->reuse_only && !slot->lease.grants) {
                slot->reuse_failed = 1;
            }
            pthread_mutex_unlock(&client_lock);
            return CURL_PREREQFUNC_ABORT;
        }
#ifdef SILLY_CLIENT_POOL_METRICS
        ++client_pool.metrics_grants;
        if (slot->reuse_only) {
            ++client_pool.metrics_idle;
        }
#endif
    }
    slot->phase = P_RESPONSE;
    if (slot->body_mode && !slot->upload_done) {
        slot->phase = P_UPLOAD;
    }
    slot->phase_ms = slot->activity_ms = client_now();
    if (slot->capture_timing && slot->timing_ready_ms < 0) {
        slot->timing_ready_ms = slot->phase_ms;
    }
    int cancelled = slot->cancelled;
    pthread_mutex_unlock(&client_lock);
    if (cancelled) {
        return CURL_PREREQFUNC_ABORT;
    }
    return CURL_PREREQFUNC_OK;
}

static CURLcode client_configure_connection_policy(struct client_slot *slot) {
    CURL *easy = slot->easy;
    CURLcode code;
    if (slot->direct_uncached || slot->proxy_protocol) {
        code = curl_easy_setopt(easy, CURLOPT_FRESH_CONNECT, 1L);
        if (code != CURLE_OK) {
            return code;
        }
        code = curl_easy_setopt(easy, CURLOPT_FORBID_REUSE, 1L);
        if (code != CURLE_OK) {
            return code;
        }
    }
    const struct client_tls_policy *policy =
        &client_pool.tls_policies.policies[slot->tls_policy_id];
    long verify = policy->verify_peer ? 1L : 0L;
    long verify_host = policy->verify_peer ? 2L : 0L;
    code = curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, verify);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, verify_host);
    if (code != CURLE_OK) {
        return code;
    }
    if (policy->ca_file && policy->ca_file[0]) {
        code = curl_easy_setopt(easy, CURLOPT_CAINFO, policy->ca_file);
        if (code != CURLE_OK) {
            return code;
        }
    }
    return CURLE_OK;
}

static void client_h2_resolve_slot(struct client_slot *slot) {
    int64_t ratio = client_pool.root_h2_ratio;
    if (slot->h2_ratio_config >= 0) {
        ratio = slot->h2_ratio_config;
    }
    int force = client_pool.root_h2_force_cleartext > 0;
    if (slot->h2_force_cleartext >= 0) {
        force = slot->h2_force_cleartext > 0;
    }
    int32_t max_streams = client_pool.root_h2_max_streams;
    if (slot->h2_max_streams > 0) {
        max_streams = slot->h2_max_streams;
    }
    if (max_streams < 1) {
        max_streams = CLIENT_H2_DEFAULT_MAX_STREAMS;
    }
    slot->h2_max_streams = max_streams;
    struct client_h2_mode_req mode_req = {
        .is_https = strncasecmp(slot->url, "https://", 8) == 0,
        .force_cleartext = force,
        .ratio = ratio,
    };
    slot->http_version_mode = client_h2_select_mode(&mode_req, &client_pool.h2_ratio_acc);
}

static void client_h2_origin_key(const struct client_slot *slot, char *out, size_t cap) {
    const char *url = slot->url;
    const char *scheme_end = strstr(url, "://");
    const char *cursor = scheme_end ? (scheme_end + 3) : url;
    while (*cursor && *cursor != '/' && *cursor != '?' && *cursor != '#') {
        ++cursor;
    }
    size_t origin_len = (size_t)(cursor - url);
    const char *unix_path = "";
    if (slot->backend && slot->lease.member >= 0 &&
        slot->backend->unix_lengths[slot->lease.member] > 0) {
        unix_path = slot->backend->unix_paths + slot->backend->unix_offsets[slot->lease.member];
    } else if (slot->unix_path[0]) {
        unix_path = slot->unix_path;
    }
    if (origin_len >= cap) {
        origin_len = cap - 1;
    }
    if (unix_path[0]) {
        snprintf(out, cap, "%.*s|unix:%s", (int)origin_len, url, unix_path);
    } else {
        snprintf(out, cap, "%.*s", (int)origin_len, url);
    }
}

static void client_h2_record_version(struct client_slot *slot, int ok) {
    if (slot->easy) {
        long http_ver = 0;
        if (curl_easy_getinfo(slot->easy, CURLINFO_HTTP_VERSION, &http_ver) == CURLE_OK) {
            if (http_ver == CURL_HTTP_VERSION_1_0) {
                slot->actual_http_version = CLIENT_ACTUAL_HTTP_1_0;
            } else if (http_ver == CURL_HTTP_VERSION_1_1) {
                slot->actual_http_version = CLIENT_ACTUAL_HTTP_1_1;
            } else if (http_ver == CURL_HTTP_VERSION_2_0) {
                slot->actual_http_version = CLIENT_ACTUAL_HTTP_2;
            }
        }
    }
    if (slot->h2_session_id > 0 && ((unsigned)slot->h2_flags & CLIENT_H2_FLAG_SESSION_HELD) != 0) {
        slot->h2_flags &= (uint8_t)~CLIENT_H2_FLAG_SESSION_HELD;
        struct client_h2_release_req rel_req = {
            .id = slot->h2_session_id,
            .actual_ver = slot->actual_http_version,
            .ok = ok,
            .keepalive_ms = slot->keepalive_timeout_ms,
            .now_ms = client_now(),
        };
        client_h2_session_release(client_pool.h2_sessions, &rel_req);
    }
}

static CURLcode client_configure_transport(struct client_slot *slot) {
    CURL *easy = slot->easy;
    CURLcode code;
    const struct client_tls_policy *tls_policy =
        &client_pool.tls_policies.policies[slot->tls_policy_id];
    int is_https = strncasecmp(slot->url, "https://", 8) == 0 && !slot->unix_path[0] &&
                   !(slot->backend && slot->lease.member >= 0 &&
                       slot->backend->unix_lengths[slot->lease.member] > 0);
    int use_h2 = slot->http_version_mode != CLIENT_HTTP_VER_1_1;
    CURLSH *h2_share = NULL;
    if (use_h2 && !slot->proxy_protocol) {
        int32_t table_cap = 3 * (int32_t)client_pool.options[0];
        struct client_h2_session_table *table =
            client_h2_table_ensure(&client_pool.h2_sessions, table_cap);
        if (!table) {
            return CURLE_OUT_OF_MEMORY;
        }
        char origin[CLIENT_H2_ORIGIN_MAX];
        client_h2_origin_key(slot, origin, sizeof origin);
        struct client_h2_acquire_req req = {
            .backend = slot->backend,
            .member = slot->backend ? slot->lease.member : -1,
            .origin = origin,
            .tls_verify_id = slot->tls_verify_id,
            .force_cleartext =
                slot->http_version_mode == CLIENT_HTTP_VER_2_PRIOR_KNOWLEDGE ? 1 : 0,
            .max_streams = slot->h2_max_streams,
            .forbid_idle = (slot->keepalive_timeout_ms <= 0) ? 1 : 0,
            .now_ms = client_now(),
        };
        slot->h2_session_id = client_h2_session_acquire(table, &req);
        struct client_h2_session *sess = client_h2_session_lookup(table, slot->h2_session_id);
        if (!sess || !sess->share) {
            return CURLE_OUT_OF_MEMORY;
        }
        slot->h2_flags |= CLIENT_H2_FLAG_SESSION_HELD;
        h2_share = sess->share;
        if (slot->h2_max_streams > client_pool.multi_h2_max_streams) {
            if (curl_multi_setopt(client_pool.multi, CURLMOPT_MAX_CONCURRENT_STREAMS,
                    (long)slot->h2_max_streams) == CURLM_OK) {
                client_pool.multi_h2_max_streams = slot->h2_max_streams;
            }
        }
    }
    int use_tls_cache = !use_h2 && is_https &&
                        tls_policy->cache_mode == CLIENT_TLS_CACHE_ENABLED &&
                        (!slot->backend || slot->keepalive_timeout_ms == 0 || slot->proxy_protocol);
    CURLSH *session_share = NULL;
    if (use_tls_cache) {
        slot->tls_cache_box = client_tls_cache_acquire(
            &client_pool.tls_cache, slot->tls_policy_id, tls_policy, slot->url, client_now());
        if (slot->tls_cache_box > 0) {
            slot->tls_share_mode = CLIENT_TLS_SHARE_SESSION;
            session_share = client_tls_cache_box_share(client_pool.tls_cache, slot->tls_cache_box);
        }
    }
    code = curl_easy_setopt(easy, CURLOPT_URL, slot->url);
    if (code != CURLE_OK) {
        return code;
    }
    if (slot->backend) {
        code = backend_configure_transport(slot);
        if (code != CURLE_OK) {
            return code;
        }
    } else if (slot->unix_path[0]) {
        code = curl_easy_setopt(easy, CURLOPT_UNIX_SOCKET_PATH, slot->unix_path);
        if (code != CURLE_OK) {
            return code;
        }
    }
    if (slot->proxy_protocol) {
        if (!slot->backend && !session_share) {
            code = curl_easy_setopt(easy, CURLOPT_SHARE, NULL);
            if (code != CURLE_OK) {
                return code;
            }
        }
        if (!slot->backend) {
            code = curl_easy_setopt(easy, CURLOPT_OPENSOCKETFUNCTION, client_open_proxy_socket);
            if (code != CURLE_OK) {
                return code;
            }
            code = curl_easy_setopt(easy, CURLOPT_OPENSOCKETDATA, slot);
            if (code != CURLE_OK) {
                return code;
            }
        }
        code = curl_easy_setopt(easy, CURLOPT_SOCKOPTFUNCTION, client_sockopt_proxy);
        if (code != CURLE_OK) {
            return code;
        }
        code = curl_easy_setopt(easy, CURLOPT_SOCKOPTDATA, slot);
        if (code != CURLE_OK) {
            return code;
        }
    }
    if (h2_share) {
        code = curl_easy_setopt(easy, CURLOPT_SHARE, h2_share);
        if (code != CURLE_OK) {
            return code;
        }
    } else if (session_share) {
        code = curl_easy_setopt(easy, CURLOPT_SHARE, session_share);
        if (code != CURLE_OK) {
            return code;
        }
    }
    long curl_http_ver = CURL_HTTP_VERSION_1_1;
    if (slot->http_version_mode == CLIENT_HTTP_VER_2TLS) {
        curl_http_ver = CURL_HTTP_VERSION_2TLS;
    } else if (slot->http_version_mode == CLIENT_HTTP_VER_2_PRIOR_KNOWLEDGE) {
        curl_http_ver = CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE;
    }
    code = curl_easy_setopt(easy, CURLOPT_HTTP_VERSION, curl_http_ver);
    if (code != CURLE_OK) {
        return code;
    }
    if (use_h2) {
        code = curl_easy_setopt(easy, CURLOPT_PIPEWAIT, 1L);
        if (code != CURLE_OK) {
            return code;
        }
    }
    code = curl_easy_setopt(easy, CURLOPT_PROTOCOLS_STR, "http,https");
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, 0L);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_PROXY, "");
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_DNS_CACHE_TIMEOUT, 0L);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(
        easy, CURLOPT_SSL_SESSIONID_CACHE, (session_share || h2_share) ? 1L : 0L);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
    if (code != CURLE_OK) {
        return code;
    }
    code = client_configure_connection_policy(slot);
    if (code != CURLE_OK) {
        return code;
    }
    long connect_timeout = (long)client_pool.options[5];
    if (slot->backend) {
        int64_t remaining = client_pool.options[5] - (client_now() - slot->phase_ms);
        connect_timeout = 1L;
        if (remaining > 0) {
            connect_timeout = (long)remaining;
        }
    }
    code = curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT_MS, connect_timeout);
    if (code != CURLE_OK) {
        return code;
    }
    return CURLE_OK;
}

static CURLcode client_configure_timing(struct client_slot *slot) {
    struct client_telemetry_slot *t = telemetry_slot_for(&client_pool, slot);
    int need_debug = slot->capture_timing || (t && t->capture_tls);
    if (!need_debug) {
        return CURLE_OK;
    }
    CURLcode code = curl_easy_setopt(slot->easy, CURLOPT_VERBOSE, 1L);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(slot->easy, CURLOPT_DEBUGFUNCTION, client_debug);
    if (code != CURLE_OK) {
        return code;
    }
    return curl_easy_setopt(slot->easy, CURLOPT_DEBUGDATA, slot);
}

static CURLcode client_configure_response(struct client_slot *slot) {
    CURL *easy = slot->easy;
    CURLcode code;
    code = curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, client_body);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_WRITEDATA, slot);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_HEADERFUNCTION, client_header);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_HEADERDATA, slot);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_PREREQFUNCTION, client_prereq);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_PREREQDATA, slot);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_PRIVATE, slot);
    if (code != CURLE_OK) {
        return code;
    }
    code = client_configure_timing(slot);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_CUSTOMREQUEST, slot->method);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_HTTP_TRANSFER_DECODING, 1L);
    if (code != CURLE_OK) {
        return code;
    }
    code = curl_easy_setopt(easy, CURLOPT_HTTP_CONTENT_DECODING, 0L);
    if (code != CURLE_OK) {
        return code;
    }
    if (slot->decode) {
        code = curl_easy_setopt(easy, CURLOPT_ACCEPT_ENCODING, "gzip, deflate");
        if (code != CURLE_OK) {
            return code;
        }
    }
    if (!strcmp(slot->method, "HEAD")) {
        code = curl_easy_setopt(easy, CURLOPT_NOBODY, 1L);
        if (code != CURLE_OK) {
            return code;
        }
    }
    return CURLE_OK;
}

static CURLcode client_configure_upload(struct client_slot *slot) {
    CURL *easy = slot->easy;
    CURLcode code;
    if (slot->body_mode) {
        code = curl_easy_setopt(easy, CURLOPT_UPLOAD, 1L);
        if (code != CURLE_OK) {
            return code;
        }
        code = curl_easy_setopt(easy, CURLOPT_READFUNCTION, client_upload_read);
        if (code != CURLE_OK) {
            return code;
        }
        code = curl_easy_setopt(easy, CURLOPT_READDATA, slot);
        if (code != CURLE_OK) {
            return code;
        }
        code = curl_easy_setopt(easy, CURLOPT_INFILESIZE_LARGE, (curl_off_t)slot->upload_length);
        if (code != CURLE_OK) {
            return code;
        }
        if (!slot->expect_active) {
            slot->custom_headers = curl_slist_append(NULL, "Expect:");
            if (!slot->custom_headers) {
                return CURLE_OUT_OF_MEMORY;
            }
        } else {
            slot->custom_headers = curl_slist_append(NULL, "Expect: 100-continue");
            if (!slot->custom_headers) {
                return CURLE_OUT_OF_MEMORY;
            }
            code = curl_easy_setopt(
                easy, CURLOPT_EXPECT_100_TIMEOUT_MS, (long)slot->expect_timeout_ms);
            if (code != CURLE_OK) {
                return code;
            }
        }
    }
    return CURLE_OK;
}

static CURLcode client_append_headers(struct client_slot *slot) {
    const char *start = slot->request_headers;
    while (*start) {
        const char *end = strstr(start, "\r\n");
        size_t length = (size_t)(end - start);
        char line[CLIENT_HEADERS + 1];
        memcpy(line, start, length);
        line[length] = 0;
        char *colon = strchr(line, ':');
        char *value = NULL;
        if (colon) {
            value = colon + 1;
        }
        while (value && (*value == ' ' || *value == '\t')) {
            ++value;
        }
        if (value && colon[1] && !*value) {
            *colon = ';';
            colon[1] = 0;
        }
        struct curl_slist *next = curl_slist_append(slot->custom_headers, line);
        if (!next) {
            return CURLE_OUT_OF_MEMORY;
        }
        slot->custom_headers = next;
        start = end + 2;
    }
    return CURLE_OK;
}

static CURLcode client_configure_headers(struct client_slot *slot) {
    CURL *easy = slot->easy;
    CURLcode code;
    code = client_append_headers(slot);
    if (code != CURLE_OK) {
        return code;
    }
    if (slot->log_proxy_owned && (slot->keepalive_timeout_ms == 0 || slot->proxy_protocol)) {
        if (slot->http_version_mode != CLIENT_HTTP_VER_2_PRIOR_KNOWLEDGE) {
            struct curl_slist *next = curl_slist_append(slot->custom_headers, "Connection: close");
            if (!next) {
                return CURLE_OUT_OF_MEMORY;
            }
            slot->custom_headers = next;
        }
        code = curl_easy_setopt(easy, CURLOPT_FORBID_REUSE, 1L);
        if (code != CURLE_OK) {
            return code;
        }
    }
    if (slot->custom_headers) {
        code = curl_easy_setopt(easy, CURLOPT_HTTPHEADER, slot->custom_headers);
        if (code != CURLE_OK) {
            return code;
        }
    }
    return CURLE_OK;
}

static CURLcode client_configure(struct client_slot *slot) {
    CURLcode code = client_configure_transport(slot);
    if (code != CURLE_OK) {
        return code;
    }
    code = client_configure_response(slot);
    if (code != CURLE_OK) {
        return code;
    }
    code = client_configure_upload(slot);
    if (code != CURLE_OK) {
        return code;
    }
    code = client_configure_headers(slot);
    return code;
}

static void client_drop_easy(struct client_slot *slot) {
    if (slot->easy) {
        curl_multi_remove_handle(client_pool.multi, slot->easy);
        curl_easy_cleanup(slot->easy);
        slot->easy = NULL;
        curl_slist_free_all(slot->custom_headers);
        slot->custom_headers = NULL;
    }
    if (slot->tls_cache_box > 0) {
        client_tls_cache_release(client_pool.tls_cache, slot->tls_cache_box);
        slot->tls_cache_box = 0;
        slot->tls_share_mode = CLIENT_TLS_SHARE_NONE;
    }
}

static void client_reset_slot(struct client_slot *slot) {
    if (slot->tls_cache_box > 0) {
        client_tls_cache_release(client_pool.tls_cache, slot->tls_cache_box);
        slot->tls_cache_box = 0;
        slot->tls_share_mode = CLIENT_TLS_SHARE_NONE;
    }
    client_tls_policy_release(&client_pool.tls_policies, slot->tls_policy_id);
    backend_direct_release(slot);
    client_receipt_free(slot->receipt);
    memset(slot, 0, sizeof *slot);
    slot->status = C_FREE;
    slot->selected_member = -1;
}

static void client_complete(struct client_slot *slot, int error, CURLcode code) {
    long status = 0;
    long connects = 0;
    if (slot->backend && slot->network_done && !slot->easy) {
        status = slot->http_status;
        connects = (long)slot->connects;
    }
    int64_t completion_ms = -1;
    if (!error && slot->capture_timing && slot->timing_complete_ms < 0) {
        completion_ms = client_now();
    }
    if (slot->easy) {
        curl_easy_getinfo(slot->easy, CURLINFO_RESPONSE_CODE, &status);
        curl_easy_getinfo(slot->easy, CURLINFO_NUM_CONNECTS, &connects);
        telemetry_record_complete(&client_pool, slot, connects);
        client_h2_record_version(slot, !error && !slot->cancelled && !slot->error);
        pthread_mutex_lock(&client_lock);
        int remember = !error && !slot->cancelled && !slot->error && slot->backend;
        pthread_mutex_unlock(&client_lock);
        if (remember) {
            backend_remember(slot);
        }
        if (slot->tls_cache_box > 0) {
            client_tls_cache_mark_result(client_pool.tls_cache, slot->tls_cache_box,
                !error && !slot->cancelled && !slot->error);
        }
        client_drop_easy(slot);
    }
    backend_drop_share(slot);
    if (slot->inflater_started) {
        inflateEnd(&slot->inflater);
        slot->inflater_started = 0;
    }
    pthread_mutex_lock(&client_lock);
    if (slot->status == C_ACTIVE) {
        --client_pool.active;
    }
    if (slot->cancelled) {
        error = C_CANCELLED;
    }
    if (slot->error && error != C_CANCELLED) {
        error = slot->error;
    }
    backend_finish_slot(slot, error);
    slot->error = error;
    slot->native_code = code;
    slot->status = C_COMPLETED;
    if (error) {
        slot->status = C_FAILED;
    }
    if (!error) {
        slot->phase = P_COMPLETE;
        if (completion_ms >= 0) {
            slot->timing_complete_ms = completion_ms;
        }
    }
    slot->http_status = status;
    slot->connects = connects;
    if (error) {
        slot->pending = slot->taken = 0;
    }
    if (error == C_CANCELLED || slot->abandoned) {
        client_clear_informational(slot);
    }
    if (slot->abandoned) {
        client_reset_slot(slot);
    }
    client_notify();
    pthread_mutex_unlock(&client_lock);
}

static int client_expired(struct client_slot *slot, int64_t now) {
    const int64_t *o = client_pool.options;
    if (o[8] && now - slot->admitted_ms >= o[8]) {
        return 1;
    }
    if (slot->status == C_QUEUED) {
        return now - slot->admitted_ms >= o[4];
    }
    if (slot->phase == P_CONNECT) {
        return now - slot->phase_ms >= o[5];
    }
    if (slot->phase == P_RESPONSE) {
        return now - slot->phase_ms >= o[6];
    }
    return now - slot->activity_ms >= o[7];
}

static struct client_slot *client_next_queued(void) {
    struct client_slot *next = NULL;
    if (client_pool.stopping || client_pool.active >= client_pool.options[0]) {
        return NULL;
    }
    for (int i = 0; i < client_pool.capacity; ++i) {
        struct client_slot *slot = &client_pool.slots[i];
        if (slot->status == C_QUEUED && (!next || slot->token < next->token)) {
            next = slot;
        }
    }
    return next;
}

static void client_activate(struct client_slot *slot) {
    slot->status = C_ACTIVE;
    slot->phase = P_CONNECT;
    slot->phase_ms = slot->activity_ms = client_now();
    if (slot->capture_timing && slot->timing_start_ms < 0) {
        slot->timing_start_ms = slot->phase_ms;
    }
    ++client_pool.active;
}

static void client_start_attempt(struct client_slot *slot) {
    if (slot->backend) {
        if (!backend_url(slot)) {
            client_complete(slot, C_LIMIT, CURLE_OK);
            return;
        }
        client_h2_resolve_slot(slot);
        if (!backend_share_prepare(slot)) {
            client_complete(slot, C_INTERNAL, CURLE_FAILED_INIT);
            return;
        }
    } else {
        client_h2_resolve_slot(slot);
    }
    if (!slot->easy) {
        slot->easy = curl_easy_init();
    }
    CURLcode code = CURLE_OUT_OF_MEMORY;
    if (slot->easy) {
        code = client_configure(slot);
    }
    if (code != CURLE_OK || curl_multi_add_handle(client_pool.multi, slot->easy) != CURLM_OK) {
        int error = client_curl_error(code);
        if (!error) {
            error = C_INTERNAL;
        }
        client_complete(slot, error, code);
    }
}

static void client_admit_queued(void) {
    for (int turn = 0; turn < client_pool.capacity; ++turn) {
        pthread_mutex_lock(&client_lock);
        struct client_slot *next = client_next_queued();
        if (!next) {
            pthread_mutex_unlock(&client_lock);
            return;
        }
        int cancel = next->cancelled;
        int expired = client_expired(next, client_now());
        if (!cancel && !expired) {
            client_activate(next);
            if (next->backend) {
                backend_plan(next);
            }
        }
        pthread_mutex_unlock(&client_lock);
        if (cancel || expired) {
            int error = C_TIMEOUT;
            if (cancel) {
                error = C_CANCELLED;
            }
            client_complete(next, error, CURLE_OK);
            continue;
        }
        if (!next->backend) {
            client_start_attempt(next);
        }
    }
}

static void backend_start_selected(struct client_slot *slot) {
    if (slot->lease.member < 0) {
        CURLcode prior = (CURLcode)slot->last_provider_code;
        int error = C_CONNECT;
        if (prior) {
            error = client_curl_error(prior);
        }
        client_complete(slot, error, prior);
    } else {
        client_start_attempt(slot);
    }
}

static void client_turn_slots(void) {
    for (int i = 0; i < client_pool.capacity; ++i) {
        struct client_slot *slot = &client_pool.slots[i];
        pthread_mutex_lock(&client_lock);
        int live = slot->status == C_QUEUED || slot->status == C_ACTIVE;
        int cancel = live && (slot->cancelled || client_pool.stopping);
        int expired = live && client_expired(slot, client_now());
        if (cancel) {
            slot->cancelled = 1;
        }
        if (live && !cancel && !expired && slot->decoded) {
            client_decode_pump(slot);
        }
        int decode_error = live && slot->error;
        int decoded_done = live && slot->network_done && slot->decode_end &&
                           slot->encoded_count == slot->encoded_taken;
        int recv_resume = live && !slot->network_done && slot->paused &&
                          slot->pending == slot->taken &&
                          slot->encoded_count == slot->encoded_taken;
        int send_resume = live && slot->send_paused &&
                          (slot->upload_count > slot->upload_taken || slot->upload_eof);
        int resume = !cancel && !expired && (recv_resume || send_resume);
        if (resume) {
            if (recv_resume) {
                slot->paused = 0;
            }
            if (send_resume) {
                slot->send_paused = 0;
            }
        }
        int selected = live && slot->backend && slot->selection_ready;
        if (selected) {
            slot->selection_ready = 0;
        }
        int mask = 0;
        if (slot->paused) {
            mask |= CURLPAUSE_RECV;
        }
        if (slot->send_paused) {
            mask |= CURLPAUSE_SEND;
        }
        pthread_mutex_unlock(&client_lock);
        if (cancel || expired) {
            int error = C_TIMEOUT;
            if (cancel) {
                error = C_CANCELLED;
            }
            client_complete(slot, error, CURLE_OK);
            continue;
        }
        if (selected) {
            backend_start_selected(slot);
            continue;
        }
        if (decode_error || decoded_done) {
            int error = 0;
            if (decode_error) {
                error = C_DECODING;
            }
            client_complete(slot, error, CURLE_OK);
            continue;
        }
        if (resume && slot->easy) {
            CURLcode code = curl_easy_pause(slot->easy, mask);
            if (code != CURLE_OK) {
                client_complete(slot, client_curl_error(code), code);
            }
        }
    }
    client_admit_queued();
}

static void client_record_network_completion(struct client_slot *slot) {
    if (slot->capture_timing && slot->timing_complete_ms < 0) {
        slot->timing_complete_ms = client_now();
    }
}

static int backend_retry(struct client_slot *slot, CURLcode code) {
    if (!slot->backend) {
        return 0;
    }
    pthread_mutex_lock(&client_lock);
    enum silly_pool_failure_kind kind =
        silly_pool_failure_kind(code, (SillyPoolAttempt){ .reuse_only = slot->reuse_only,
                                          .reuse_failed = slot->reuse_failed,
                                          .capacity_blocked = slot->capacity_blocked });
    int reuse_miss = kind == SILLY_POOL_IDLE_MISS;
    int fresh_failed = kind == SILLY_POOL_FRESH_FAILURE;
    int retry_kind = reuse_miss || (!slot->direct_backend && fresh_failed);
    int retry = !slot->lease.grants && !slot->error && !slot->cancelled && !client_pool.stopping &&
                !client_expired(slot, client_now()) && retry_kind;
#ifdef SILLY_CLIENT_POOL_METRICS
    if (retry && fresh_failed) {
        ++client_pool.metrics_pregrant_retry;
    }
    if (retry && reuse_miss) {
        ++client_pool.metrics_idle_miss;
    }
    if (slot->lease.grants && code != CURLE_OK) {
        ++client_pool.metrics_postgrant_failure;
    }
#endif
    if (retry) {
        backend_release_lease(slot, 0);
        if (fresh_failed) {
            slot->last_provider_code = (int64_t)code;
        }
        slot->reuse_only = 0;
        slot->reuse_failed = 0;
    }
    pthread_mutex_unlock(&client_lock);
    if (!retry) {
        return 0;
    }
    client_h2_record_version(slot, 0);
    client_drop_easy(slot);
    backend_drop_share(slot);
    pthread_mutex_lock(&client_lock);
    int cancelled = slot->cancelled || client_pool.stopping;
    int expired = client_expired(slot, client_now());
    if (!cancelled && !expired) {
        backend_plan(slot);
    }
    pthread_mutex_unlock(&client_lock);
    if (cancelled || expired) {
        int error = C_TIMEOUT;
        if (cancelled) {
            error = C_CANCELLED;
        }
        client_complete(slot, error, CURLE_OK);
    }
    return 1;
}

static void backend_network_complete(struct client_slot *slot) {
    long status = 0;
    long connects = 0;
    curl_easy_getinfo(slot->easy, CURLINFO_RESPONSE_CODE, &status);
    curl_easy_getinfo(slot->easy, CURLINFO_NUM_CONNECTS, &connects);
    client_h2_record_version(slot, 1);
    backend_remember(slot);
    client_drop_easy(slot);
    backend_drop_share(slot);
    pthread_mutex_lock(&client_lock);
    slot->http_status = status;
    slot->connects = connects;
    backend_release_lease(slot, 1);
    pthread_mutex_unlock(&client_lock);
}

static void client_finish_message(struct client_slot *slot, CURLcode result) {
    if (result == CURLE_ABORTED_BY_CALLBACK && slot->expect_active &&
        slot->expect_state == CLIENT_EXPECT_REJECTED && slot->final_ready && !slot->cancelled &&
        !slot->error) {
        result = CURLE_OK;
    }
    if (backend_retry(slot, result)) {
        return;
    }
    pthread_mutex_lock(&client_lock);
    int deferred = result == CURLE_OK && slot->decoded;
    if (deferred) {
        slot->network_done = 1;
        client_record_network_completion(slot);
        client_notify();
    }
    pthread_mutex_unlock(&client_lock);
    if (deferred && slot->backend) {
        backend_network_complete(slot);
    }
    if (!deferred) {
        int error = client_curl_error(result);
        if (slot->capacity_blocked) {
            error = C_LIMIT;
        }
        client_complete(slot, error, result);
    }
}

static void client_messages(void) {
    int count;
    CURLMsg *message;
    while ((message = curl_multi_info_read(client_pool.multi, &count))) {
        if (message->msg != CURLMSG_DONE) {
            continue;
        }
        struct client_slot *slot = NULL;
        curl_easy_getinfo(message->easy_handle, CURLINFO_PRIVATE, &slot);
        if (slot) {
            client_finish_message(slot, message->data.result);
        }
    }
}

static int64_t client_remaining_ms(const struct client_slot *slot, int64_t now) {
    if (slot->status == C_QUEUED) {
        return client_pool.options[4] - (now - slot->admitted_ms);
    }
    if (slot->phase == P_CONNECT) {
        return client_pool.options[5] - (now - slot->phase_ms);
    }
    if (slot->phase == P_RESPONSE) {
        return client_pool.options[6] - (now - slot->phase_ms);
    }
    return client_pool.options[7] - (now - slot->activity_ms);
}

static int client_poll_timeout(void) {
    int64_t now = client_now();
    int64_t timeout = client_pool.options[9];
    int64_t idle_expiry = backend_next_expiry();
    if (idle_expiry >= 0 && idle_expiry - now < timeout) {
        timeout = idle_expiry - now;
    }
    for (int i = 0; i < client_pool.capacity; ++i) {
        struct client_slot *slot = &client_pool.slots[i];
        if (slot->status != C_QUEUED && slot->status != C_ACTIVE) {
            continue;
        }
        if (slot->decoded && !slot->error && slot->pending == slot->taken &&
            (slot->encoded_count > slot->encoded_taken || slot->network_done)) {
            return 0;
        }
        int64_t remaining = client_remaining_ms(slot, now);
        if (remaining < timeout) {
            timeout = remaining;
        }
        if (client_pool.options[8]) {
            remaining = client_pool.options[8] - (now - slot->admitted_ms);
            if (remaining < timeout) {
                timeout = remaining;
            }
        }
    }
    if (timeout < 0) {
        return 0;
    }
    return (int)timeout;
}

static void client_break_pool(void) {
    for (int i = 0; i < client_pool.capacity; ++i) {
        pthread_mutex_lock(&client_lock);
        struct client_slot *slot = &client_pool.slots[i];
        int live = slot->status == C_QUEUED || slot->status == C_ACTIVE;
        pthread_mutex_unlock(&client_lock);
        if (live) {
            client_complete(slot, C_INTERNAL, CURLE_FAILED_INIT);
        }
    }
    pthread_mutex_lock(&client_lock);
    client_pool.stopping = 1;
    pthread_mutex_unlock(&client_lock);
}

static void *client_worker(void *unused) {
    (void)unused;
    for (;;) {
        backend_expire_idle(client_now());
        client_turn_slots();
        pthread_mutex_lock(&client_lock);
        int stop = client_pool.stopping;
        int live = 0;
        for (int i = 0; i < client_pool.capacity; ++i) {
            live +=
                client_pool.slots[i].status == C_QUEUED || client_pool.slots[i].status == C_ACTIVE;
        }
        if (stop && !live) {
            backend_expire_idle(INT64_MAX);
            CURLM *multi = client_pool.multi;
            client_pool.multi = NULL;
            pthread_mutex_unlock(&client_lock);
            curl_multi_cleanup(multi);
            client_h2_table_destroy(&client_pool.h2_sessions);
            pthread_mutex_lock(&client_lock);
            client_pool.exited = 1;
            client_notify();
            pthread_mutex_unlock(&client_lock);
            return NULL;
        }
        pthread_mutex_unlock(&client_lock);
        int running;
        CURLMcode result = curl_multi_perform(client_pool.multi, &running);
        client_messages();
        if (result != CURLM_OK) {
            client_break_pool();
            continue;
        }
        pthread_mutex_lock(&client_lock);
        int timeout = client_poll_timeout();
        pthread_mutex_unlock(&client_lock);
        if (curl_multi_poll(client_pool.multi, NULL, 0, timeout, NULL) != CURLM_OK) {
            client_break_pool();
        }
    }
}

static int client_copy_string(char *target, client_bytes value, int empty) {
    if ((!empty && value.len < 1) || value.len > CLIENT_URL || (!value.data && value.len)) {
        return 0;
    }
    for (int64_t i = 0; i < value.len; ++i) {
        if (value.data[i] < 32 || value.data[i] == 127) {
            return 0;
        }
    }
    if (value.len) {
        memcpy(target, value.data, (size_t)value.len);
    }
    target[value.len] = 0;
    return 1;
}

static int client_valid_options(client_ints options) {
    if (!options.data ||
        (options.len != 10 && options.len != 12 && options.len != 18 && options.len != 21 &&
         options.len != 23)) {
        return 0;
    }
    const int64_t *o = options.data;
    if (o[0] < 1 || o[0] > CLIENT_SLOTS || o[1] < 0 || o[1] > CLIENT_SLOTS - o[0] || o[2] < 1 ||
        o[2] > CLIENT_HEADERS || o[3] < 1) {
        return 0;
    }
    if (options.len >= 12 && (o[10] < 1 || o[10] > CLIENT_HEADERS || o[11] < 1)) {
        return 0;
    }
    if (options.len >= 18) {
        if ((o[12] != 0 && o[12] != 1) || (o[13] != 0 && o[13] != 1)) {
            return 0;
        }
        if (o[13] == 1 && (o[14] < 1 || o[14] > 1048576 || o[15] < 1 || o[15] > 315360000)) {
            return 0;
        }
        if (o[16] < 0 || o[16] > 4 || o[17] < 0) {
            return 0;
        }
    }
    if (options.len >= 21) {
        if (o[18] < 0 || o[18] > 100 || (o[19] != 0 && o[19] != 1) ||
            o[20] < 1 || o[20] > CLIENT_H2_MAX_STREAMS) {
            return 0;
        }
    }
    if (options.len == 23) {
        if ((o[21] != 0 && o[21] != 1) || o[22] < 1 || o[22] > CLIENT_EXPECT_MAX_TIMEOUT_MS) {
            return 0;
        }
    }
    for (int i = 4; i < 8; ++i) {
        if (o[i] < 1 || o[i] > INT_MAX) {
            return 0;
        }
    }
    return o[8] >= 0 && o[8] <= INT_MAX && o[9] >= 1 && o[9] <= 1000;
}

static int client_notification_pipe(int output[2]) {
    if (pipe(output)) {
        return 0;
    }
    for (int i = 0; i < 2; ++i) {
        if (fcntl(output[i], F_SETFL, O_NONBLOCK) < 0 ||
            fcntl(output[i], F_SETFD, FD_CLOEXEC) < 0) {
            close(output[0]);
            close(output[1]);
            return 0;
        }
    }
    return 1;
}

int64_t silly_client_http2_supported(void) {
    if (!silly_curl_ready()) {
        return 0;
    }
    const curl_version_info_data *version = curl_version_info(CURLVERSION_NOW);
    if (!version) {
        return 0;
    }
    return ((version->features & CURL_VERSION_HTTP2) != 0 && version->nghttp2_version &&
               version->nghttp2_version[0]) ? 1 : 0;
}

int64_t silly_client_start(client_ints options, client_bytes ca) {
    if (!client_valid_options(options)) {
        return -C_INVALID;
    }
    char ca_file[CLIENT_URL + 1];
    if (!client_copy_string(ca_file, ca, 1)) {
        return -C_INVALID;
    }
    if (!silly_curl_ready()) {
        return -C_UNSUPPORTED;
    }
    pthread_once(&client_once, client_global_init);
    if (client_global_error) {
        return -C_INTERNAL;
    }
    const curl_version_info_data *version = curl_version_info(CURLVERSION_NOW);
    if (version->version_num < 0x075500 || !(version->features & CURL_VERSION_ASYNCHDNS) ||
        !(version->features & CURL_VERSION_SSL)) {
        return -C_UNSUPPORTED;
    }
    int http2_ok = ((version->features & CURL_VERSION_HTTP2) != 0 && version->nghttp2_version &&
                       version->nghttp2_version[0]) ? 1 : 0;
    int64_t root_h2_ratio = (options.len >= 21) ? options.data[18] : CLIENT_H2_DEFAULT_RATIO;
    int root_h2_force = (options.len >= 21) ? (int)options.data[19] : 0;
    int32_t root_h2_max =
        (options.len >= 21) ? (int32_t)options.data[20] : CLIENT_H2_DEFAULT_MAX_STREAMS;
    if (root_h2_ratio > 0 && !http2_ok) {
        return -C_UNSUPPORTED;
    }
    pthread_mutex_lock(&client_lock);
    if (client_pool.epoch) {
        pthread_mutex_unlock(&client_lock);
        return -C_BUSY;
    }
    if (client_epoch_counter == INT64_MAX) {
        pthread_mutex_unlock(&client_lock);
        return -C_LIMIT;
    }
    memset(&client_pool, 0, sizeof client_pool);
#ifdef SILLY_CLIENT_POOL_METRICS
    atomic_init(&client_pool.metrics_sockets, 0);
    atomic_init(&client_pool.metrics_peak_idle, 0);
    atomic_init(&client_pool.metrics_peak_backend_sockets, 0);
#endif
    memcpy(client_pool.options, options.data,
        ((options.len < 12) ? (size_t)options.len : 12) * sizeof(int64_t));
    if (options.len == 10) {
        client_pool.options[10] = CLIENT_HEADERS;
        client_pool.options[11] = INT64_C(64) * 1024 * 1024;
    }
    memcpy(client_pool.ca_file, ca_file, strlen(ca_file) + 1);
    int32_t root_verify = (options.len >= 18) ? (int32_t)options.data[12] : CLIENT_TLS_VERIFY_PEER;
    int32_t root_cache = (options.len >= 18) ? (int32_t)options.data[13] : CLIENT_TLS_CACHE_ENABLED;
    int64_t root_cap = (options.len >= 18) ? options.data[14] : CLIENT_TLS_DEFAULT_CAPACITY;
    int64_t root_life = (options.len >= 18) ? options.data[15] : INT64_C(86400);
    int32_t root_scope = (options.len >= 18) ? (int32_t)options.data[16] : CLIENT_TLS_SCOPE_DEFAULT;
    int64_t root_scope_id = (options.len >= 18) ? options.data[17] : 0;
    client_pool.http2_supported = http2_ok;
    client_pool.root_h2_ratio = root_h2_ratio;
    client_pool.root_h2_force_cleartext = root_h2_force;
    client_pool.root_h2_max_streams = root_h2_max;
    client_pool.multi_h2_max_streams = root_h2_max;
    client_pool.expect_default = (options.len == 23) ? (int)options.data[21] : 0;
    client_pool.expect_timeout_ms =
        (options.len == 23) ? (int32_t)options.data[22] : CLIENT_EXPECT_DEFAULT_TIMEOUT_MS;
    if (!client_tls_policy_init(&client_pool.tls_policies, root_verify, ca_file, root_cache,
            root_cap, root_life, root_scope, root_scope_id)) {
        memset(&client_pool, 0, sizeof client_pool);
        pthread_mutex_unlock(&client_lock);
        return -C_INTERNAL;
    }
    client_pool.capacity = (int)(options.data[0] + options.data[1]);
    for (int i = 0; i < CLIENT_SLOTS; ++i) {
        client_pool.slots[i].status = C_FREE;
    }
    if (!client_notification_pipe(client_pool.notification)) {
        pthread_mutex_unlock(&client_lock);
        return -C_INTERNAL;
    }
    client_pool.multi = curl_multi_init();
    if (!client_pool.multi) {
        close(client_pool.notification[0]);
        close(client_pool.notification[1]);
        pthread_mutex_unlock(&client_lock);
        return -C_INTERNAL;
    }
    CURLMcode result =
        curl_multi_setopt(client_pool.multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, (long)options.data[0]);
    if (result == CURLM_OK) {
        result = curl_multi_setopt(
            client_pool.multi, CURLMOPT_MAX_HOST_CONNECTIONS, (long)options.data[0]);
    }
    if (result == CURLM_OK) {
        result = curl_multi_setopt(client_pool.multi, CURLMOPT_MAXCONNECTS, (long)options.data[0]);
    }
    if (result == CURLM_OK && http2_ok) {
        result = curl_multi_setopt(client_pool.multi, CURLMOPT_PIPELINING, CURLPIPE_MULTIPLEX);
        if (result == CURLM_OK) {
            result = curl_multi_setopt(
                client_pool.multi, CURLMOPT_MAX_CONCURRENT_STREAMS, (long)root_h2_max);
        }
    }
    if (result != CURLM_OK) {
        curl_multi_cleanup(client_pool.multi);
        client_pool.multi = NULL;
        close(client_pool.notification[0]);
        close(client_pool.notification[1]);
        pthread_mutex_unlock(&client_lock);
        return -C_INTERNAL;
    }
    client_pool.epoch = ++client_epoch_counter;
    if (pthread_create(&client_pool.worker, NULL, client_worker, NULL)) {
        client_pool.epoch = 0;
        curl_multi_cleanup(client_pool.multi);
        client_pool.multi = NULL;
        close(client_pool.notification[0]);
        close(client_pool.notification[1]);
        pthread_mutex_unlock(&client_lock);
        return -C_INTERNAL;
    }
    int64_t epoch = client_pool.epoch;
    pthread_mutex_unlock(&client_lock);
    return epoch;
}

static int client_token(const uint8_t *value, size_t length) {
    if (!length) {
        return 0;
    }
    for (size_t i = 0; i < length; ++i) {
        unsigned c = value[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                (c && strchr("!#$%&'*+-.^_`|~", (int)c)))) {
            return 0;
        }
    }
    return 1;
}

static int client_request_headers(client_bytes headers, int decode) {
    if (headers.len < 0 || headers.len > CLIENT_HEADERS || (!headers.data && headers.len)) {
        return 0;
    }
    size_t at = 0;
    size_t fields = 0;
    while (at < (size_t)headers.len) {
        size_t end = at;
        size_t colon = at;
        while (
            end < (size_t)headers.len && headers.data[end] != '\r' && headers.data[end] != '\n') {
            ++end;
        }
        if (end + 1 >= (size_t)headers.len || headers.data[end] != '\r' ||
            headers.data[end + 1] != '\n') {
            return 0;
        }
        while (colon < end && headers.data[colon] != ':') {
            ++colon;
        }
        if (colon == end || !client_token(headers.data + at, colon - at) || ++fields > 128) {
            return 0;
        }
        size_t name = colon - at;
        const char *forbidden[] = { "Content-Length", "Transfer-Encoding", "Trailer", "Connection",
            "Expect", "Upgrade" };
        for (size_t i = 0; i < sizeof forbidden / sizeof *forbidden; ++i) {
            if (strlen(forbidden[i]) == name &&
                !strncasecmp((char *)headers.data + at, forbidden[i], name)) {
                return 0;
            }
        }
        if (decode && name == 15 &&
            !strncasecmp((char *)headers.data + at, "Accept-Encoding", 15)) {
            return 0;
        }
        for (size_t i = colon + 1; i < end; ++i) {
            if ((headers.data[i] < 32 && headers.data[i] != '\t') || headers.data[i] == 127) {
                return 0;
            }
        }
        at = end + 2;
    }
    return 1;
}

#include "pool_registry.inc"

static int64_t client_request_metadata(client_ints options) {
    if (!options.data || options.len < 5 || options.len > 134 || options.data[0] < 0 ||
        options.data[0] > 2 || options.data[1] < -1 || options.data[2] < 0 || options.data[2] > 1 ||
        options.data[4] < 0 ||
        options.data[4] >
            CLIENT_CAPTURE_PROXY_TLS + CLIENT_CAPTURE_PROXY_BYTES + CLIENT_CAPTURE_TIMING +
                CLIENT_CAPTURE_INFORMATIONAL + CLIENT_LOG_RECEIPT ||
        options.data[4] % CLIENT_LOG_MODES == CLIENT_LOG_MODES - 1) {
        return -C_INVALID;
    }
    if (options.len >= 6 && (options.data[5] < 0 || options.data[5] > INT_MAX)) {
        return -C_INVALID;
    }
    int64_t metadata = 5;
    if (options.len >= 6) {
        metadata = 6;
    }
    for (int64_t i = metadata; i < options.len; i++) {
        if (options.data[i] < 0 || options.data[i] > 255) {
            return -C_INVALID;
        }
    }
    return metadata;
}

static void client_prepare_slot(struct client_slot *slot, int64_t pool_id, const char *copied,
    int64_t url_length, client_bytes method, client_bytes headers, client_bytes body,
    client_ints options, int64_t metadata, client_bytes proxy_header, int32_t tls_policy_id) {
    int mode = (int)options.data[0];
    int decode = (int)options.data[2];
    char *suffix = NULL;
    size_t unix_start = 0;
    size_t unix_len = 0;
    size_t unix_path_start = 0;
    int unix_https = 0;
    int is_unix = !pool_id && backend_parse_unix(copied, &unix_start, &unix_len, &unix_path_start,
                                  &unix_https) > 0;
    char logical[CLIENT_URL + 1];
    const char *slot_url_source = copied;
    if (is_unix) {
        if (!backend_logical_unix_url(copied, unix_path_start, unix_https, logical)) {
            return;
        }
        slot_url_source = logical;
    }
    struct backend_pool *direct_backend = NULL;
    int direct_proxy = !pool_id && metadata == 6 && options.data[4] % CLIENT_LOG_MODES != 0;
    if (direct_proxy) {
        direct_backend = backend_direct_origin(copied);
    }
    if (pool_id) {
        suffix = client_pool.suffix_storage + (size_t)(slot - client_pool.slots) * (CLIENT_URL + 1);
        memcpy(suffix, copied, (size_t)url_length + 1);
    }
    struct client_receipt *receipt = NULL;
    if (options.data[4] % CLIENT_LOG_MODES == CLIENT_LOG_RECEIPT &&
        client_receipt_count < CLIENT_RECEIPTS) {
        receipt = calloc(1, sizeof *receipt);
    }
    if (receipt) {
        ++client_receipt_count;
    }
    memset(slot, 0, sizeof *slot);
    slot->tls_policy_id = tls_policy_id;
    slot->tls_verify_id = client_pool.tls_policies.policies[tls_policy_id].verify_id;
    client_tls_policy_retain(&client_pool.tls_policies, tls_policy_id);
    slot->suffix = suffix;
    slot->selected_member = -1;
    if (pool_id) {
        slot->backend = client_pool.backends[pool_id - 1];
        silly_pool_lease_init(&slot->lease);
    } else if (direct_backend) {
        slot->backend = direct_backend;
        slot->direct_backend = 1;
        ++direct_backend->direct_refs;
        silly_pool_lease_init(&slot->lease);
    } else if (direct_proxy) {
        slot->direct_uncached = 1;
    }
    slot->status = C_QUEUED;
    slot->phase = P_QUEUE;
    slot->token = ++client_token_counter;
    slot->log_hops = options.data[3];
    slot->log_correlation_len = (size_t)(options.len - metadata);
    slot->log_proxy_owned = options.data[4] % CLIENT_LOG_MODES != 0;
    slot->capture_informational =
        ((uint64_t)options.data[4] & (uint64_t)CLIENT_CAPTURE_INFORMATIONAL) != 0;
    slot->capture_timing = ((uint64_t)options.data[4] & (uint64_t)CLIENT_CAPTURE_TIMING) != 0;
    telemetry_prepare_slot(&client_pool, slot, (uint64_t)options.data[4]);
    if (options.len >= 6) {
        slot->keepalive_timeout_ms = options.data[5];
    }
    if (proxy_header.len > 0) {
        slot->proxy_protocol = 1;
        slot->proxy_header_len = (size_t)proxy_header.len;
        memcpy(slot->proxy_header, proxy_header.data, slot->proxy_header_len);
        slot->keepalive_timeout_ms = 0;
    }
    slot->timing_start_ms = -1;
    slot->timing_ready_ms = -1;
    slot->timing_send_event_ms = -1;
    slot->timing_sent_ms = -1;
    slot->timing_response_ms = -1;
    slot->timing_complete_ms = -1;
    slot->receipt = receipt;
    for (size_t i = 0; i < slot->log_correlation_len; i++) {
        slot->log_correlation[i] = (char)options.data[i + metadata];
    }
    slot->admitted_ms = slot->phase_ms = slot->activity_ms = client_now();
    if (is_unix) {
        memcpy(slot->unix_path, copied + unix_start, unix_len);
        slot->unix_path[unix_len] = 0;
    }
    memcpy(slot->url, slot_url_source, strlen(slot_url_source) + 1);
    memcpy(slot->method, method.data, (size_t)method.len);
    if (headers.len) {
        memcpy(slot->request_headers, headers.data, (size_t)headers.len);
    }
    slot->body_mode = mode;
    slot->decode = decode;
    slot->upload_length = 0;
    if (mode == 1) {
        slot->upload_length = body.len;
    } else if (mode == 2) {
        slot->upload_length = options.data[1];
    }
    slot->upload_eof = mode != 2 || options.data[1] == 0;
    slot->upload_done = slot->upload_length == 0;
    if (body.len) {
        memcpy(slot->upload, body.data, (size_t)body.len);
    }
    slot->upload_count = (size_t)body.len;
    slot->upload_total = body.len;
}

static int64_t client_request_policy(int64_t epoch, int64_t pool_id, client_bytes url,
    client_bytes method, client_bytes headers, client_bytes body, client_ints options,
    client_bytes proxy_header, const int64_t *tls_fields, const char *tls_ca,
    const int64_t *http2_fields, const int64_t *expect_fields) {
    if (expect_fields &&
        (expect_fields[0] < -1 || expect_fields[0] > 1 ||
         (expect_fields[1] != -1 &&
          (expect_fields[1] < 1 || expect_fields[1] > CLIENT_EXPECT_MAX_TIMEOUT_MS)))) {
        return -C_INVALID;
    }
    if (proxy_header.len < 0 || proxy_header.len > 107 ||
        (proxy_header.len > 0 && !proxy_header.data)) {
        return -C_INVALID;
    }
    int64_t metadata = client_request_metadata(options);
    if (metadata < 0) {
        return metadata;
    }
    int mode = (int)options.data[0];
    int decode = (int)options.data[2];
    if (!method.data || method.len < 1 || method.len > 32 ||
        !client_token(method.data, (size_t)method.len) ||
        !client_request_headers(headers, decode) || body.len < 0 || (!body.data && body.len) ||
        (mode != 1 && body.len) ||
        (mode == 1 && options.data[1] >= 0 && options.data[1] != body.len) ||
        (mode == 0 && options.data[1] > 0)) {
        return -C_INVALID;
    }
    if (body.len > 65536) {
        return -C_LIMIT;
    }
    if (method.len == 4 && !memcmp(method.data, "HEAD", 4) && mode) {
        return -C_INVALID;
    }
    char copied[CLIENT_URL + 1];
    if (!client_copy_string(copied, url, pool_id != 0) ||
        (!pool_id && strncasecmp(copied, "http://", 7) != 0 &&
            strncasecmp(copied, "https://", 8) != 0)) {
        return -C_INVALID;
    }
    if (!pool_id) {
        size_t unix_path_start = 0;
        int unix_https = 0;
        int is_unix = backend_parse_unix(copied, NULL, NULL, &unix_path_start, &unix_https);
        if (is_unix < 0) {
            return -C_INVALID;
        }
        char logical[CLIENT_URL + 1];
        if (is_unix > 0 && !backend_logical_unix_url(copied, unix_path_start, unix_https, logical)) {
            return -C_INVALID;
        }
    }
    pthread_mutex_lock(&client_lock);
    if (!epoch || epoch != client_pool.epoch || client_pool.stopping) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    if (pool_id < 0 || pool_id > (int64_t)client_pool.backend_count) {
        pthread_mutex_unlock(&client_lock);
        return -C_INVALID;
    }
    if (headers.len > client_pool.options[10] || body.len > client_pool.options[11] ||
        (mode == 2 && options.data[1] > client_pool.options[11])) {
        pthread_mutex_unlock(&client_lock);
        return -C_LIMIT;
    }
    int index = 0;
    while (index < client_pool.capacity && client_pool.slots[index].status != C_FREE) {
        ++index;
    }
    if (index == client_pool.capacity) {
        pthread_mutex_unlock(&client_lock);
        return -C_CAPACITY;
    }
    if (client_token_counter == INT64_MAX) {
        pthread_mutex_unlock(&client_lock);
        return -C_LIMIT;
    }
    int64_t eff_h2_ratio =
        (http2_fields && http2_fields[0] >= 0) ? http2_fields[0] : client_pool.root_h2_ratio;
    if (eff_h2_ratio > 0 && !client_pool.http2_supported) {
        pthread_mutex_unlock(&client_lock);
        return -C_UNSUPPORTED;
    }
    int32_t policy_id = 0;
    if (tls_fields) {
        policy_id = client_tls_policy_intern(&client_pool.tls_policies, (int32_t)tls_fields[0],
            tls_ca, (int32_t)tls_fields[1], tls_fields[2], tls_fields[3], (int32_t)tls_fields[4],
            tls_fields[5], NULL, NULL);
        if (policy_id < 0) {
            pthread_mutex_unlock(&client_lock);
            return -C_CAPACITY;
        }
    }
    struct client_slot *slot = &client_pool.slots[index];
    client_prepare_slot(slot, pool_id, copied, url.len, method, headers, body, options, metadata,
        proxy_header, policy_id);
    if (http2_fields) {
        slot->h2_ratio_config = (int8_t)http2_fields[0];
        slot->h2_force_cleartext = (int8_t)http2_fields[1];
        slot->h2_max_streams = (int32_t)http2_fields[2];
    } else {
        slot->h2_ratio_config = -1;
        slot->h2_force_cleartext = -1;
        slot->h2_max_streams = 0;
    }
    int eff_expect =
        (expect_fields && expect_fields[0] >= 0) ? (int)expect_fields[0] : client_pool.expect_default;
    int32_t eff_timeout = (expect_fields && expect_fields[1] >= 0) ? (int32_t)expect_fields[1]
                                                                   : client_pool.expect_timeout_ms;
    slot->expect_active = (eff_expect == 1 && slot->body_mode != 0 &&
                           strcmp(slot->method, "HEAD") != 0 && !slot->upload_done)
        ? 1
        : 0;
    slot->expect_state = slot->expect_active ? CLIENT_EXPECT_WAITING : CLIENT_EXPECT_NONE;
    slot->expect_timeout_ms = slot->expect_active ? eff_timeout : 0;
    int64_t token = slot->token;
    client_wakeup();
    client_notify();
    pthread_mutex_unlock(&client_lock);
    return token;
}

static int64_t client_request(int64_t epoch, int64_t pool_id, client_bytes url, client_bytes method,
    client_bytes headers, client_bytes body, client_ints options, client_bytes proxy_header) {
    return client_request_policy(epoch, pool_id, url, method, headers, body, options, proxy_header,
        NULL, NULL, NULL, NULL);
}

int64_t silly_client_request(int64_t epoch, client_bytes url, client_bytes method,
    client_bytes headers, client_bytes body, client_ints options) {
    return client_request(
        epoch, 0, url, method, headers, body, options, (client_bytes){ NULL, 0 });
}

int64_t silly_client_request_with_proxy(client_ints owner, client_bytes url, client_bytes method,
    client_bytes headers, client_bytes body, client_ints options) {
    if (!owner.data || owner.len != 2 || owner.data[1] < 0 || !options.data || options.len < 7) {
        return -C_INVALID;
    }
    int64_t proxy_len = options.data[6];
    if (proxy_len < 0 || proxy_len > 107 || options.len < 7 + proxy_len) {
        return -C_INVALID;
    }
    int64_t corr_len = options.len - (7 + proxy_len);
    if (corr_len > 128) {
        return -C_INVALID;
    }
    uint8_t proxy_buf[112];
    for (int64_t i = 0; i < proxy_len; ++i) {
        int64_t b = options.data[7 + i];
        if (b < 0 || b > 255) {
            return -C_INVALID;
        }
        proxy_buf[i] = (uint8_t)b;
    }
    int64_t base_opts[134];
    for (int64_t i = 0; i < 6; ++i) {
        base_opts[i] = options.data[i];
    }
    for (int64_t i = 0; i < corr_len; ++i) {
        base_opts[6 + i] = options.data[7 + proxy_len + i];
    }
    client_ints opts_slice = { base_opts, 6 + corr_len };
    client_bytes proxy_slice = { proxy_buf, proxy_len };
    return client_request(
        owner.data[0], owner.data[1], url, method, headers, body, opts_slice, proxy_slice);
}

int64_t silly_client_pool_request(client_ints owner, client_bytes suffix, client_bytes method,
    client_bytes headers, client_bytes body, client_ints options) {
    if (!owner.data || owner.len != 2 || owner.data[1] <= 0) {
        return -C_INVALID;
    }
    return client_request(owner.data[0], owner.data[1], suffix, method, headers, body, options,
        (client_bytes){ NULL, 0 });
}

static int64_t client_dispatch_policy(client_ints owner, client_bytes texts, client_ints lengths,
    client_bytes body, client_ints options, const int64_t *tls, const int64_t *h2,
    const int64_t *expect) {
    int64_t url_len = lengths.data[0];
    int64_t method_len = lengths.data[1];
    int64_t headers_len = lengths.data[2];
    int64_t ca_len = lengths.data[3];
    if (url_len < 0 || method_len < 0 || headers_len < 0 || ca_len < 0 || ca_len > CLIENT_URL ||
        url_len + method_len + headers_len + ca_len != texts.len) {
        return -C_INVALID;
    }
    if ((tls[0] < -1 || tls[0] > 1) || (tls[1] < -1 || tls[1] > 1) ||
        (tls[4] < 0 || tls[4] > 4) || tls[5] < 0) {
        return -C_INVALID;
    }
    if (tls[1] == 1 && (tls[2] < 1 || tls[2] > 1048576 || tls[3] < 1 || tls[3] > 315360000)) {
        return -C_INVALID;
    }
    if (h2 && (h2[0] < -1 || h2[0] > 100 || h2[1] < -1 || h2[1] > 1 ||
                  h2[2] < 0 || h2[2] > CLIENT_H2_MAX_STREAMS)) {
        return -C_INVALID;
    }
    uint8_t *p = texts.data;
    client_bytes url = { p, url_len };
    client_bytes method = { p + url_len, method_len };
    client_bytes headers = { p + url_len + method_len, headers_len };
    client_bytes ca = { p + url_len + method_len + headers_len, ca_len };
    char ca_buf[CLIENT_URL + 1];
    if (!client_copy_string(ca_buf, ca, 1)) {
        return -C_INVALID;
    }
    int64_t has_proxy = owner.data[2];
    if (has_proxy) {
        if (!options.data || options.len < 7) {
            return -C_INVALID;
        }
        int64_t proxy_len = options.data[6];
        if (proxy_len < 0 || proxy_len > 107 || options.len < 7 + proxy_len) {
            return -C_INVALID;
        }
        int64_t corr_len = options.len - (7 + proxy_len);
        if (corr_len > 128) {
            return -C_INVALID;
        }
        uint8_t proxy_buf[112];
        for (int64_t i = 0; i < proxy_len; ++i) {
            int64_t b = options.data[7 + i];
            if (b < 0 || b > 255) {
                return -C_INVALID;
            }
            proxy_buf[i] = (uint8_t)b;
        }
        int64_t base_opts[134];
        for (int64_t i = 0; i < 6; ++i) {
            base_opts[i] = options.data[i];
        }
        for (int64_t i = 0; i < corr_len; ++i) {
            base_opts[6 + i] = options.data[7 + proxy_len + i];
        }
        client_ints opts_slice = { base_opts, 6 + corr_len };
        client_bytes proxy_slice = { proxy_buf, proxy_len };
        return client_request_policy(owner.data[0], owner.data[1], url, method, headers, body,
            opts_slice, proxy_slice, tls, ca_buf, h2, expect);
    }
    return client_request_policy(owner.data[0], owner.data[1], url, method, headers, body, options,
        (client_bytes){ NULL, 0 }, tls, ca_buf, h2, expect);
}

int64_t silly_client_request_with_tls(client_ints owner, client_bytes texts, client_ints lengths,
    client_bytes body, client_ints options, client_ints tls) {
    if (!owner.data || owner.len != 3 || owner.data[1] < 0 || !lengths.data || lengths.len != 4 ||
        !tls.data || tls.len != 6 || texts.len < 0 || (!texts.data && texts.len > 0)) {
        return -C_INVALID;
    }
    return client_dispatch_policy(owner, texts, lengths, body, options, tls.data, NULL, NULL);
}

int64_t silly_client_request_with_policy(client_ints owner, client_bytes texts, client_ints lengths,
    client_bytes body, client_ints options, client_ints policy) {
    if (!owner.data || owner.len != 3 || owner.data[1] < 0 || !lengths.data || lengths.len != 4 ||
        !policy.data || (policy.len != 9 && policy.len != 11) || texts.len < 0 ||
        (!texts.data && texts.len > 0)) {
        return -C_INVALID;
    }
    return client_dispatch_policy(owner, texts, lengths, body, options, policy.data, policy.data + 6,
        (policy.len == 11) ? (policy.data + 9) : NULL);
}

int64_t silly_client_upstream_http2_stats(int64_t epoch, client_ints fields) {
    if (!fields.data || fields.len < 6) {
        return -C_INVALID;
    }
    pthread_mutex_lock(&client_lock);
    if (!epoch || epoch != client_pool.epoch) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    if (!client_pool.h2_sessions) {
        for (int i = 0; i < 6; ++i) {
            fields.data[i] = 0;
        }
        pthread_mutex_unlock(&client_lock);
        return 0;
    }
    struct client_h2_session_table *table = client_pool.h2_sessions;
    pthread_mutex_lock(&table->lock);
    fields.data[0] = table->sessions_live;
    fields.data[1] = table->sessions_created;
    fields.data[2] = table->streams_multiplexed;
    fields.data[3] = table->h2_requests;
    fields.data[4] = table->h1_fallbacks;
    fields.data[5] = table->session_overflows;
    pthread_mutex_unlock(&table->lock);
    pthread_mutex_unlock(&client_lock);
    return 0;
}

int64_t silly_client_upstream_tls_stats(int64_t epoch, client_ints fields) {
    if (!fields.data || fields.len < 6) {
        return -C_INVALID;
    }
    pthread_mutex_lock(&client_lock);
    if (!epoch || epoch != client_pool.epoch) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    if (!client_pool.tls_cache) {
        for (int i = 0; i < 6; ++i) {
            fields.data[i] = 0;
        }
        pthread_mutex_unlock(&client_lock);
        return 0;
    }
    struct client_tls_session_cache *cache = client_pool.tls_cache;
    pthread_mutex_lock(&cache->lock);
    fields.data[0] = cache->cache_lookups;
    fields.data[1] = cache->cache_hits;
    fields.data[2] = cache->cache_misses;
    fields.data[3] = cache->cache_evictions;
    fields.data[4] = cache->cache_expiries;
    fields.data[5] = cache->entries_live;
    pthread_mutex_unlock(&cache->lock);
    pthread_mutex_unlock(&client_lock);
    return 0;
}

int64_t silly_client_submit(int64_t epoch, client_bytes url) {
    int64_t values[5] = { 0, -1, 0, 0, 0 };
    return silly_client_request(epoch, url, (client_bytes){ (uint8_t *)"GET", 3 },
        (client_bytes){ NULL, 0 }, (client_bytes){ NULL, 0 }, (client_ints){ values, 5 });
}

int64_t silly_client_upload(int64_t epoch, int64_t token, client_bytes bytes) {
    if (bytes.len < 0 || (!bytes.data && bytes.len)) {
        return -C_INVALID;
    }
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    int error = 0;
    if (!slot) {
        error = C_STALE;
    } else if (slot->status == C_FAILED) {
        error = slot->error;
    } else if (slot->body_mode != 2 || slot->upload_eof || slot->status == C_COMPLETED ||
               slot->expect_state == CLIENT_EXPECT_REJECTED) {
        error = C_INVALID;
    }
    if (!error && bytes.len > client_pool.options[11] - slot->upload_total) {
        error = C_LIMIT;
    }
    if (!error && slot->upload_length >= 0 &&
        bytes.len > slot->upload_length - slot->upload_total) {
        error = C_INVALID;
    }
    if (error) {
        pthread_mutex_unlock(&client_lock);
        return -error;
    }
    size_t remaining = slot->upload_count - slot->upload_taken;
    size_t amount = 16384 - remaining;
    if ((uint64_t)bytes.len < amount) {
        amount = (size_t)bytes.len;
    }
    if (amount) {
        memmove(slot->upload, slot->upload + slot->upload_taken, remaining);
        memcpy(slot->upload + remaining, bytes.data, amount);
        slot->upload_count = remaining + amount;
        slot->upload_taken = 0;
        slot->upload_total += (int64_t)amount;
#ifdef SILLY_CLIENT_POOL_METRICS
        if (slot->backend && (int64_t)slot->upload_count > client_pool.metrics_peak_upload) {
            client_pool.metrics_peak_upload = (int64_t)slot->upload_count;
        }
#endif
        slot->activity_ms = client_now();
        client_wakeup();
    }
    pthread_mutex_unlock(&client_lock);
    return (int64_t)amount;
}

int64_t silly_client_upload_end(int64_t epoch, int64_t token) {
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    int error = 0;
    if (!slot) {
        error = C_STALE;
    } else if (slot->status == C_FAILED) {
        error = slot->error;
    } else if (slot->body_mode != 2 || slot->expect_state == CLIENT_EXPECT_REJECTED) {
        error = C_INVALID;
    }
    if (!error && slot->upload_length >= 0 && slot->upload_total != slot->upload_length) {
        error = C_INVALID;
    }
    if (!error && !slot->upload_eof) {
        slot->upload_eof = 1;
        slot->activity_ms = client_now();
        client_wakeup();
    }
    pthread_mutex_unlock(&client_lock);
    return -error;
}

int64_t silly_client_response(int64_t epoch, int64_t token, client_ints fields) {
    if (!fields.data || fields.len < 4) {
        return -C_INVALID;
    }
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    if (!slot) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    fields.data[0] = slot->final_ready;
    fields.data[1] = slot->interim_count;
    fields.data[2] = slot->decoded;
    fields.data[3] = slot->bodyless;
    if (fields.len >= 5) {
        fields.data[4] = slot->informational_pending;
    }
    pthread_mutex_unlock(&client_lock);
    return 0;
}

int64_t silly_client_take_informational(int64_t epoch, int64_t token, client_bytes output) {
    if (output.len < 0 || (!output.data && output.len)) {
        return -C_INVALID;
    }
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    if (!slot) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    struct client_informational *block = slot->informational_first;
    if (!block) {
        int result = 0;
        if (slot->cancelled) {
            result = -C_CANCELLED;
        } else if (slot->status == C_FAILED) {
            result = -slot->error;
        }
        pthread_mutex_unlock(&client_lock);
        return result;
    }
    if ((uint64_t)output.len < block->length) {
        pthread_mutex_unlock(&client_lock);
        return -C_LIMIT;
    }
    size_t length = block->length;
    memcpy(output.data, block->bytes, length);
    slot->informational_first = block->next;
    if (!slot->informational_first) {
        slot->informational_last = NULL;
    }
    --slot->informational_pending;
    free(block);
    pthread_mutex_unlock(&client_lock);
    return (int64_t)length;
}

int64_t silly_client_redirect_url(int64_t epoch, int64_t token, client_bytes output) {
    if (output.len < 0 || (!output.data && output.len)) {
        return -C_INVALID;
    }
    char base[CLIENT_URL + 1];
    char location[CLIENT_URL + 1];
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    int error = 0;
    if (!slot) {
        error = C_STALE;
    } else if (slot->location_error) {
        error = slot->location_error;
    } else if (!slot->final_ready || slot->http_status < 300 || slot->http_status > 399 ||
               !slot->location[0]) {
        error = C_INVALID;
    }
    if (!error) {
        memcpy(base, slot->url, sizeof base);
        memcpy(location, slot->location, sizeof location);
    }
    pthread_mutex_unlock(&client_lock);
    if (error) {
        return -error;
    }
    CURLU *url = curl_url();
    char *resolved = NULL;
    char *scheme = NULL;
    if (!url) {
        return -C_INTERNAL;
    }
    CURLUcode code = curl_url_set(url, CURLUPART_URL, base, 0);
    if (!code) {
        code = curl_url_set(url, CURLUPART_URL, location, 0);
    }
    if (!code) {
        code = curl_url_get(url, CURLUPART_SCHEME, &scheme, 0);
    }
    if (!code && strcmp(scheme, "http") != 0 && strcmp(scheme, "https") != 0) {
        error = C_INVALID;
    }
    if (!code && !error) {
        code = curl_url_get(url, CURLUPART_URL, &resolved, 0);
    }
    if (code) {
        error = C_INVALID;
    }
    int64_t length = 0;
    if (resolved) {
        length = (int64_t)strlen(resolved);
    }
    if (!error && (length > CLIENT_URL || length > output.len)) {
        error = C_LIMIT;
    }
    if (!error && length) {
        memcpy(output.data, resolved, (size_t)length);
    }
    curl_free(scheme);
    curl_free(resolved);
    curl_url_cleanup(url);
    if (error) {
        return -error;
    }
    return length;
}

int64_t silly_client_upstream_base(int64_t epoch, int64_t token, client_bytes output) {
    if (output.len < 0 || (!output.data && output.len)) {
        return -C_INVALID;
    }
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    int64_t result = -C_INVALID;
    if (!slot) {
        result = -C_STALE;
    } else if (slot->backend && !slot->direct_backend && slot->selected_member >= 0 &&
               slot->selected_member < slot->backend->count) {
        size_t len = slot->backend->lengths[slot->selected_member];
        if ((size_t)output.len < len) {
            result = -C_LIMIT;
        } else {
            memcpy(output.data, slot->backend->urls + slot->backend->offsets[slot->selected_member], len);
            result = (int64_t)len;
        }
    }
    pthread_mutex_unlock(&client_lock);
    return result;
}

int64_t silly_client_poll(int64_t epoch, int64_t token, client_ints fields) {
    if (!fields.data || fields.len < 9) {
        return -C_INVALID;
    }
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    if (!slot) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    fields.data[0] = slot->status;
    fields.data[1] = slot->error;
    fields.data[2] = slot->phase;
    fields.data[3] = slot->native_code;
    fields.data[4] = slot->http_status;
    fields.data[5] = (int64_t)(slot->pending - slot->taken);
    fields.data[6] = slot->total;
    fields.data[7] = slot->connects;
    fields.data[8] = slot->pauses;
    if (fields.len >= 10) {
        fields.data[9] = slot->informational_pending;
    }
    if (fields.len >= 15) {
        fields.data[10] = slot->timing_start_ms;
        fields.data[11] = slot->timing_ready_ms;
        fields.data[12] = slot->timing_sent_ms;
        fields.data[13] = slot->timing_response_ms;
        fields.data[14] = slot->timing_complete_ms;
    }
    if (fields.len >= 16) {
        fields.data[15] = slot->actual_http_version;
    }
    if (fields.len >= 17) {
        fields.data[16] = slot->expect_state;
    }
    pthread_mutex_unlock(&client_lock);
    return 0;
}

int64_t silly_client_read(int64_t epoch, int64_t token, client_bytes output) {
    if (output.len < 0 || (!output.data && output.len)) {
        return -C_INVALID;
    }
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    if (!slot) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    if (slot->status == C_FAILED) {
        int error = slot->error;
        pthread_mutex_unlock(&client_lock);
        return -error;
    }
    size_t count = slot->pending - slot->taken;
    if ((uint64_t)output.len < count) {
        count = (size_t)output.len;
    }
    if (count) {
        memcpy(output.data, slot->body + slot->taken, count);
        slot->taken += count;
        slot->activity_ms = client_now();
        if (slot->taken == slot->pending) {
            slot->pending = slot->taken = 0;
            client_wakeup();
        }
    }
    pthread_mutex_unlock(&client_lock);
    return (int64_t)count;
}

int64_t silly_client_headers(int64_t epoch, int64_t token, client_bytes output) {
    if (output.len < 0 || (!output.data && output.len)) {
        return -C_INVALID;
    }
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    if (!slot) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    size_t count = 0;
    if (slot->final_ready) {
        count = slot->header_count;
    }
    if ((uint64_t)output.len < count) {
        pthread_mutex_unlock(&client_lock);
        return -C_LIMIT;
    }
    if (count) {
        memcpy(output.data, slot->headers, count);
    }
    pthread_mutex_unlock(&client_lock);
    return (int64_t)count;
}

int64_t silly_client_trailer_status(int64_t epoch, int64_t token) {
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    if (!slot) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    if (slot->status == C_FAILED) {
        int error = slot->error;
        if (!error) {
            error = C_INTERNAL;
        }
        pthread_mutex_unlock(&client_lock);
        return -error;
    }
    if (slot->status != C_COMPLETED) {
        pthread_mutex_unlock(&client_lock);
        return 0;
    }
    int ready = slot->final_ready;
    pthread_mutex_unlock(&client_lock);
    if (!ready) {
        return -C_PROTOCOL;
    }
    return 1;
}

int64_t silly_client_trailers(int64_t epoch, int64_t token, client_bytes output) {
    if (output.len < 0 || (!output.data && output.len)) {
        return -C_INVALID;
    }
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    if (!slot) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    if (slot->status == C_FAILED) {
        int error = slot->error;
        if (!error) {
            error = C_INTERNAL;
        }
        pthread_mutex_unlock(&client_lock);
        return -error;
    }
    if (slot->status != C_COMPLETED || !slot->final_ready) {
        pthread_mutex_unlock(&client_lock);
        return -C_BUSY;
    }
    size_t count = slot->trailer_count;
    if ((uint64_t)output.len < count) {
        pthread_mutex_unlock(&client_lock);
        return -C_LIMIT;
    }
    if (count) {
        memcpy(output.data, slot->headers + slot->header_count, count);
    }
    pthread_mutex_unlock(&client_lock);
    return (int64_t)count;
}

int64_t silly_client_cancel(int64_t epoch, int64_t token) {
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    if (!slot) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    if (slot->status == C_QUEUED || slot->status == C_ACTIVE) {
        slot->cancelled = 1;
        client_clear_informational(slot);
        client_wakeup();
    }
    pthread_mutex_unlock(&client_lock);
    return 0;
}

int64_t silly_client_abandon(int64_t epoch, int64_t token) {
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    if (!slot) {
        struct client_receipt **link = &client_receipts;
        while (*link && ((*link)->epoch != epoch || (*link)->token != token)) {
            link = &(*link)->next;
        }
        if (*link) {
            struct client_receipt *old = *link;
            *link = old->next;
            client_receipt_free(old);
        }
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    if (slot->status == C_QUEUED || slot->status == C_ACTIVE) {
        slot->abandoned = 1;
        slot->cancelled = 1;
        client_clear_informational(slot);
        client_wakeup();
    } else {
        client_clear_informational(slot);
        client_reset_slot(slot);
    }
    pthread_mutex_unlock(&client_lock);
    return 0;
}

int64_t silly_client_release(int64_t epoch, int64_t token) {
    pthread_mutex_lock(&client_lock);
    struct client_slot *slot = client_find(epoch, token);
    if (!slot) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    if (slot->status < C_COMPLETED) {
        pthread_mutex_unlock(&client_lock);
        return -C_BUSY;
    }
    if (!slot->log_claimed) {
        pthread_mutex_unlock(&client_lock);
        return -16;
    }
    client_clear_informational(slot);
    client_reset_slot(slot);
    client_wakeup();
    pthread_mutex_unlock(&client_lock);
    return 0;
}

int64_t silly_client_wake_fd(int64_t epoch) {
    pthread_mutex_lock(&client_lock);
    int64_t result = -C_STALE;
    if (epoch && epoch == client_pool.epoch) {
        result = client_pool.notification[0];
    }
    pthread_mutex_unlock(&client_lock);
    return result;
}

int64_t silly_client_drain(int64_t epoch) {
    pthread_mutex_lock(&client_lock);
    if (!epoch || epoch != client_pool.epoch) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    uint8_t bytes[256];
    while (read(client_pool.notification[0], bytes, sizeof bytes) > 0) {
    }
    pthread_mutex_unlock(&client_lock);
    return 0;
}

int64_t silly_client_stop(int64_t epoch) {
    pthread_mutex_lock(&client_lock);
    if (!epoch || epoch != client_pool.epoch) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    if (!client_pool.stopping) {
        client_wakeup();
        client_pool.stopping = 1;
    }
    pthread_mutex_unlock(&client_lock);
    return 0;
}

int64_t silly_client_finish(int64_t epoch) {
    pthread_mutex_lock(&client_lock);
    if (!epoch || epoch != client_pool.epoch) {
        pthread_mutex_unlock(&client_lock);
        return -C_STALE;
    }
    if (!client_pool.stopping || !client_pool.exited) {
        pthread_mutex_unlock(&client_lock);
        return 0;
    }
    pthread_join(client_pool.worker, NULL);
    for (int i = 0; i < client_pool.capacity; i++) {
        struct client_slot *slot = &client_pool.slots[i];
        client_clear_informational(slot);
        struct client_receipt *receipt = slot->receipt;
        if (!receipt) {
            continue;
        }
        receipt->epoch = epoch;
        receipt->token = slot->token;
        receipt->hops = slot->log_hops;
        receipt->claimed = slot->log_claimed;
        receipt->status = slot->status;
        receipt->error = slot->error;
        receipt->phase = slot->phase;
        receipt->http_status = slot->http_status;
        receipt->correlation_len = slot->log_correlation_len;
        memcpy(receipt->correlation, slot->log_correlation, receipt->correlation_len);
        receipt->next = client_receipts;
        client_receipts = receipt;
    }
    for (size_t i = 0; i < client_pool.backend_count; ++i) {
        backend_destroy(client_pool.backends[i]);
    }
    for (size_t i = 0; i < client_pool.direct_backend_count; ++i) {
        backend_destroy(client_pool.direct_backends[i]);
    }
    free(client_pool.suffix_storage);
    telemetry_free_pool(&client_pool);
    client_tls_cache_destroy(&client_pool.tls_cache);
    client_tls_policy_destroy(&client_pool.tls_policies);
    close(client_pool.notification[0]);
    close(client_pool.notification[1]);
    memset(&client_pool, 0, sizeof client_pool);
    pthread_mutex_unlock(&client_lock);
    return 1;
}
