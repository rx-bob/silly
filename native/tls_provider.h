#ifndef SILLY_TLS_PROVIDER_H
#define SILLY_TLS_PROVIDER_H
#include <stdint.h>

#define SILLY_TLS_PROTOCOL_FALLBACK 1
#define SILLY_TLS_PROTOCOL_NEGOTIATED 2
#define SILLY_TLS_PROTOCOL_HTTP2 3
#define SILLY_TLS_PROTOCOL_SCOPE_GUARD 4
#define SILLY_TLS_SCOPE_GUARD_DENY 0
#define SILLY_TLS_SCOPE_GUARD_ALLOW 1

struct silly_ticket_rotation {
    int64_t now;
    int64_t start;
    int64_t lifetime;
};

struct silly_tls_telemetry {
    char version[16];
    char cipher[64];
    int64_t cipher_bits;
    int64_t session_reused;
    char session_id_hex[65];
    char server_name[256];
    char alpn[32];
    int64_t ech_present;
};

struct silly_tls_dispatch {
    int64_t (*create)(int64_t context, int32_t fd);
    void (*release)(int64_t session);
    int64_t (*handshake)(int64_t session);
    int64_t (*read)(int64_t session, uint8_t *bytes, int64_t len);
    int64_t (*write)(int64_t session, const uint8_t *bytes, int64_t len);
    int64_t (*pending)(int64_t session);
    int64_t (*protocol)(int64_t session);
    int64_t (*close)(int64_t session);
    int64_t (*context_retain)(int64_t context);
    void (*context_release)(int64_t context);
    int (*inventory_fits)(int64_t slots);
    int64_t (*scope_guard)(int64_t session, int64_t listener_id, const uint8_t *scope, int64_t len);
    int64_t (*ticket_state)(int64_t context, struct silly_ticket_rotation *state);
    int64_t (*ticket_rotate)(
        int64_t context, int64_t expected, int64_t start, int64_t issue_end, int64_t accept_end);
    int64_t (*create_buffered)(
        int64_t context, int32_t fd, const uint8_t *prefix, int64_t prefix_len);
    int64_t (*telemetry)(int64_t session, struct silly_tls_telemetry *out);
};

typedef struct {
    uint8_t *data;
    int64_t len;
} tls_bytes;

typedef struct tls_policy_error {
    int64_t field;
    int64_t index;
} tls_policy_error;

int64_t silly_tls_context_create(tls_bytes chain, tls_bytes key);
int64_t silly_tls_context_create_policy(
    int64_t policy, tls_bytes chain, tls_bytes key, tls_policy_error *error);

int64_t silly_tls_context_create_rpk(int64_t policy, tls_bytes key, tls_policy_error *error);
int64_t silly_tls_rpk_supported(void);
int64_t silly_tls_policy_new(void);
void silly_tls_policy_free(int64_t policy);
void silly_tls_policy_versions(int64_t policy, int64_t minimum, int64_t maximum);

void silly_tls_policy_ciphers(int64_t policy, tls_bytes ciphers12, int64_t supplied12,
    tls_bytes ciphers13, int64_t supplied13);

void silly_tls_policy_groups(int64_t policy, tls_bytes groups, int64_t supplied);

void silly_tls_policy_preference(int64_t policy, int64_t preference);
void silly_tls_policy_tickets(int64_t policy, int64_t enabled, int64_t lifetime, int64_t maximum);
void silly_tls_policy_client_auth(int64_t policy, int64_t mode, tls_bytes ca_file);

#define SILLY_TLS_FIELD_NAME 7
#define SILLY_TLS_FIELD_DUPLICATE 8
#define SILLY_TLS_FIELD_LIMIT 9
#define SILLY_TLS_FIELD_UNSUPPORTED 10
#define SILLY_TLS_FIELD_CLIENT_CA 11
#define SILLY_TLS_FIELD_TICKETS 12
#define SILLY_TLS_CLIENT_AUTH_INHERIT 0
#define SILLY_TLS_CLIENT_AUTH_DISABLED 1
#define SILLY_TLS_CLIENT_AUTH_REQUIRE 2
#define SILLY_TLS_CERTIFICATES_MAX 8
#define SILLY_TLS_BINDINGS_MAX 16
#define SILLY_TLS_CREDENTIAL_MEMBERS_MAX 2

typedef struct tls_map_error {
    int64_t field;
    int64_t index;
    int64_t detail;
} tls_map_error;

int64_t silly_tls_normalize_name(tls_bytes input, tls_bytes output);

int64_t silly_tls_map_new(void);
int64_t silly_tls_map_bind(int64_t map, int64_t certificate, tls_bytes name, tls_map_error *error);
int64_t silly_tls_map_add(
    int64_t map, int64_t policy, tls_bytes chain, tls_bytes key, tls_map_error *error);

int64_t silly_tls_map_add_member(
    int64_t map, int64_t policy, tls_bytes chain, tls_bytes key, tls_map_error *error);

int64_t silly_tls_map_add_alternate(int64_t map, int64_t policy, int64_t certificate,
    tls_bytes chain, tls_bytes key, tls_map_error *error);
int64_t silly_tls_map_add_rpk(int64_t map, int64_t policy, tls_bytes key, tls_map_error *error);
int64_t silly_tls_map_scope(
    int64_t map, int64_t listener_id, tls_bytes scope, int64_t policy, tls_map_error *error);
int64_t silly_tls_map_set_fallback(
    int64_t map, int64_t listener_id, int64_t policy, tls_map_error *error);

int64_t silly_tls_map_seal(int64_t map, int64_t default_certificate, tls_map_error *error);

void silly_tls_map_free(int64_t map);

int64_t silly_tls_map_certificate_count(int64_t context);
int64_t silly_tls_map_binding_count(int64_t context);
int64_t silly_tls_map_client_ca_store_count(int64_t context);
int64_t silly_tls_map_client_ca_store_shared(int64_t context, int64_t certificate);
int64_t silly_tls_map_default(int64_t context);

int64_t silly_tls_map_lookup(int64_t context, tls_bytes name);
int64_t silly_tls_session_scope_guard(
    int64_t session, int64_t listener_id, const uint8_t *scope, int64_t len);
int64_t silly_tls_session_client_policy(int64_t session);
int64_t silly_tls_session_selected_client_policy(int64_t session);
int64_t silly_tls_ticket_file_set_new(void);
int64_t silly_tls_ticket_file_set_add(
    int64_t handle, tls_bytes name, tls_bytes material, int64_t not_before, int64_t not_after);
void silly_tls_ticket_file_set_free(int64_t handle);
int64_t silly_tls_ticket_shared_new(int64_t lifetime);
int32_t silly_tls_ticket_shared_fd(int64_t handle);
int64_t silly_tls_ticket_shared_state(int64_t handle, struct silly_ticket_rotation *state);
int64_t silly_tls_ticket_shared_rotate(
    int64_t handle, int64_t expected, int64_t start, int64_t issue_end, int64_t accept_end);
int64_t silly_tls_ticket_shared_file(int64_t handle, int64_t staged_handle);
int64_t silly_tls_ticket_shared_tick_clock(int64_t handle);
void silly_tls_ticket_shared_free(int64_t handle);
int64_t silly_tls_ticket_attach_shared(int64_t context, int32_t fd, tls_bytes scope);
#endif
