#ifndef SILLY_TLS_TICKETS_H
#define SILLY_TLS_TICKETS_H

#include <openssl/ssl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdatomic.h>
#include "../../../native/tls_provider.h"

enum {
    TICKET_CAP = 8,
    TICKET_NAME_BYTES = 16,
    TICKET_CIPHER_BYTES = 32,
    TICKET_MAC_BYTES = 64,
    TICKET_IV_BYTES = 16,
};

typedef struct {
    int64_t start;
    int64_t issue_end;
    int64_t accept_end;
    size_t mac_length;
    unsigned char name[TICKET_NAME_BYTES];
    unsigned char cipher[TICKET_CIPHER_BYTES];
    unsigned char mac[TICKET_MAC_BYTES];
} TicketKey;

typedef struct {
    size_t count;
    int64_t realtime;
    int64_t wall_anchor;
    int64_t mono_anchor;
    TicketKey keys[TICKET_CAP];
} TicketSet;

#define TICKET_REGION_MAGIC UINT64_C(0x53494c4c59544b32)

enum { TICKET_WORDS = (sizeof(TicketSet) + sizeof(uint64_t) - 1) / sizeof(uint64_t) };

typedef union {
    TicketSet set;
    uint64_t words[TICKET_WORDS];
} TicketSnapshot;

typedef struct {
    uint64_t magic;
    int64_t lifetime;
    _Atomic uint64_t version;
    _Atomic int64_t clock_floor;
    _Atomic uint64_t words[TICKET_WORDS];
} TicketRegion;

typedef struct {
    atomic_uint_fast64_t scopes;
    atomic_uint_fast64_t callbacks;
    atomic_uint_fast64_t lookups;
    atomic_uint_fast64_t slots;
    atomic_uint_fast64_t generations;
    atomic_uint_fast64_t ivs;
    atomic_uint_fast64_t publications;
    bool fail_scope;
    bool fail_clock;
    bool fail_clock_after_scope;
    atomic_uint_fast64_t clock_reads;
} TicketActivity;

typedef struct {
    pthread_mutex_t lock;
    int64_t lifetime;
    int64_t current_start;
    uint64_t publication_version;
    atomic_uint refs;
    _Atomic int64_t last_clock;
    TicketSet set;
    const TicketRegion *reader;
    TicketRegion *writer;
    int reader_fd;
    int realtime_clock;
    int64_t clock_wall_anchor;
    int64_t clock_mono_anchor;
    TicketActivity *activity;
} TicketOwner;

int tls_ticket_region_publish(TicketRegion *region, const TicketSet *set);
int tls_ticket_region_read(const TicketRegion *region, TicketSnapshot *snapshot);
int64_t tls_ticket_monotonic_ms(void);
int64_t tls_ticket_realtime_ms(void);
int64_t tls_ticket_set_clock(const TicketSet *set);
int64_t tls_ticket_owner_clock_floor(TicketOwner *owner, int64_t now);
TicketOwner *tls_ticket_owner_of(SSL_CTX *context);
int64_t tls_ticket_owner_state(TicketOwner *owner, struct silly_ticket_rotation *state);
int64_t tls_ticket_owner_rotate(
    TicketOwner *owner, int64_t expected, int64_t start, int64_t issue_end, int64_t accept_end);

bool tls_h2_mode_enabled(SSL *ssl);
int tls_select_alpn(SSL *ssl, const unsigned char **out, unsigned char *outlen,
    const unsigned char *in, unsigned int len, void *arg);
int tls_ticket_client_hello_hostname(SSL *ssl, const unsigned char **hostname, size_t *length);
int tls_ticket_set_scope(SSL *ssl, int *alert, void *arg);
int tls_ticket_configure_wire(SSL_CTX *context, int64_t maximum);
int tls_ticket_track_request(SSL *ssl);
int tls_ticket_configure_request(SSL_CTX *context, int64_t maximum);
int tls_ticket_scope_ready(SSL *ssl);
int tls_ticket_metadata_allowed(
    int scope_equal, int clock_ok, int64_t now, uint64_t issued, int64_t lifetime);
int tls_ticket_context_digest(SSL_CTX *context, int64_t lifetime, unsigned char scope[32]);
int tls_ticket_combine_scope(unsigned char existing[32], tls_bytes scope);

TicketOwner *tls_ticket_owner_new(int64_t lifetime);
void tls_ticket_owner_destroy(TicketOwner *owner);
int64_t tls_ticket_owner_rotate_at(TicketOwner *owner, int64_t expected, int64_t start,
    int64_t issue_end, int64_t accept_end, int64_t now, int provider_ok);
int tls_ticket_select_at(
    const TicketSet *set, int64_t now, const unsigned char *name, int issuing, TicketKey *selected);

size_t tls_ticket_count(size_t cap, size_t requested, int resumed, int can_issue);
int tls_ticket_can_issue(SSL *ssl);
int tls_ticket_session_clock(
    SSL_CTX *context, unsigned char *kind, int64_t *now, int64_t *lifetime);
int tls_ticket_observe_scope(SSL_CTX *context);
const unsigned char *tls_ticket_scope(SSL_CTX *context);
int tls_ticket_owner_attach(SSL_CTX *context, int64_t lifetime);
int tls_ticket_owner_share(SSL_CTX *target, SSL_CTX *source);
int tls_ticket_bind_admin_scope(SSL_CTX *context, tls_bytes scope);
int64_t tls_ticket_attach_shared_context(SSL_CTX *context, int32_t fd, tls_bytes scope);
int64_t tls_ticket_rotation_state(int64_t context, struct silly_ticket_rotation *state);
int64_t tls_ticket_rotate(
    int64_t context, int64_t expected, int64_t start, int64_t issue_end, int64_t accept_end);

#endif
