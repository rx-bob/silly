#define _POSIX_C_SOURCE 200809L
#include "../tickets.h"
#include <openssl/core_names.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <unistd.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

TicketOwner *tls_ticket_owner_new(int64_t lifetime) {
    if (lifetime < 1 || lifetime > 604800) {
        return NULL;
    }
    TicketOwner *owner = calloc(1, sizeof(*owner));
    if (!owner) {
        return NULL;
    }
    if (pthread_mutex_init(&owner->lock, NULL) != 0) {
        free(owner);
        return NULL;
    }
    owner->lifetime = lifetime * 1000;
    owner->current_start = -1;
    owner->reader_fd = -1;
    atomic_init(&owner->refs, 1);
    atomic_init(&owner->last_clock, 0);
    return owner;
}

void tls_ticket_owner_destroy(TicketOwner *owner) {
    if (owner) {
        if (owner->writer) {
            TicketSet empty = { 0 };
            tls_ticket_region_publish(owner->writer, &empty);
            munmap(owner->writer, sizeof(TicketRegion));
        }
        if (owner->reader) {
            munmap((void *)owner->reader, sizeof(TicketRegion));
        }
        if (owner->reader_fd >= 0) {
            close(owner->reader_fd);
        }
        pthread_mutex_destroy(&owner->lock);
        OPENSSL_cleanse(owner, sizeof(*owner));
        free(owner);
    }
}

typedef struct {
    TicketOwner *owner;
    unsigned char scope[32];
} TicketContext;

static void owner_drop(TicketOwner *owner) {
    if (owner && atomic_fetch_sub(&owner->refs, 1) == 1) {
        tls_ticket_owner_destroy(owner);
    }
}

static void context_drop(TicketContext *context) {
    if (context) {
        owner_drop(context->owner);
        OPENSSL_cleanse(context, sizeof(*context));
        free(context);
    }
}

static void owner_free(
    void *parent, void *pointer, CRYPTO_EX_DATA *data, int index, long argl, void *argp) {
    (void)parent;
    (void)data;
    (void)index;
    (void)argl;
    (void)argp;
    context_drop(pointer);
}

static CRYPTO_ONCE owner_once = CRYPTO_ONCE_STATIC_INIT;
static int owner_index = -1;

static void owner_init(void) {
    owner_index = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, owner_free);
}

static TicketContext *context_of(SSL_CTX *context) {
    if (!context || !CRYPTO_THREAD_run_once(&owner_once, owner_init) || owner_index < 0) {
        return NULL;
    }
    return SSL_CTX_get_ex_data(context, owner_index);
}

TicketOwner *tls_ticket_owner_of(SSL_CTX *context) {
    TicketContext *state = context_of(context);
    return state ? state->owner : NULL;
}

int tls_ticket_select_at(const TicketSet *set, int64_t now, const unsigned char *name, int issuing,
    TicketKey *selected) {
    if (now < 0) {
        return 0;
    }
    const TicketKey *current = NULL;
    const TicketKey *found = NULL;
    for (size_t i = 0; i < set->count; ++i) {
        const TicketKey *key = &set->keys[i];
        if (key->start < 0 || key->issue_end <= key->start || key->accept_end < key->issue_end ||
            (key->mac_length != TICKET_CIPHER_BYTES && key->mac_length != TICKET_MAC_BYTES)) {
            return 0;
        }
        if (key->start <= now && now < key->issue_end &&
            (!current || current->start < key->start)) {
            current = key;
        }
        if (!issuing && key->start <= now && now < key->accept_end &&
            CRYPTO_memcmp(name, key->name, sizeof(key->name)) == 0) {
            found = key;
        }
    }
    if (issuing) {
        found = current;
    }
    int result = 0;
    if (found && current) {
        *selected = *found;
        result = found == current ? 1 : 2;
    }
    return result;
}

static int select_set(TicketOwner *owner, const TicketSet *set, const unsigned char *name,
    int issuing, TicketKey *selected) {
    int64_t now = tls_ticket_owner_clock_floor(owner, tls_ticket_set_clock(set));
    return tls_ticket_select_at(set, now, name, issuing, selected);
}

static int select_key(
    TicketOwner *owner, const unsigned char *name, int issuing, TicketKey *selected) {
    if (!owner) {
        return 0;
    }
    if (owner->activity) {
        atomic_fetch_add(&owner->activity->lookups, 1);
    }
    if (owner->reader) {
        TicketSnapshot snapshot = { 0 };
        int valid = tls_ticket_region_read(owner->reader, &snapshot);
        if (valid && owner->activity) {
            atomic_fetch_add(&owner->activity->slots, snapshot.set.count);
        }
        int result = valid ? select_set(owner, &snapshot.set, name, issuing, selected) : 0;
        OPENSSL_cleanse(&snapshot, sizeof(snapshot));
        return result;
    }
    if (pthread_mutex_trylock(&owner->lock) != 0) {
        return 0;
    }
    if (owner->activity) {
        atomic_fetch_add(&owner->activity->slots, owner->set.count);
    }
    int result = select_set(owner, &owner->set, name, issuing, selected);
    pthread_mutex_unlock(&owner->lock);
    return result;
}

int tls_ticket_observe_scope(SSL_CTX *context) {
    TicketOwner *owner = tls_ticket_owner_of(context);
    if (owner && owner->activity) {
        atomic_fetch_add(&owner->activity->scopes, 1);
        return !owner->activity->fail_scope;
    }
    return 1;
}

size_t tls_ticket_count(size_t cap, size_t requested, int resumed, int can_issue) {
    if (!can_issue || cap > 16 || requested > 255) {
        return 0;
    }
    if (resumed && cap > 1) {
        cap = 1;
    }
    return requested < cap ? requested : cap;
}

int tls_ticket_can_issue(SSL *ssl) {
    unsigned char kind = 0;
    int64_t now = -1;
    int64_t lifetime = 0;
    if (!tls_ticket_scope_ready(ssl) ||
        !tls_ticket_session_clock(SSL_get_SSL_CTX(ssl), &kind, &now, &lifetime)) {
        return 0;
    }
    TicketKey key = { 0 };
    int result = select_key(tls_ticket_owner_of(SSL_get_SSL_CTX(ssl)), NULL, 1, &key);
    OPENSSL_cleanse(&key, sizeof(key));
    return result != 0;
}

static int ticket_key(SSL *ssl, unsigned char *name, unsigned char *iv, EVP_CIPHER_CTX *cipher,
    EVP_MAC_CTX *mac, int issuing) {
    TicketOwner *owner = tls_ticket_owner_of(SSL_get_SSL_CTX(ssl));
    if (owner && owner->activity) {
        atomic_fetch_add(&owner->activity->callbacks, 1);
    }
    if (!tls_ticket_scope_ready(ssl)) {
        return 0;
    }
    TicketKey key = { 0 };
    int selected = select_key(owner, name, issuing, &key);
    if (!selected) {
        return 0;
    }
    char digest[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_end(),
    };
    int ok;
    if (issuing) {
        memcpy(name, key.name, sizeof(key.name));
        if (owner->activity) {
            atomic_fetch_add(&owner->activity->ivs, 1);
        }
        ok = RAND_bytes(iv, TICKET_IV_BYTES) == 1 &&
             EVP_EncryptInit_ex(cipher, EVP_aes_256_cbc(), NULL, key.cipher, iv) == 1;
    } else {
        ok = EVP_DecryptInit_ex(cipher, EVP_aes_256_cbc(), NULL, key.cipher, iv) == 1;
    }
    ok = ok && EVP_MAC_init(mac, key.mac, key.mac_length, params) == 1;
    OPENSSL_cleanse(&key, sizeof(key));
    return ok ? selected : -1;
}

const unsigned char *tls_ticket_scope(SSL_CTX *context) {
    TicketContext *state = context_of(context);
    return state ? state->scope : NULL;
}

int tls_ticket_owner_attach(SSL_CTX *context, int64_t lifetime) {
    if (!CRYPTO_THREAD_run_once(&owner_once, owner_init) || owner_index < 0) {
        return 0;
    }
    TicketContext *state = calloc(1, sizeof(*state));
    if (!state) {
        return 0;
    }
    state->owner = tls_ticket_owner_new(lifetime);
    if (!state->owner ||
        !tls_ticket_context_digest(context, state->owner->lifetime, state->scope) ||
        SSL_CTX_set_ex_data(context, owner_index, state) != 1) {
        context_drop(state);
        return 0;
    }
    return SSL_CTX_set_tlsext_ticket_key_evp_cb(context, ticket_key) == 1;
}

int tls_ticket_owner_share(SSL_CTX *target, SSL_CTX *source) {
    TicketContext *to = context_of(target);
    TicketContext *from = context_of(source);
    if (!to || !from || to->owner->lifetime != from->owner->lifetime) {
        return 0;
    }
    if (to->owner != from->owner) {
        atomic_fetch_add(&from->owner->refs, 1);
        owner_drop(to->owner);
        to->owner = from->owner;
    }
    return 1;
}

int64_t tls_ticket_owner_state(TicketOwner *owner, struct silly_ticket_rotation *state) {
    if (!owner || owner->reader || !state || pthread_mutex_trylock(&owner->lock) != 0) {
        return 0;
    }
    if (owner->set.realtime) {
        pthread_mutex_unlock(&owner->lock);
        return 0;
    }
    state->now = tls_ticket_monotonic_ms();
    state->start = owner->current_start;
    state->lifetime = owner->lifetime;
    pthread_mutex_unlock(&owner->lock);
    return state->now >= 0;
}

typedef struct {
    int64_t expected;
    int64_t start;
    int64_t issue_end;
    int64_t accept_end;
    int64_t now;
} RotationAttempt;

static int rotation_authorized(const TicketOwner *owner, const RotationAttempt *attempt) {
    int64_t delta = (owner->lifetime + 3) / 4;
    int eligible = attempt->now >= 0 && attempt->now < attempt->issue_end &&
                   (attempt->now >= attempt->start ||
                       (attempt->expected >= 0 && attempt->now >= attempt->expected &&
                           attempt->start - attempt->expected == delta &&
                           attempt->start - attempt->now <= delta));
    return owner->publication_version < UINT64_MAX && !owner->set.realtime && eligible &&
           owner->current_start == attempt->expected &&
           (attempt->expected < 0 || attempt->start > attempt->expected) &&
           attempt->issue_end - attempt->start == delta &&
           attempt->accept_end - attempt->issue_end == owner->lifetime;
}

static int retain_keys(const TicketSet *previous, TicketSet *next, int64_t now) {
    for (size_t i = 0; i < previous->count; ++i) {
        const TicketKey *key = &previous->keys[i];
        if (now < key->accept_end) {
            next->keys[next->count++] = *key;
        }
    }
    return next->count < TICKET_CAP;
}

static int create_epoch(
    TicketSet *next, const RotationAttempt *attempt, int provider_ok, TicketActivity *activity) {
    if (!provider_ok) {
        return 0;
    }
    TicketKey *key = &next->keys[next->count];
    key->start = attempt->start;
    key->issue_end = attempt->issue_end;
    key->accept_end = attempt->accept_end;
    key->mac_length = sizeof(key->mac);
    if (activity) {
        atomic_fetch_add(&activity->generations, 1);
    }
    if (RAND_bytes(key->name, sizeof(key->name)) != 1 ||
        RAND_priv_bytes(key->cipher, sizeof(key->cipher)) != 1 ||
        RAND_priv_bytes(key->mac, sizeof(key->mac)) != 1) {
        return 0;
    }
    for (size_t i = 0; i < next->count; ++i) {
        if (CRYPTO_memcmp(next->keys[i].name, key->name, sizeof(key->name)) == 0) {
            return 0;
        }
    }
    next->count++;
    return 1;
}

int64_t tls_ticket_owner_rotate_at(TicketOwner *owner, int64_t expected, int64_t start,
    int64_t issue_end, int64_t accept_end, int64_t now, int provider_ok) {
    if (!owner || owner->reader || start < 0 || issue_end <= start || accept_end <= issue_end ||
        pthread_mutex_trylock(&owner->lock) != 0) {
        return 0;
    }
    RotationAttempt attempt = { expected, start, issue_end, accept_end, now };
    TicketSet next = { 0 };
    next.mono_anchor = now;
    int ok = rotation_authorized(owner, &attempt) && retain_keys(&owner->set, &next, now) &&
             create_epoch(&next, &attempt, provider_ok, owner->activity) &&
             tls_ticket_region_publish(owner->writer, &next);
    if (ok) {
        OPENSSL_cleanse(&owner->set, sizeof(owner->set));
        owner->set = next;
        owner->current_start = start;
        owner->publication_version++;
        if (owner->activity) {
            atomic_fetch_add(&owner->activity->publications, 1);
        }
    }
    OPENSSL_cleanse(&next, sizeof(next));
    pthread_mutex_unlock(&owner->lock);
    return ok;
}

int64_t tls_ticket_owner_rotate(
    TicketOwner *owner, int64_t expected, int64_t start, int64_t issue_end, int64_t accept_end) {
    return tls_ticket_owner_rotate_at(
        owner, expected, start, issue_end, accept_end, tls_ticket_monotonic_ms(), 1);
}

int64_t tls_ticket_rotation_state(int64_t context, struct silly_ticket_rotation *state) {
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)context;
    if (!ctx || (SSL_CTX_get_options(ctx) & SSL_OP_NO_TICKET)) {
        return 0;
    }
    return tls_ticket_owner_state(tls_ticket_owner_of(ctx), state);
}

int64_t tls_ticket_rotate(
    int64_t context, int64_t expected, int64_t start, int64_t issue_end, int64_t accept_end) {
    return tls_ticket_owner_rotate(
        tls_ticket_owner_of((SSL_CTX *)(intptr_t)context), expected, start, issue_end, accept_end);
}

int tls_ticket_bind_admin_scope(SSL_CTX *context, tls_bytes scope) {
    TicketContext *state = context_of(context);
    return state && tls_ticket_combine_scope(state->scope, scope);
}
