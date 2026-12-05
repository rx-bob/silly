/* OpenSSL's allocator hooks are installed once before provider initialization.
 * Each allocation retains its originating account, even if a different thread
 * releases it after SSL_free. Unscoped library calls use the same allocator.
 */
#include <openssl/crypto.h>
#include <pthread.h>
#include <stdalign.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct tls_budget {
    size_t limit;
    atomic_size_t used;
    atomic_size_t refs;
    struct tls_budget *next_idle;
};

union tls_block {
    max_align_t alignment;
    struct {
        struct tls_budget *owner;
        size_t bytes;
    } allocation;
};

static _Thread_local struct tls_budget *tls_current_budget;

static void tls_drop_budget(struct tls_budget *budget) {
    if (budget && atomic_fetch_sub(&budget->refs, 1) == 1) free(budget);
}

/* A provider cache can retain blocks after SSL_free. Reuse its original
 * account on the next admission instead of refunding those bytes. The pool
 * owns one reference per idle account, and grows only at peak concurrency. */
static pthread_mutex_t tls_accounts_lock = PTHREAD_MUTEX_INITIALIZER;
static struct tls_budget *tls_idle_accounts;

static struct tls_budget *tls_take_account(size_t limit) {
    pthread_mutex_lock(&tls_accounts_lock);
    struct tls_budget **entry = &tls_idle_accounts;
    while (*entry && (*entry)->limit != limit) entry = &(*entry)->next_idle;
    struct tls_budget *budget = *entry;
    if (budget) *entry = budget->next_idle;
    pthread_mutex_unlock(&tls_accounts_lock);
    if (!budget) {
        budget = malloc(sizeof(*budget));
        if (!budget) return NULL;
        budget->limit = limit;
        atomic_init(&budget->used, 0);
        atomic_init(&budget->refs, 1);
    }
    budget->next_idle = NULL;
    return budget;
}

static void tls_return_account(struct tls_budget *budget) {
    pthread_mutex_lock(&tls_accounts_lock);
    budget->next_idle = tls_idle_accounts;
    tls_idle_accounts = budget;
    pthread_mutex_unlock(&tls_accounts_lock);
}

/* Prior runs can leave cached provider objects alive. Vacant accounts cost
 * nothing after trimming. Each remaining idle account needs one slot in
 * the next owner's reservation and can be reused by an incoming session. */
static int tls_inventory_fits(int64_t slots) {
    pthread_mutex_lock(&tls_accounts_lock);
    struct tls_budget **entry = &tls_idle_accounts;
    int64_t retained = 0;
    while (*entry) {
        struct tls_budget *budget = *entry;
        if (atomic_load(&budget->refs) == 1) {
            *entry = budget->next_idle;
            tls_drop_budget(budget);
        } else {
            ++retained;
            entry = &budget->next_idle;
        }
    }
    pthread_mutex_unlock(&tls_accounts_lock);
    return retained <= slots;
}

static int tls_charge(struct tls_budget *budget, size_t bytes) {
    if (!budget) return 1;
    size_t used = atomic_load(&budget->used);
    do {
        if (bytes > budget->limit - used) return 0;
    } while (!atomic_compare_exchange_weak(&budget->used, &used, used + bytes));
    return 1;
}

static void *tls_alloc_for(struct tls_budget *budget, size_t bytes) {
    if (bytes > SIZE_MAX - sizeof(union tls_block)) return NULL;
    size_t total = bytes + sizeof(union tls_block);
    if (!tls_charge(budget, total)) return NULL;
    union tls_block *block = malloc(total);
    if (!block) {
        if (budget) atomic_fetch_sub(&budget->used, total);
        return NULL;
    }
    block->allocation.owner = budget;
    block->allocation.bytes = total;
    if (budget) atomic_fetch_add(&budget->refs, 1);
    return block + 1;
}

static void *tls_malloc(size_t size, const char *file, int line) {
    (void)file;
    (void)line;
    return tls_alloc_for(tls_current_budget, size);
}

static void tls_free(void *p, const char *file, int line) {
    (void)file;
    (void)line;
    if (!p) return;
    union tls_block *block = (union tls_block *)p - 1;
    struct tls_budget *budget = block->allocation.owner;
    size_t total = block->allocation.bytes;
    free(block);
    if (budget) {
        atomic_fetch_sub(&budget->used, total);
        tls_drop_budget(budget);
    }
}

static void *tls_realloc(void *p, size_t size, const char *file, int line) {
    if (!p) return tls_malloc(size, file, line);
    if (!size) {
        tls_free(p, file, line);
        return NULL;
    }
    union tls_block *old = (union tls_block *)p - 1;
    size_t previous = old->allocation.bytes - sizeof(*old);
    /* Both blocks are live during the copy. Charge both before allocating. */
    void *next = tls_alloc_for(old->allocation.owner ? old->allocation.owner : tls_current_budget, size);
    if (next) {
        memcpy(next, p, size < previous ? size : previous);
        tls_free(p, file, line);
    }
    return next;
}

static pthread_once_t tls_allocator_once = PTHREAD_ONCE_INIT;
static int tls_allocator_ready;

static void tls_install_allocator(void) {
    tls_allocator_ready = CRYPTO_set_mem_functions(tls_malloc, tls_realloc, tls_free);
}

static int tls_budget_init(void) {
    return pthread_once(&tls_allocator_once, tls_install_allocator) == 0 && tls_allocator_ready;
}
