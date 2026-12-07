#include <pthread.h>
#include <stdint.h>
#include <unistd.h>
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int released;

void tls_pending_started(void) {
    (void)write(1, "B", 1);
}

void tls_pending_report(void) {
    (void)write(1, "P", 1);
}

void tls_pending_restarted(void) {
    (void)write(1, "N", 1);
}

void tls_pending_wait(void) {
    pthread_mutex_lock(&lock);
    while (!released) {
        pthread_cond_wait(&cv, &lock);
    }
    pthread_mutex_unlock(&lock);
}

void tls_pending_release(void) {
    pthread_mutex_lock(&lock);
    released = 1;
    pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&lock);
}

int64_t tls_pending_command(void) {
    char c;
    if (read(0, &c, 1) == 1) {
        return c;
    }
    return -1;
}

static int64_t owner_epoch;

void tls_pending_set_epoch(int64_t epoch) {
    pthread_mutex_lock(&lock);
    owner_epoch = epoch;
    pthread_mutex_unlock(&lock);
}

int64_t tls_pending_epoch(void) {
    pthread_mutex_lock(&lock);
    int64_t value = owner_epoch;
    pthread_mutex_unlock(&lock);
    return value;
}

void tls_pending_draining(void) {
    (void)write(1, "D", 1);
}

#include <sys/socket.h>

void tls_pending_small_sendbuf(int32_t fd) {
    int value = 4096;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &value, sizeof(value));
}

#include "../../../../native/tls_provider.h"
#include <stdatomic.h>
static const struct silly_tls_dispatch *real_provider;
static atomic_int watch_handshake, watch_write;

static int64_t observed_handshake(int64_t s) {
    int64_t result = real_provider->handshake(s);
    if (result == -1 && atomic_exchange(&watch_handshake, 0)) {
        (void)write(1, "H", 1);
    }
    return result;
}

static int64_t observed_write(int64_t s, const uint8_t *p, int64_t n) {
    int64_t result = real_provider->write(s, p, n);
    if (result == -2 && atomic_exchange(&watch_write, 0)) {
        (void)write(1, "W", 1);
    }
    return result;
}

int64_t tls_pending_observer(int64_t provider, int32_t blocked) {
    static struct silly_tls_dispatch table;
    real_provider = (const struct silly_tls_dispatch *)(intptr_t)provider;
    table = *real_provider;
    table.handshake = observed_handshake;
    table.write = observed_write;
    atomic_store(&watch_write, blocked);
    return (int64_t)(intptr_t)&table;
}

void tls_pending_arm_handshake(void) {
    atomic_store(&watch_handshake, 1);
    (void)write(1, "A", 1);
}
