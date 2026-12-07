#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <errno.h>
#include <time.h>
#include <stdint.h>
#include <stdlib.h>

typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    int released;
} PendingAccessGate;

int64_t pending_access_gate_create(void) {
    PendingAccessGate *gate = calloc(1, sizeof *gate);
    if (!gate) {
        return 0;
    }
    if (pthread_mutex_init(&gate->mutex, NULL) != 0) {
        free(gate);
        return 0;
    }
    if (pthread_cond_init(&gate->condition, NULL) != 0) {
        pthread_mutex_destroy(&gate->mutex);
        free(gate);
        return 0;
    }
    return (int64_t)(uintptr_t)gate;
}

int pending_access_gate_reset(int64_t raw) {
    PendingAccessGate *gate = (PendingAccessGate *)(uintptr_t)raw;
    int error = pthread_mutex_lock(&gate->mutex);
    if (error) {
        return error;
    }
    gate->released = 0;
    return pthread_mutex_unlock(&gate->mutex);
}

int pending_access_gate_wait(int64_t raw) {
    PendingAccessGate *gate = (PendingAccessGate *)(uintptr_t)raw;

    enum { GATE_WAIT_SECONDS = 30 };
    struct timespec deadline;
    if (clock_gettime(CLOCK_REALTIME, &deadline) != 0) {
        return errno;
    }
    deadline.tv_sec += GATE_WAIT_SECONDS;
    int error = pthread_mutex_lock(&gate->mutex);
    if (error) {
        return error;
    }
    while (!gate->released && !error) {
        error = pthread_cond_timedwait(&gate->condition, &gate->mutex, &deadline);
    }
    int unlock_error = pthread_mutex_unlock(&gate->mutex);
    if (error) {
        return error;
    }
    return unlock_error;
}

int pending_access_gate_release(int64_t raw) {
    PendingAccessGate *gate = (PendingAccessGate *)(uintptr_t)raw;
    int error = pthread_mutex_lock(&gate->mutex);
    if (error) {
        return error;
    }
    gate->released = 1;
    error = pthread_cond_broadcast(&gate->condition);
    int unlock_error = pthread_mutex_unlock(&gate->mutex);
    if (error) {
        return error;
    }
    return unlock_error;
}

void pending_access_gate_destroy(int64_t raw) {
    PendingAccessGate *gate = (PendingAccessGate *)(uintptr_t)raw;
    pthread_cond_destroy(&gate->condition);
    pthread_mutex_destroy(&gate->mutex);
    free(gate);
}
