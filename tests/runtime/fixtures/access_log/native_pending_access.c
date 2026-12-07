#include <pthread.h>

static pthread_mutex_t pending_access_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pending_access_condition = PTHREAD_COND_INITIALIZER;
static int pending_access_gate;

int pending_access_gate_reset(void) {
    pthread_mutex_lock(&pending_access_mutex);
    pending_access_gate = 0;
    pthread_mutex_unlock(&pending_access_mutex);
    return 0;
}

int pending_access_gate_wait(void) {
    pthread_mutex_lock(&pending_access_mutex);
    while (!pending_access_gate)
        pthread_cond_wait(&pending_access_condition, &pending_access_mutex);
    pthread_mutex_unlock(&pending_access_mutex);
    return 0;
}

int pending_access_gate_release(void) {
    pthread_mutex_lock(&pending_access_mutex);
    pending_access_gate = 1;
    pthread_cond_broadcast(&pending_access_condition);
    pthread_mutex_unlock(&pending_access_mutex);
    return 0;
}
