#include <pthread.h>
#include <stdint.h>
#include <unistd.h>
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int released;
void tls_pending_started(void) { (void)write(1, "B", 1); }
void tls_pending_report(void) { (void)write(1, "P", 1); }
void tls_pending_restarted(void) { (void)write(1, "N", 1); }
void tls_pending_wait(void) { pthread_mutex_lock(&lock); while (!released) pthread_cond_wait(&cv, &lock); pthread_mutex_unlock(&lock); }
void tls_pending_release(void) { pthread_mutex_lock(&lock); released = 1; pthread_cond_broadcast(&cv); pthread_mutex_unlock(&lock); }
int64_t tls_pending_command(void) { char c; return read(0, &c, 1) == 1 ? c : -1; }
static int64_t owner_epoch;
void tls_pending_set_epoch(int64_t epoch) { pthread_mutex_lock(&lock); owner_epoch = epoch; pthread_mutex_unlock(&lock); }
int64_t tls_pending_epoch(void) { pthread_mutex_lock(&lock); int64_t value = owner_epoch; pthread_mutex_unlock(&lock); return value; }
void tls_pending_draining(void) { (void)write(1, "D", 1); }
#include <sys/socket.h>
void tls_pending_small_sendbuf(int32_t fd) { int value = 4096; (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &value, sizeof(value)); }
