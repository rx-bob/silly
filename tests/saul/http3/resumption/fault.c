#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int64_t h3_resumption_fault_code(void) {
    const char *f = getenv("SAUL_FAULT");
    if (!f || strcmp(f, "none") == 0) return 0;
    if (strcmp(f, "accept_ticket_when_off") == 0) return 1;
    if (strcmp(f, "allow_0rtt_on_decreased_tp") == 0) return 2;
    if (strcmp(f, "accept_expired_prev_key") == 0) return 3;
    if (strcmp(f, "allow_post_in_0rtt") == 0) return 4;
    if (strcmp(f, "skip_renew_on_prev_key") == 0) return 5;
    return -1;
}
