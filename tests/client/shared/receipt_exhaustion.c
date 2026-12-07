
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stddef.h>
#include <stdlib.h>

static void *failed_calloc(size_t count, size_t size) {
    (void)count;
    (void)size;
    return NULL;
}

#define calloc failed_calloc
#include "../../../packages/client/native/client.c"
#undef calloc

static void admitted_without_receipt(int64_t epoch) {
    int64_t options[5] = { 0, -1, 0, 0, 2 };
    const char *url = "http://127.0.0.1/";
    int64_t token =
        silly_client_request(epoch, (client_bytes){ (uint8_t *)url, (int64_t)strlen(url) },
            (client_bytes){ (uint8_t *)"GET", 3 }, (client_bytes){ NULL, 0 },
            (client_bytes){ NULL, 0 }, (client_ints){ options, 5 });
    assert(token > 0);
    struct client_slot *slot = client_find(epoch, token);
    assert(slot && !slot->receipt);
    slot->status = C_COMPLETED;
    slot->phase = P_COMPLETE;
    slot->http_status = 200;
    int64_t fields[5] = { 0 };
    uint8_t correlation[128];
    assert(silly_client_log_claim(epoch, token, 0, (client_ints){ fields, 5 },
               (client_bytes){ correlation, 128 }) == 1);
    assert(fields[0] == C_COMPLETED && fields[2] == P_COMPLETE && fields[3] == 200);
    assert(silly_client_release(epoch, token) == 0);
}

int main(void) {
    int pipefd[2];
    assert(pipe(pipefd) == 0);
    client_pool.epoch = 1;
    client_pool.capacity = 1;
    client_pool.notification[1] = pipefd[1];
    client_pool.slots[0].status = C_FREE;
    client_pool.options[10] = CLIENT_HEADERS;
    client_pool.options[11] = 65536;
    client_receipt_count = CLIENT_RECEIPTS;
    admitted_without_receipt(1);
    client_receipt_count = 0;
    admitted_without_receipt(1);
    close(pipefd[0]);
    close(pipefd[1]);
    return 0;
}
