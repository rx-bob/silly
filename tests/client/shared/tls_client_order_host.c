#include <assert.h>

#include "tls_client_order.h"

int main(int argc, char **argv) {
    goose_init(argc, argv);
    assert(tls_client_order_ready() == 1);
    goose_exit();
    return 0;
}
