/* Exercise provider-owned allocation lifetimes independently of libssl caches. */
#include "../../tls/native/session_budget.h"
#include <assert.h>

int main(void) {
    assert(tls_budget_init());
    struct tls_budget *first = tls_take_account(256);
    struct tls_budget *second = tls_take_account(256);
    assert(first && second && first != second);
    void *first_cache = tls_alloc_for(first, 160);
    void *second_cache = tls_alloc_for(second, 160);
    assert(first_cache && second_cache);
    tls_return_account(first);
    tls_return_account(second);
    assert(!tls_inventory_fits(1));
    assert(tls_inventory_fits(2));
    for (int i = 0; i < 32; ++i) {
        struct tls_budget *next = tls_take_account(256);
        assert(next == first || next == second);
        assert(!tls_alloc_for(next, 160));
        tls_return_account(next);
    }
    tls_free(first_cache, NULL, 0);
    assert(tls_inventory_fits(1));
    tls_free(second_cache, NULL, 0);
    assert(tls_inventory_fits(0));
}
