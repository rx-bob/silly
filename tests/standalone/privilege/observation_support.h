#ifndef SILLY_OBSERVATION_SUPPORT_H
#define SILLY_OBSERVATION_SUPPORT_H

#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

#ifdef __APPLE__
#define INTERPOSE(replacement, original)                                                           \
    __attribute__((used, section("__DATA,__interpose"))) static const struct {                     \
        const void *replacement_ptr;                                                               \
        const void *original_ptr;                                                                  \
    } interpose_##original = { (const void *)(replacement), (const void *)(original) }
#endif

#ifdef __APPLE__
#define OBSERVED(name) observed_##name
#define REAL(name) name
#define REGISTER(name) INTERPOSE(observed_##name, name)
#else
#define OBSERVED(name) name
#define REAL(name) real_##name
#define REGISTER(name) _Static_assert(sizeof(&name) > 0, "interposed symbol")
#define LOOKUP(name)                                                                               \
    void *symbol = dlsym(RTLD_NEXT, #name);                                                        \
    _Static_assert(sizeof real_##name == sizeof symbol, "Function pointer ABI");                   \
    if (!symbol) {                                                                                 \
        abort();                                                                                   \
    }                                                                                              \
    memcpy(&real_##name, &symbol, sizeof symbol)
#endif

void silly_test_listener_event(char token);

#endif
