#ifndef SILLY_CLIENT_CURL_LOADER_H
#define SILLY_CLIENT_CURL_LOADER_H

#include <curl/curl.h>

#if defined(__linux__)

#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>

extern int64_t silly_tls_managed_initialize(void) __attribute__((weak));

struct silly_curl_api {
    __typeof__(&curl_easy_cleanup) curl_easy_cleanup;
    __typeof__(&curl_easy_getinfo) curl_easy_getinfo;
    __typeof__(&curl_easy_init) curl_easy_init;
    __typeof__(&curl_easy_pause) curl_easy_pause;
    __typeof__(&curl_easy_setopt) curl_easy_setopt;
    __typeof__(&curl_free) curl_free;
    __typeof__(&curl_global_init) curl_global_init;
    __typeof__(&curl_multi_add_handle) curl_multi_add_handle;
    __typeof__(&curl_multi_cleanup) curl_multi_cleanup;
    __typeof__(&curl_multi_info_read) curl_multi_info_read;
    __typeof__(&curl_multi_init) curl_multi_init;
    __typeof__(&curl_multi_perform) curl_multi_perform;
    __typeof__(&curl_multi_poll) curl_multi_poll;
    __typeof__(&curl_multi_remove_handle) curl_multi_remove_handle;
    __typeof__(&curl_multi_setopt) curl_multi_setopt;
    __typeof__(&curl_multi_wakeup) curl_multi_wakeup;
    __typeof__(&curl_share_cleanup) curl_share_cleanup;
    __typeof__(&curl_share_init) curl_share_init;
    __typeof__(&curl_share_setopt) curl_share_setopt;
    __typeof__(&curl_slist_append) curl_slist_append;
    __typeof__(&curl_slist_free_all) curl_slist_free_all;
    __typeof__(&curl_url) curl_url;
    __typeof__(&curl_url_cleanup) curl_url_cleanup;
    __typeof__(&curl_url_get) curl_url_get;
    __typeof__(&curl_url_set) curl_url_set;
    __typeof__(&curl_version_info) curl_version_info;
};

static struct silly_curl_api silly_curl;
static pthread_once_t silly_curl_once = PTHREAD_ONCE_INIT;
static void *silly_curl_library;

static int silly_curl_symbol(void *library, const char *name, void *output, size_t size) {
    void *symbol = dlsym(library, name);
    if (!symbol || size != sizeof symbol) {
        return 0;
    }
    memcpy(output, &symbol, size);
    return 1;
}

static void silly_curl_load(void) {
    if (silly_tls_managed_initialize) {
        (void)silly_tls_managed_initialize();
    }
    void *library = dlopen("libcurl.so.4", RTLD_NOW | RTLD_LOCAL);
    if (!library) {
        return;
    }
    struct silly_curl_api api = { 0 };
#define SILLY_CURL_LOAD(name) silly_curl_symbol(library, #name, &api.name, sizeof api.name)
    if (!(SILLY_CURL_LOAD(curl_easy_cleanup) && SILLY_CURL_LOAD(curl_easy_getinfo) &&
            SILLY_CURL_LOAD(curl_easy_init) && SILLY_CURL_LOAD(curl_easy_pause) &&
            SILLY_CURL_LOAD(curl_easy_setopt) && SILLY_CURL_LOAD(curl_free) &&
            SILLY_CURL_LOAD(curl_global_init) && SILLY_CURL_LOAD(curl_multi_add_handle) &&
            SILLY_CURL_LOAD(curl_multi_cleanup) && SILLY_CURL_LOAD(curl_multi_info_read) &&
            SILLY_CURL_LOAD(curl_multi_init) && SILLY_CURL_LOAD(curl_multi_perform) &&
            SILLY_CURL_LOAD(curl_multi_poll) && SILLY_CURL_LOAD(curl_multi_remove_handle) &&
            SILLY_CURL_LOAD(curl_multi_setopt) && SILLY_CURL_LOAD(curl_multi_wakeup) &&
            SILLY_CURL_LOAD(curl_share_cleanup) && SILLY_CURL_LOAD(curl_share_init) &&
            SILLY_CURL_LOAD(curl_share_setopt) && SILLY_CURL_LOAD(curl_slist_append) &&
            SILLY_CURL_LOAD(curl_slist_free_all) && SILLY_CURL_LOAD(curl_url) &&
            SILLY_CURL_LOAD(curl_url_cleanup) && SILLY_CURL_LOAD(curl_url_get) &&
            SILLY_CURL_LOAD(curl_url_set) && SILLY_CURL_LOAD(curl_version_info))) {
        dlclose(library);
        return;
    }
#undef SILLY_CURL_LOAD
    silly_curl = api;
    silly_curl_library = library;
}

static int silly_curl_ready(void) {
    return pthread_once(&silly_curl_once, silly_curl_load) == 0 && silly_curl_library != NULL;
}

#undef curl_easy_getinfo
#undef curl_easy_setopt
#undef curl_multi_setopt
#undef curl_share_setopt
#define curl_easy_cleanup silly_curl.curl_easy_cleanup
#define curl_easy_getinfo silly_curl.curl_easy_getinfo
#define curl_easy_init silly_curl.curl_easy_init
#define curl_easy_pause silly_curl.curl_easy_pause
#define curl_easy_setopt silly_curl.curl_easy_setopt
#define curl_free silly_curl.curl_free
#define curl_global_init silly_curl.curl_global_init
#define curl_multi_add_handle silly_curl.curl_multi_add_handle
#define curl_multi_cleanup silly_curl.curl_multi_cleanup
#define curl_multi_info_read silly_curl.curl_multi_info_read
#define curl_multi_init silly_curl.curl_multi_init
#define curl_multi_perform silly_curl.curl_multi_perform
#define curl_multi_poll silly_curl.curl_multi_poll
#define curl_multi_remove_handle silly_curl.curl_multi_remove_handle
#define curl_multi_setopt silly_curl.curl_multi_setopt
#define curl_multi_wakeup silly_curl.curl_multi_wakeup
#define curl_share_cleanup silly_curl.curl_share_cleanup
#define curl_share_init silly_curl.curl_share_init
#define curl_share_setopt silly_curl.curl_share_setopt
#define curl_slist_append silly_curl.curl_slist_append
#define curl_slist_free_all silly_curl.curl_slist_free_all
#define curl_url silly_curl.curl_url
#define curl_url_cleanup silly_curl.curl_url_cleanup
#define curl_url_get silly_curl.curl_url_get
#define curl_url_set silly_curl.curl_url_set
#define curl_version_info silly_curl.curl_version_info

#else

static int silly_curl_ready(void) {
    return 1;
}

#endif

#endif
