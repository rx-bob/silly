#include "../tickets.h"

enum { TICKET_REQUEST_EXTENSION = 58, MAX_TICKET_COUNT = 16 };

static CRYPTO_ONCE ticket_request_once = CRYPTO_ONCE_STATIC_INIT;
static int ticket_request_index = -1;

static void ticket_request_init(void) {
    ticket_request_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
}

int tls_ticket_track_request(SSL *ssl) {
    if (ticket_request_index < 0) {
        return 1;
    }
    const unsigned char *input = NULL;
    size_t length = 0;
    int present = SSL_client_hello_get0_ext(ssl, TICKET_REQUEST_EXTENSION, &input, &length);
    if (present && (!input || length != 2)) {
        return 0;
    }
    uintptr_t value = present ? ((uintptr_t)input[0] << 8U) + (uintptr_t)input[1] + 2U : 1U;
    void *previous = SSL_get_ex_data(ssl, ticket_request_index);
    return (!previous || (uintptr_t)previous == value) &&
           SSL_set_ex_data(ssl, ticket_request_index, (void *)value) == 1;
}

static int ticket_request_parse(SSL *ssl, unsigned int type, unsigned int context,
    const unsigned char *input, size_t length, X509 *certificate, size_t chain_index, int *alert,
    void *arg) {
    (void)type;
    (void)context;
    (void)certificate;
    (void)chain_index;
    (void)arg;
    if (!input || length != 2) {
        *alert = SSL_AD_DECODE_ERROR;
        return 0;
    }
    uintptr_t counts = ((uintptr_t)input[0] << 8U) + (uintptr_t)input[1] + 2U;
    void *previous = SSL_get_ex_data(ssl, ticket_request_index);
    if ((previous && (uintptr_t)previous != counts) ||
        SSL_set_ex_data(ssl, ticket_request_index, (void *)counts) != 1) {
        *alert = SSL_AD_ILLEGAL_PARAMETER;
        return 0;
    }
    return 1;
}

static int ticket_request_add(SSL *ssl, unsigned int type, unsigned int context,
    const unsigned char **output, size_t *length, X509 *certificate, size_t chain_index, int *alert,
    void *arg) {
    (void)type;
    (void)context;
    (void)certificate;
    (void)chain_index;
    static const unsigned char count_bytes[MAX_TICKET_COUNT + 1] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,
        10, 11, 12, 13, 14, 15, 16 };
    uintptr_t packed = (uintptr_t)SSL_get_ex_data(ssl, ticket_request_index);
    if (packed <= 1) {
        return 0;
    }
    packed -= 2;
    size_t cap = (size_t)(intptr_t)arg - 1;
    int resumed = SSL_session_reused(ssl);
    size_t requested = resumed ? (size_t)(packed & (uintptr_t)255U) : (size_t)(packed >> 8U);
    size_t count = tls_ticket_count(cap, requested, resumed, tls_ticket_can_issue(ssl));
    if (count > MAX_TICKET_COUNT || SSL_set_num_tickets(ssl, count) != 1) {
        *alert = SSL_AD_INTERNAL_ERROR;
        return -1;
    }
    *output = &count_bytes[count];
    *length = 1;
    return 1;
}

int tls_ticket_configure_request(SSL_CTX *context, int64_t maximum) {
    if (SSL_extension_supported(TICKET_REQUEST_EXTENSION)) {
        return 1;
    }
    if (!CRYPTO_THREAD_run_once(&ticket_request_once, ticket_request_init) ||
        ticket_request_index < 0) {
        return 0;
    }
    return SSL_CTX_add_custom_ext(context, TICKET_REQUEST_EXTENSION,
        (unsigned)SSL_EXT_CLIENT_HELLO | (unsigned)SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS |
            (unsigned)SSL_EXT_TLS1_3_ONLY,
        ticket_request_add, NULL, (void *)(intptr_t)(maximum + 1), ticket_request_parse, NULL);
}
