#include "../tickets.h"
#include <limits.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>

static CRYPTO_ONCE ticket_scope_once = CRYPTO_ONCE_STATIC_INIT;
static int ticket_scope_index = -1;

static void ticket_scope_free(
    void *parent, void *pointer, CRYPTO_EX_DATA *data, int index, long argl, void *argp) {
    (void)parent;
    (void)data;
    (void)index;
    (void)argl;
    (void)argp;
    OPENSSL_free(pointer);
}

static void ticket_scope_init(void) {
    ticket_scope_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, ticket_scope_free);
}

static int save_ticket_scope(SSL *ssl, const unsigned char *digest) {
    if (ticket_scope_index < 0) {
        return 0;
    }
    unsigned char *stored = SSL_get_ex_data(ssl, ticket_scope_index);
    if (stored) {
        return CRYPTO_memcmp(stored, digest, SSL_MAX_SID_CTX_LENGTH) == 0;
    }
    stored = OPENSSL_malloc(SSL_MAX_SID_CTX_LENGTH);
    if (!stored) {
        return 0;
    }
    memcpy(stored, digest, SSL_MAX_SID_CTX_LENGTH);
    if (SSL_set_ex_data(ssl, ticket_scope_index, stored) != 1) {
        OPENSSL_free(stored);
        return 0;
    }
    return 1;
}

int tls_ticket_scope_ready(SSL *ssl) {
    return ticket_scope_index >= 0 && SSL_get_ex_data(ssl, ticket_scope_index) &&
           !(SSL_get_options(ssl) & SSL_OP_NO_TICKET);
}

static int stop_ticket_issuance(SSL *ssl) {
    if (ticket_scope_index >= 0) {
        void *stored = SSL_get_ex_data(ssl, ticket_scope_index);
        if (stored) {
            if (SSL_set_ex_data(ssl, ticket_scope_index, NULL) != 1) {
                return 0;
            }
            OPENSSL_free(stored);
        }
    }
    return SSL_set_num_tickets(ssl, 0) == 1;
}

static int disable_ssl_tickets(SSL *ssl) {
    return stop_ticket_issuance(ssl) && (SSL_set_options(ssl, SSL_OP_NO_TICKET) & SSL_OP_NO_TICKET);
}

enum { TICKET_METADATA_LENGTH = SSL_MAX_SID_CTX_LENGTH + 1 + 8 };

static int ticket_scope_generate(SSL *ssl, void *arg) {
    (void)arg;
    if (!tls_ticket_scope_ready(ssl)) {
        return stop_ticket_issuance(ssl);
    }
    const unsigned char *scope = SSL_get_ex_data(ssl, ticket_scope_index);
    SSL_SESSION *session = SSL_get_session(ssl);
    if (!session) {
        return 0;
    }
    unsigned char kind = 0;
    int64_t now = -1;
    int64_t lifetime = 0;
    if (!tls_ticket_session_clock(SSL_get_SSL_CTX(ssl), &kind, &now, &lifetime)) {
        return stop_ticket_issuance(ssl);
    }
    unsigned char data[TICKET_METADATA_LENGTH] = { 0 };
    memcpy(data, scope, SSL_MAX_SID_CTX_LENGTH);
    data[SSL_MAX_SID_CTX_LENGTH] = kind;
    uint64_t issued = (uint64_t)now;
    for (size_t i = sizeof(data); i > SSL_MAX_SID_CTX_LENGTH + 1; --i) {
        data[i - 1] = (unsigned char)issued;
        issued >>= 8U;
    }
    if (SSL_SESSION_set1_ticket_appdata(session, data, sizeof(data)) != 1) {
        return stop_ticket_issuance(ssl);
    }
    return 1;
}

int tls_ticket_metadata_allowed(
    int scope_equal, int clock_ok, int64_t now, uint64_t issued, int64_t lifetime) {
    return scope_equal && clock_ok && now >= 0 && lifetime > 0 && issued <= (uint64_t)now &&
           (uint64_t)now - issued < (uint64_t)lifetime;
}

static int valid_ticket_metadata(SSL *ssl, const unsigned char *scope, const unsigned char *data) {
    unsigned char kind = 0;
    int64_t now = -1;
    int64_t lifetime = 0;
    int clock_ok = tls_ticket_session_clock(SSL_get_SSL_CTX(ssl), &kind, &now, &lifetime);
    int scope_equal = CRYPTO_memcmp(scope, data, SSL_MAX_SID_CTX_LENGTH) == 0 &&
                      data[SSL_MAX_SID_CTX_LENGTH] == kind;
    uint64_t issued = 0;
    for (size_t i = SSL_MAX_SID_CTX_LENGTH + 1; i < TICKET_METADATA_LENGTH; ++i) {
        issued = (issued << 8U) | (uint64_t)data[i];
    }
    return tls_ticket_metadata_allowed(scope_equal, clock_ok, now, issued, lifetime);
}

static SSL_TICKET_RETURN ticket_scope_accept(SSL *ssl, SSL_SESSION *session,
    const unsigned char *name, size_t name_length, SSL_TICKET_STATUS status, void *arg) {
    (void)name;
    (void)name_length;
    (void)arg;
    if (!tls_ticket_scope_ready(ssl)) {
        return SSL_TICKET_RETURN_IGNORE;
    }
    if (status != SSL_TICKET_SUCCESS && status != SSL_TICKET_SUCCESS_RENEW) {
        return SSL_TICKET_RETURN_IGNORE_RENEW;
    }
    const unsigned char *scope = SSL_get_ex_data(ssl, ticket_scope_index);
    void *application = NULL;
    size_t length = 0;
    time_t now = time(NULL);
#if OPENSSL_VERSION_NUMBER >= 0x30400000L && !defined(LIBRESSL_VERSION_NUMBER)
    time_t issued = SSL_SESSION_get_time_ex(session);
#else
    long issued = SSL_SESSION_get_time(session);
#endif
    long lifetime = SSL_SESSION_get_timeout(session);
    if (!scope || now < 0 || issued < 0 || lifetime <= 0 || (uint64_t)now < (uint64_t)issued ||
        (uint64_t)now - (uint64_t)issued >= (uint64_t)lifetime ||
        SSL_SESSION_get0_ticket_appdata(session, &application, &length) != 1 || !application ||
        length != TICKET_METADATA_LENGTH || !valid_ticket_metadata(ssl, scope, application)) {
        return SSL_TICKET_RETURN_IGNORE_RENEW;
    }
    return status == SSL_TICKET_SUCCESS_RENEW || SSL_version(ssl) == TLS1_3_VERSION
               ? SSL_TICKET_RETURN_USE_RENEW
               : SSL_TICKET_RETURN_USE;
}

int tls_ticket_client_hello_hostname(
    SSL *ssl, const unsigned char **hostname, size_t *name_length) {
    const unsigned char *extension = NULL;
    size_t length = 0;
    *hostname = NULL;
    *name_length = 0;
    if (!SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_server_name, &extension, &length)) {
        return 0;
    }
    if (!extension || length < 2) {
        return -1;
    }
    size_t list_length = ((size_t)extension[0] << 8U) | (size_t)extension[1];
    if (!list_length || list_length != length - 2) {
        return -1;
    }
    size_t cursor = 2;
    while (cursor < length) {
        if (length - cursor < 3) {
            return -1;
        }
        unsigned char type = extension[cursor++];
        size_t bytes = ((size_t)extension[cursor] << 8U) | (size_t)extension[cursor + 1];
        cursor += 2;
        if (!bytes || bytes > length - cursor) {
            return -1;
        }
        if (type == TLSEXT_NAMETYPE_host_name) {
            if (*hostname) {
                return -1;
            }
            *hostname = extension + cursor;
            *name_length = bytes;
        }
        cursor += bytes;
    }
    return 1;
}

static int digest_sni(EVP_MD_CTX *hash, SSL *ssl) {
    const unsigned char *name = NULL;
    size_t length = 0;
    int present = tls_ticket_client_hello_hostname(ssl, &name, &length);
    if (present < 0 || length > UINT16_MAX) {
        return 0;
    }
    uint8_t normalized[254];
    int64_t normalized_length = -1;
    if (name) {
        normalized_length =
            silly_tls_normalize_name((tls_bytes){ (uint8_t *)name, (int64_t)length },
                (tls_bytes){ normalized, sizeof(normalized) });
    }
    unsigned char kind = 0;
    if (normalized_length >= 0) {
        kind = 1;
        name = normalized;
        length = (size_t)normalized_length;
    } else if (name) {
        kind = 2;
    } else if (present) {
        kind = 3;
    }
    const unsigned char header[] = { kind, (unsigned char)(length >> 8U), (unsigned char)length };
    return EVP_DigestUpdate(hash, header, sizeof(header)) == 1 &&
           (!length || EVP_DigestUpdate(hash, name, length) == 1);
}

static int digest_alpn(EVP_MD_CTX *hash, SSL *ssl) {
    const unsigned char *extension = NULL;
    size_t length = 0;
    unsigned char protocol = 0;
    if (SSL_client_hello_get0_ext(
            ssl, TLSEXT_TYPE_application_layer_protocol_negotiation, &extension, &length)) {
        if (!extension || length < 3 ||
            (((size_t)extension[0] << 8U) | (size_t)extension[1]) != length - 2 ||
            length - 2 > UINT_MAX) {
            return 0;
        }
        const unsigned char *selected = NULL;
        unsigned char bytes = 0;
        if (tls_select_alpn(ssl, &selected, &bytes, extension + 2, (unsigned int)length - 2,
                NULL) != SSL_TLSEXT_ERR_OK) {
            return 0;
        }
        protocol = bytes == 2 && memcmp(selected, "h2", 2) == 0 ? 2 : 1;
    }
    return EVP_DigestUpdate(hash, &protocol, sizeof(protocol)) == 1;
}

static int digest_local_endpoint(EVP_MD_CTX *hash, SSL *ssl) {
    struct sockaddr_storage address = { 0 };
    socklen_t length = sizeof(address);
    BIO *bio = SSL_get_rbio(ssl);
    int fd = -1;
    if (!bio || BIO_get_fd(bio, &fd) < 0 || fd < 0 ||
        getsockname(fd, (struct sockaddr *)&address, &length) != 0 || length > sizeof(address)) {
        return 0;
    }
    unsigned char kind;
    if (address.ss_family == AF_INET && length >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *ipv4 = (const struct sockaddr_in *)&address;
        kind = 1;
        return EVP_DigestUpdate(hash, &kind, sizeof(kind)) == 1 &&
               EVP_DigestUpdate(hash, &ipv4->sin_port, sizeof(ipv4->sin_port)) == 1 &&
               EVP_DigestUpdate(hash, &ipv4->sin_addr, sizeof(ipv4->sin_addr)) == 1;
    }
    if (address.ss_family == AF_INET6 && length >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *ipv6 = (const struct sockaddr_in6 *)&address;
        kind = 2;
        uint32_t scope = htonl(ipv6->sin6_scope_id);
        return EVP_DigestUpdate(hash, &kind, sizeof(kind)) == 1 &&
               EVP_DigestUpdate(hash, &ipv6->sin6_port, sizeof(ipv6->sin6_port)) == 1 &&
               EVP_DigestUpdate(hash, &ipv6->sin6_addr, sizeof(ipv6->sin6_addr)) == 1 &&
               EVP_DigestUpdate(hash, &scope, sizeof(scope)) == 1;
    }
    if (address.ss_family == AF_UNIX) {
        const struct sockaddr_un *local = (const struct sockaddr_un *)&address;
        size_t offset = offsetof(struct sockaddr_un, sun_path);
        size_t bytes = length > offset ? length - offset : 0;
        if (bytes > sizeof(local->sun_path)) {
            return 0;
        }
        kind = 3;
        const unsigned char header[] = { kind, (unsigned char)bytes };
        return EVP_DigestUpdate(hash, header, sizeof(header)) == 1 &&
               (!bytes || EVP_DigestUpdate(hash, local->sun_path, bytes) == 1);
    }
    return 0;
}

int tls_ticket_set_scope(SSL *ssl, int *alert, void *arg) {
    int scope_available = tls_ticket_observe_scope(SSL_get_SSL_CTX(ssl));
    if (!tls_ticket_track_request(ssl)) {
        if (alert) {
            *alert = SSL_AD_ILLEGAL_PARAMETER;
        }
        return SSL_CLIENT_HELLO_ERROR;
    }
    if (SSL_get_options(ssl) & SSL_OP_NO_TICKET) {
        return SSL_CLIENT_HELLO_SUCCESS;
    }
    const unsigned char *hostname = NULL;
    size_t hostname_length = 0;
    if (tls_ticket_client_hello_hostname(ssl, &hostname, &hostname_length) < 0) {
        if (alert) {
            *alert = SSL_AD_DECODE_ERROR;
        }
        return SSL_CLIENT_HELLO_ERROR;
    }
    unsigned char clock_kind = 0;
    int64_t now = -1;
    int64_t lifetime = 0;
    int clock_available =
        tls_ticket_session_clock(SSL_get_SSL_CTX(ssl), &clock_kind, &now, &lifetime);
    const unsigned char scope_version = 4;
    const unsigned char scope_header[] = { scope_version, (unsigned char)(intptr_t)arg,
        tls_h2_mode_enabled(ssl) ? 1 : 0 };
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_length = 0;
    const unsigned char *static_scope = tls_ticket_scope(SSL_get_SSL_CTX(ssl));
    EVP_MD_CTX *hash = EVP_MD_CTX_new();
    int ok = scope_available && clock_available && static_scope && hash &&
             EVP_DigestInit_ex(hash, EVP_sha256(), NULL) == 1 &&
             EVP_DigestUpdate(hash, static_scope, SSL_MAX_SID_CTX_LENGTH) == 1 &&
             EVP_DigestUpdate(hash, scope_header, sizeof(scope_header)) == 1 &&
             digest_local_endpoint(hash, ssl) && digest_sni(hash, ssl) && digest_alpn(hash, ssl) &&
             EVP_DigestFinal_ex(hash, digest, &digest_length) == 1 &&
             digest_length == SSL_MAX_SID_CTX_LENGTH && save_ticket_scope(ssl, digest) &&
             SSL_set_session_id_context(ssl, digest, digest_length) == 1;
    EVP_MD_CTX_free(hash);
    if (!ok && !disable_ssl_tickets(ssl)) {
        if (alert) {
            *alert = SSL_AD_INTERNAL_ERROR;
        }
        return SSL_CLIENT_HELLO_ERROR;
    }
    return SSL_CLIENT_HELLO_SUCCESS;
}

int tls_ticket_configure_wire(SSL_CTX *context, int64_t maximum) {
    return CRYPTO_THREAD_run_once(&ticket_scope_once, ticket_scope_init) &&
           ticket_scope_index >= 0 &&
           SSL_CTX_set_session_ticket_cb(
               context, ticket_scope_generate, ticket_scope_accept, NULL) == 1 &&
           tls_ticket_configure_request(context, maximum);
}
