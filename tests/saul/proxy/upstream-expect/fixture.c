#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_listen_fd = -1;
static int g_port = 0;
static volatile int g_stop = 0;
static pthread_t g_thread;
static int g_saw_expect_off = 0;
static int g_saw_expect_get = 0;
static int g_saw_pre_100_bytes = 0;
static int g_saw_early_413_bytes = 0;
static int g_conn_count = 0;

static void *expect_fixture_serve(void *arg) {
    (void)arg;
    while (!g_stop) {
        struct sockaddr_in addr;
        socklen_t alen = sizeof(addr);
        int fd = accept(g_listen_fd, (struct sockaddr *)&addr, &alen);
        if (fd < 0) {
            if (g_stop) {
                break;
            }
            continue;
        }
        ++g_conn_count;
        char buf[4096];
        ssize_t n = recv(fd, buf, sizeof(buf) - 1, 0);
        if (n <= 0) {
            close(fd);
            continue;
        }
        buf[n] = 0;
        const char *hdr_end = strstr(buf, "\r\n\r\n");
        size_t leftover = hdr_end ? (size_t)(buf + n - (hdr_end + 4)) : 0;
        int has_expect = strstr(buf, "Expect: 100-continue") != NULL ||
                         strstr(buf, "expect: 100-continue") != NULL;
        if (strncmp(buf, "GET ", 4) == 0) {
            if (has_expect) {
                g_saw_expect_get = 1;
            }
            const char *resp = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
            send(fd, resp, strlen(resp), 0);
        } else if (strstr(buf, " /off ") != NULL) {
            if (has_expect) {
                g_saw_expect_off = 1;
            }
            const char *resp = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
            send(fd, resp, strlen(resp), 0);
        } else if (strstr(buf, " /early413 ") != NULL) {
            if (leftover > 0) {
                g_saw_early_413_bytes += (int)leftover;
            }
            const char *resp =
                "HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Length: 3\r\n\r\nbig";
            send(fd, resp, strlen(resp), 0);
        } else if (strstr(buf, " /mid413 ") != NULL) {
            const char *c = "HTTP/1.1 100 Continue\r\n\r\n";
            send(fd, c, strlen(c), 0);
            char chunk[1024];
            (void)recv(fd, chunk, sizeof(chunk), 0);
            const char *resp =
                "HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Length: 3\r\n\r\nbig";
            send(fd, resp, strlen(resp), 0);
        } else if (strstr(buf, " /hint103 ") != NULL) {
            const char *h = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n";
            send(fd, h, strlen(h), 0);
            usleep(10000);
            const char *c = "HTTP/1.1 100 Continue\r\n\r\n";
            send(fd, c, strlen(c), 0);
            char body[1024];
            (void)recv(fd, body, sizeof(body), 0);
            const char *resp = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
            send(fd, resp, strlen(resp), 0);
        } else if (strstr(buf, " /timeout ") != NULL) {
            char body[1024];
            (void)recv(fd, body, sizeof(body), 0);
            const char *resp = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
            send(fd, resp, strlen(resp), 0);
        } else {
            if (leftover > 0) {
                g_saw_pre_100_bytes += (int)leftover;
            }
            const char *c = "HTTP/1.1 100 Continue\r\n\r\n";
            send(fd, c, strlen(c), 0);
            char body[1024];
            (void)recv(fd, body, sizeof(body), 0);
            const char *resp = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
            send(fd, resp, strlen(resp), 0);
        }
        close(fd);
    }
    return NULL;
}

int64_t expect_fixture_start(void) {
    g_stop = 0;
    g_saw_expect_off = 0;
    g_saw_expect_get = 0;
    g_saw_pre_100_bytes = 0;
    g_saw_early_413_bytes = 0;
    g_conn_count = 0;
    g_listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_listen_fd < 0) {
        return -1;
    }
    int opt = 1;
    setsockopt(g_listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(g_listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        listen(g_listen_fd, 16) < 0) {
        close(g_listen_fd);
        g_listen_fd = -1;
        return -1;
    }
    socklen_t alen = sizeof(addr);
    getsockname(g_listen_fd, (struct sockaddr *)&addr, &alen);
    g_port = ntohs(addr.sin_port);
    pthread_create(&g_thread, NULL, expect_fixture_serve, NULL);
    return (int64_t)g_port;
}

int64_t expect_fixture_stop(void) {
    g_stop = 1;
    if (g_listen_fd >= 0) {
        shutdown(g_listen_fd, SHUT_RDWR);
        close(g_listen_fd);
        g_listen_fd = -1;
        pthread_join(g_thread, NULL);
    }
    return g_saw_expect_off + g_saw_expect_get + g_saw_pre_100_bytes + g_saw_early_413_bytes;
}

int64_t expect_fault_code(void) {
    const char *f = getenv("SAUL_FAULT");
    if (!f || strcmp(f, "none") == 0) {
        return 0;
    }
    if (strcmp(f, "off_sent_expect_header") == 0) {
        return 1;
    }
    if (strcmp(f, "body_pulled_while_waiting") == 0) {
        return 2;
    }
    if (strcmp(f, "early_103_released_body") == 0) {
        return 3;
    }
    if (strcmp(f, "duplicate_100_forwarded") == 0) {
        return 4;
    }
    if (strcmp(f, "rejected_upload_not_stopped") == 0) {
        return 5;
    }
    if (strcmp(f, "aborted_h1_socket_reused") == 0) {
        return 6;
    }
    return 0;
}
