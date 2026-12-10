#define _POSIX_C_SOURCE 200809L
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

typedef struct {
    uint8_t *data;
    int64_t len;
} unix_bytes;

struct unix_test_server {
    int listen_fd;
    pthread_t thread;
    pthread_mutex_t lock;
    int stop;
    int close_after_read;
    int64_t accepts;
    int64_t requests;
    char tag[32];
};

static void *unix_server_loop(void *opaque) {
    struct unix_test_server *server = opaque;
    int client_fd = -1;
    while (1) {
        pthread_mutex_lock(&server->lock);
        int stop = server->stop;
        pthread_mutex_unlock(&server->lock);
        if (stop) {
            break;
        }
        struct pollfd fds[2];
        nfds_t nfds = 0;
        fds[nfds++] = (struct pollfd){ .fd = server->listen_fd, .events = POLLIN };
        if (client_fd >= 0) {
            fds[nfds++] = (struct pollfd){ .fd = client_fd, .events = POLLIN };
        }
        int ready = poll(fds, nfds, 20);
        if (ready <= 0) {
            continue;
        }
        if (fds[0].revents & POLLIN) {
            int accepted = accept(server->listen_fd, NULL, NULL);
            if (accepted >= 0) {
                if (client_fd >= 0) {
                    close(client_fd);
                }
                client_fd = accepted;
                pthread_mutex_lock(&server->lock);
                ++server->accepts;
                pthread_mutex_unlock(&server->lock);
            }
        }
        if (nfds == 2 && (fds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            char buf[4096];
            ssize_t n = recv(client_fd, buf, sizeof buf - 1, 0);
            if (n <= 0) {
                close(client_fd);
                client_fd = -1;
                continue;
            }
            buf[n] = '\0';
            char method[32] = "";
            char target[256] = "";
            char host[128] = "";
            const char *sp1 = strchr(buf, ' ');
            if (sp1 && (size_t)(sp1 - buf) < sizeof method) {
                memcpy(method, buf, (size_t)(sp1 - buf));
                method[sp1 - buf] = '\0';
                const char *sp2 = strchr(sp1 + 1, ' ');
                if (sp2 && (size_t)(sp2 - (sp1 + 1)) < sizeof target) {
                    memcpy(target, sp1 + 1, (size_t)(sp2 - (sp1 + 1)));
                    target[sp2 - (sp1 + 1)] = '\0';
                }
            }
            const char *h = strstr(buf, "\r\nHost:");
            if (!h) {
                h = strstr(buf, "\r\nhost:");
            }
            if (h) {
                h += 7;
                while (*h == ' ') {
                    ++h;
                }
                const char *eol = strstr(h, "\r\n");
                if (eol && (size_t)(eol - h) < sizeof host) {
                    memcpy(host, h, (size_t)(eol - h));
                    host[eol - h] = '\0';
                }
            }
            pthread_mutex_lock(&server->lock);
            ++server->requests;
            int close_now = server->close_after_read;
            pthread_mutex_unlock(&server->lock);
            if (close_now) {
                close(client_fd);
                client_fd = -1;
                continue;
            }
            char body[512];
            int blen = snprintf(body, sizeof body, "%s|%s|%s|%s", server->tag, method, host, target);
            char resp[1024];
            int rlen = snprintf(resp, sizeof resp,
                "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s",
                blen, body);
            (void)send(client_fd, resp, (size_t)rlen, 0);
        }
    }
    if (client_fd >= 0) {
        close(client_fd);
    }
    return NULL;
}

int64_t silly_unix_wire_start(unix_bytes path, unix_bytes tag, int64_t close_after_read) {
    if (!path.data || path.len <= 0 || path.len >= 104 || !tag.data || tag.len <= 0 ||
        tag.len >= 32) {
        return 0;
    }
    char cpath[104];
    memcpy(cpath, path.data, (size_t)path.len);
    cpath[path.len] = '\0';
    unlink(cpath);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return 0;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, cpath, (size_t)path.len + 1);
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(fd, 16) != 0) {
        close(fd);
        return 0;
    }
    struct unix_test_server *server = calloc(1, sizeof *server);
    if (!server) {
        close(fd);
        return 0;
    }
    server->listen_fd = fd;
    server->close_after_read = (int)close_after_read;
    pthread_mutex_init(&server->lock, NULL);
    memcpy(server->tag, tag.data, (size_t)tag.len);
    server->tag[tag.len] = '\0';
    if (pthread_create(&server->thread, NULL, unix_server_loop, server) != 0) {
        pthread_mutex_destroy(&server->lock);
        close(fd);
        free(server);
        return 0;
    }
    return (int64_t)(intptr_t)server;
}

int64_t silly_unix_wire_accepts(int64_t handle) {
    struct unix_test_server *server = (struct unix_test_server *)(intptr_t)handle;
    if (!server) {
        return -1;
    }
    pthread_mutex_lock(&server->lock);
    int64_t accepts = server->accepts;
    pthread_mutex_unlock(&server->lock);
    return accepts;
}

int64_t silly_unix_wire_requests(int64_t handle) {
    struct unix_test_server *server = (struct unix_test_server *)(intptr_t)handle;
    if (!server) {
        return -1;
    }
    pthread_mutex_lock(&server->lock);
    int64_t requests = server->requests;
    pthread_mutex_unlock(&server->lock);
    return requests;
}

void silly_unix_wire_stop(int64_t handle) {
    struct unix_test_server *server = (struct unix_test_server *)(intptr_t)handle;
    if (!server) {
        return;
    }
    pthread_mutex_lock(&server->lock);
    server->stop = 1;
    pthread_mutex_unlock(&server->lock);
    pthread_join(server->thread, NULL);
    pthread_mutex_destroy(&server->lock);
    close(server->listen_fd);
    free(server);
}
