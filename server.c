// server.c
#include "auth.h"
#include "challenge.h"
#include "config.h"
#include "storage.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

typedef struct {
    int fd;
    const ServerConfig *cfg;
} ClientArgs;

typedef struct {
    int fd;
    char buf[1024];
    size_t pos;
    size_t len;
} LineReader;

static int read_line(LineReader *r, char *out, size_t out_size) {
    size_t out_len = 0;
    while (1) {
        if (r->pos >= r->len) {
            ssize_t n = recv(r->fd, r->buf, sizeof(r->buf), 0);
            if (n <= 0) {
                return (n < 0 && errno == EINTR) ? 0 : -1;
            }
            r->pos = 0;
            r->len = (size_t)n;
        }
        char c = r->buf[r->pos++];
        if (c == '\n') {
            if (out_len > 0 && out[out_len - 1] == '\r') {
                out_len--;
            }
            out[out_len] = '\0';
            return 1;
        }
        if (out_len + 1 < out_size) {
            out[out_len++] = c;
        }
    }
}

static void *client_thread(void *arg) {
    ClientArgs *ca = (ClientArgs *)arg;
    int fd = ca->fd;
    const ServerConfig *cfg = ca->cfg;
    free(ca);

    struct timeval tv = { .tv_sec = 60, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    UserRole role = ROLE_NONE;
    char session_token[USER_TOKEN_LEN + 1] = {0};
    LineReader reader = { .fd = fd, .pos = 0, .len = 0 };

    storage_send_str(fd, "WELCOME LabServer v1.0 (commands: CHALLENGE, LOGIN, ADMIN, LIST, GET, INFO, QUIT)\n");

    char line[256];
    while (1) {
        int rc = read_line(&reader, line, sizeof(line));
        if (rc < 0) {
            break;
        }
        if (rc == 0 || line[0] == '\0') {
            continue;
        }

        char cmd[16] = {0};
        char param[128] = {0};
        int parts = sscanf(line, "%15s %127s", cmd, param);
        if (parts < 1) {
            continue;
        }

        if (strcmp(cmd, "CHALLENGE") == 0) {
            time_t now = time(NULL);
            char chal[CHALLENGE_LEN + 1];
            if (challenge_for_bucket(cfg, challenge_current_bucket(now), chal) == 0) {
                char resp[64];
                snprintf(resp, sizeof(resp), "OK %s %d\n", chal, challenge_seconds_left(now));
                storage_send_str(fd, resp);
            } else {
                storage_send_str(fd, "ERR INTERNAL\n");
            }
        } else if (strcmp(cmd, "LOGIN") == 0 && parts == 2) {
            AuthStatus st = auth_verify_user(cfg, param, session_token);
            if (st == AUTH_OK) {
                role = ROLE_USER;
                storage_send_str(fd, "OK USER\n");
            } else if (st == AUTH_EXPIRED) {
                storage_send_str(fd, "ERR CHALLENGE_EXPIRED\n");
            } else {
                storage_send_str(fd, "ERR INVALID_TOKEN\n");
            }
        } else if (strcmp(cmd, "ADMIN") == 0 && parts == 2) {
            if (role < ROLE_USER) {
                storage_send_str(fd, "ERR LOGIN_REQUIRED\n");
                continue;
            }
            AuthStatus st = auth_verify_admin(cfg, session_token, param);
            if (st == AUTH_OK) {
                role = ROLE_ADMIN;
                storage_send_str(fd, "OK ADMIN\n");
            } else if (st == AUTH_EXPIRED) {
                role = ROLE_NONE;
                storage_send_str(fd, "ERR CHALLENGE_EXPIRED\n");
            } else {
                storage_send_str(fd, "ERR INVALID_HASH\n");
            }
        } else if (strcmp(cmd, "LIST") == 0) {
            if (role < ROLE_USER) {
                storage_send_str(fd, "ERR LOGIN_REQUIRED\n");
            } else {
                storage_list_files(cfg, fd);
            }
        } else if (strcmp(cmd, "GET") == 0 && parts == 2) {
            if (role < ROLE_USER) {
                storage_send_str(fd, "ERR LOGIN_REQUIRED\n");
            } else {
                storage_send_file(cfg, role, param, fd);
            }
        } else if (strcmp(cmd, "INFO") == 0 && parts == 2) {
            if (role < ROLE_USER) {
                storage_send_str(fd, "ERR LOGIN_REQUIRED\n");
            } else if (role < ROLE_ADMIN) {
                storage_send_str(fd, "ERR ACCESS_DENIED\n");
            } else {
                storage_send_file_info(cfg, param, fd);
            }
        } else if (strcmp(cmd, "QUIT") == 0) {
            storage_send_str(fd, "OK BYE\n");
            break;
        } else {
            storage_send_str(fd, "ERR UNKNOWN_COMMAND\n");
        }
    }

    close(fd);
    return NULL;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    ServerConfig cfg;
    if (config_load(&cfg) != 0) {
        return EXIT_FAILURE;
    }

    int srv_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (srv_fd < 0) {
        perror("socket");
        return EXIT_FAILURE;
    }

    int opt = 1;
    setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)cfg.port);

    if (bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(srv_fd);
        return EXIT_FAILURE;
    }
    if (listen(srv_fd, 64) < 0) {
        perror("listen");
        close(srv_fd);
        return EXIT_FAILURE;
    }

    printf("[server] listening on port %d (public=%s, admin=%s)\n",
           cfg.port, cfg.public_dir, cfg.admin_dir);

    while (1) {
        int client_fd = accept(srv_fd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("accept");
            continue;
        }

        ClientArgs *ca = malloc(sizeof(*ca));
        if (!ca) {
            close(client_fd);
            continue;
        }
        ca->fd = client_fd;
        ca->cfg = &cfg;

        pthread_t tid;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&tid, &attr, client_thread, ca) != 0) {
            free(ca);
            close(client_fd);
        }
        pthread_attr_destroy(&attr);
    }

    close(srv_fd);
    return EXIT_SUCCESS;
}