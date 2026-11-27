// storage.c
#include "storage.h"
#include "crypto_utils.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

int storage_send_all(int fd, const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

int storage_send_str(int fd, const char *s) {
    return storage_send_all(fd, s, strlen(s));
}

static int is_safe_filename(const char *name) {
    if (!name || name[0] == '\0' || name[0] == '.') {
        return 0;
    }
    for (const char *p = name; *p != '\0'; p++) {
        if (*p == '/' || *p == '\\' || !isprint((unsigned char)*p)) {
            return 0;
        }
    }
    return 1;
}

static void list_dir_tagged(const char *dir_path, const char *tag, int fd) {
    DIR *d = opendir(dir_path);
    if (!d) {
        return;
    }
    struct dirent *ent;
    char line[320];
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        int n = snprintf(line, sizeof(line), "%s %s\n", tag, ent->d_name);
        if (n > 0 && (size_t)n < sizeof(line)) {
            storage_send_all(fd, line, (size_t)n);
        }
    }
    closedir(d);
}

int storage_list_files(const ServerConfig *cfg, int fd) {
    if (storage_send_str(fd, "OK LIST\n") != 0) {
        return -1;
    }
    list_dir_tagged(cfg->public_dir, "PUBLIC", fd);
    list_dir_tagged(cfg->admin_dir, "ADMIN", fd);
    return storage_send_str(fd, "END\n");
}

static int stream_regular_file(const char *path, off_t size, int client_fd) {
    int file_fd = open(path, O_RDONLY);
    if (file_fd < 0) {
        return storage_send_str(client_fd, "ERR READ_FAILED\n");
    }

    char header[64];
    int hn = snprintf(header, sizeof(header), "OK %lld\n", (long long)size);
    if (hn < 0 || storage_send_all(client_fd, header, (size_t)hn) != 0) {
        close(file_fd);
        return -1;
    }

    unsigned char buf[4096];
    ssize_t r;
    while ((r = read(file_fd, buf, sizeof(buf))) > 0) {
        if (storage_send_all(client_fd, buf, (size_t)r) != 0) {
            close(file_fd);
            return -1;
        }
    }

    close(file_fd);
    return 0;
}

int storage_send_file(const ServerConfig *cfg, UserRole role, const char *filename, int fd) {
    if (!is_safe_filename(filename)) {
        return storage_send_str(fd, "ERR INVALID_FILENAME\n");
    }

    char path[512];
    struct stat st;

    int n = snprintf(path, sizeof(path), "%s/%s", cfg->public_dir, filename);
    if (n > 0 && (size_t)n < sizeof(path) && stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
        return stream_regular_file(path, st.st_size, fd);
    }

    n = snprintf(path, sizeof(path), "%s/%s", cfg->admin_dir, filename);
    if (n > 0 && (size_t)n < sizeof(path) && stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
        if (role < ROLE_ADMIN) {
            return storage_send_str(fd, "ERR ACCESS_DENIED\n");
        }
        return stream_regular_file(path, st.st_size, fd);
    }

    return storage_send_str(fd, "ERR NOT_FOUND\n");
}

static int compute_file_sha256(const char *path, char out_hex[SHA256_HEX_LEN + 1]) {
    char cmd[600];
    int n = snprintf(cmd, sizeof(cmd), "sha256sum %s", path);
    if (n < 0 || (size_t)n >= sizeof(cmd)) {
        return -1;
    }

    FILE *fp = popen(cmd, "r");
    if (!fp) {
        return -1;
    }

    int matched = fscanf(fp, "%64s", out_hex);
    int status = pclose(fp);
    if (matched != 1 || status != 0 || strlen(out_hex) != SHA256_HEX_LEN) {
        return -1;
    }
    return 0;
}

int storage_send_file_info(const ServerConfig *cfg, const char *filename, int fd) {
    if (!is_safe_filename(filename)) {
        return storage_send_str(fd, "ERR INVALID_FILENAME\n");
    }

    char path[512];
    struct stat st;
    const char *privilege = NULL;

    int n = snprintf(path, sizeof(path), "%s/%s", cfg->public_dir, filename);
    if (n > 0 && (size_t)n < sizeof(path)) {
        privilege = "PUBLIC";
    } else {
        n = snprintf(path, sizeof(path), "%s/%s", cfg->admin_dir, filename);
        if (n > 0 && (size_t)n < sizeof(path)) {
            privilege = "ADMIN";
        }
    }

    if (!privilege) {
        return storage_send_str(fd, "ERR NOT_FOUND\n");
    }

    char hash[SHA256_HEX_LEN + 1] = {0};
    if (compute_file_sha256(path, hash) != 0) {
        return storage_send_str(fd, "ERR HASH_FAILED\n");
    }

    long long size_kb = ((long long)st.st_size + 1023) / 1024;
    char resp[256];
    int rn = snprintf(resp, sizeof(resp),
                      "OK INFO\nPRIVILEGE %s\nSIZE %lld KB\nSHA256 %s\nEND\n",
                      privilege, size_kb, hash);
    if (rn < 0 || (size_t)rn >= sizeof(resp)) {
        return storage_send_str(fd, "ERR INTERNAL\n");
    }

    return storage_send_all(fd, resp, (size_t)rn);
}