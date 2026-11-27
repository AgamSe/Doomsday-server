// config.c
#include "config.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int copy_env_required(const char *name, char *dst, size_t dst_size) {
    const char *val = getenv(name);
    if (!val || val[0] == '\0') {
        fprintf(stderr, "[config] missing required env var: %s\n", name);
        return -1;
    }
    if (strlen(val) >= dst_size) {
        fprintf(stderr, "[config] env var too long: %s\n", name);
        return -1;
    }
    snprintf(dst, dst_size, "%s", val);
    return 0;
}

static void copy_env_default(const char *name, const char *def, char *dst, size_t dst_size) {
    const char *val = getenv(name);
    snprintf(dst, dst_size, "%s", (val && val[0] != '\0') ? val : def);
}

static int is_valid_admin_pin(const char *pin) {
    if (strlen(pin) != 4) {
        return 0;
    }
    for (int i = 0; i < 4; i++) {
        if (!isdigit((unsigned char)pin[i])) {
            return 0;
        }
    }
    return 1;
}

int config_load(ServerConfig *cfg) {
    memset(cfg, 0, sizeof(*cfg));

    const char *port_str = getenv("SERVER_PORT");
    cfg->port = (port_str && port_str[0] != '\0') ? atoi(port_str) : 9000;
    if (cfg->port <= 0 || cfg->port > 65535) {
        fprintf(stderr, "[config] invalid SERVER_PORT\n");
        return -1;
    }

    if (copy_env_required("CHALLENGE_SECRET", cfg->challenge_secret, sizeof(cfg->challenge_secret)) != 0 ||
        copy_env_required("USER_PIN", cfg->user_pin, sizeof(cfg->user_pin)) != 0 ||
        copy_env_required("ADMIN_PIN", cfg->admin_pin, sizeof(cfg->admin_pin)) != 0) {
        return -1;
    }

    if (strlen(cfg->user_pin) < 8) {
        fprintf(stderr, "[config] USER_PIN must be at least 8 characters\n");
        return -1;
    }
    if (!is_valid_admin_pin(cfg->admin_pin)) {
        fprintf(stderr, "[config] ADMIN_PIN must be exactly 4 digits\n");
        return -1;
    }

    copy_env_default("PUBLIC_DIR", "./public", cfg->public_dir, sizeof(cfg->public_dir));
    copy_env_default("ADMIN_DIR", "./admin", cfg->admin_dir, sizeof(cfg->admin_dir));
    return 0;
}