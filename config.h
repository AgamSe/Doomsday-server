// config.h
#ifndef CONFIG_H
#define CONFIG_H

typedef struct {
    int port;
    char challenge_secret[64];
    char user_pin[64];
    char admin_pin[8];
    char public_dir[256];
    char admin_dir[256];
} ServerConfig;

int config_load(ServerConfig *cfg);

#endif