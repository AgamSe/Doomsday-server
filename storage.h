// storage.h
#ifndef STORAGE_H
#define STORAGE_H

#include "auth.h"
#include "config.h"
#include <stddef.h>

int storage_send_all(int fd, const void *buf, size_t len);
int storage_send_str(int fd, const char *s);
int storage_list_files(const ServerConfig *cfg, int fd);
int storage_send_file(const ServerConfig *cfg, UserRole role, const char *filename, int fd);
int storage_send_file_info(const ServerConfig *cfg, const char *filename, int fd);

#endif