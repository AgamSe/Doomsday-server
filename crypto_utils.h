// crypto_utils.h
#ifndef CRYPTO_UTILS_H
#define CRYPTO_UTILS_H

#include <stddef.h>

#define SHA256_HEX_LEN 64

int sha256_hex(const char *input, size_t len, char out_hex[SHA256_HEX_LEN + 1]);

#endif