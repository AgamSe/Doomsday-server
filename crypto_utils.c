// crypto_utils.c
#include "crypto_utils.h"

#include <openssl/evp.h>
#include <stdio.h>

int sha256_hex(const char *input, size_t len, char out_hex[SHA256_HEX_LEN + 1]) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;

    if (!EVP_Digest(input, len, digest, &digest_len, EVP_sha256(), NULL)) {
        return -1;
    }

    static const char hex_chars[] = "0123456789abcdef";
    for (unsigned int i = 0; i < digest_len; i++) {
        out_hex[i * 2]     = hex_chars[(digest[i] >> 4) & 0x0F];
        out_hex[i * 2 + 1] = hex_chars[digest[i] & 0x0F];
    }
    out_hex[digest_len * 2] = '\0';
    return 0;
}