// challenge.c
#include "challenge.h"
#include "crypto_utils.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

int64_t challenge_current_bucket(time_t now) {
    return (int64_t)(now / CHALLENGE_WINDOW_SEC);
}

int challenge_seconds_left(time_t now) {
    return CHALLENGE_WINDOW_SEC - (int)(now % CHALLENGE_WINDOW_SEC);
}

int challenge_in_grace_window(time_t now) {
    return (now % CHALLENGE_WINDOW_SEC) < CHALLENGE_GRACE_SEC;
}

int challenge_for_bucket(const ServerConfig *cfg, int64_t bucket, char out[CHALLENGE_LEN + 1]) {
    char material[128];
    char digest[SHA256_HEX_LEN + 1];

    int n = snprintf(material, sizeof(material), "%s:%lld",
                     cfg->challenge_secret, (long long)bucket);
    if (n < 0 || (size_t)n >= sizeof(material)) {
        return -1;
    }
    if (sha256_hex(material, (size_t)n, digest) != 0) {
        return -1;
    }

    for (int i = 0; i < CHALLENGE_LEN; i++) {
        out[i] = (char)toupper((unsigned char)digest[i]);
    }
    out[CHALLENGE_LEN] = '\0';
    return 0;
}