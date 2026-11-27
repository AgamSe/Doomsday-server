// auth.c
#include "auth.h"
#include "challenge.h"
#include "crypto_utils.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static void to_lower_copy(const char *src, char *dst, size_t len) {
    for (size_t i = 0; i < len; i++) {
        dst[i] = (char)tolower((unsigned char)src[i]);
    }
    dst[len] = '\0';
}

static int compute_user_token(const ServerConfig *cfg,
                              int64_t bucket,
                              char out[USER_TOKEN_LEN + 1]) {
    char chal[CHALLENGE_LEN + 1];
    char payload[128];
    char digest[SHA256_HEX_LEN + 1];

    if (challenge_for_bucket(cfg, bucket, chal) != 0) {
        return -1;
    }
    int n = snprintf(payload, sizeof(payload), "%s:%s", chal, cfg->user_pin);
    if (n < 0 || (size_t)n >= sizeof(payload)) {
        return -1;
    }
    if (sha256_hex(payload, (size_t)n, digest) != 0) {
        return -1;
    }

    memcpy(out, digest, USER_TOKEN_LEN);
    out[USER_TOKEN_LEN] = '\0';
    return 0;
}

AuthStatus auth_verify_user(const ServerConfig *cfg,
                            const char *candidate,
                            char matched_token[USER_TOKEN_LEN + 1]) {
    if (strlen(candidate) != USER_TOKEN_LEN) {
        return AUTH_FAIL;
    }

    char normalized[USER_TOKEN_LEN + 1];
    to_lower_copy(candidate, normalized, USER_TOKEN_LEN);

    time_t now = time(NULL);
    int64_t cur_bucket = challenge_current_bucket(now);

    char expected[USER_TOKEN_LEN + 1];
    if (compute_user_token(cfg, cur_bucket, expected) == 0 &&
        strcmp(normalized, expected) == 0) {
        if (matched_token) {
            memcpy(matched_token, expected, USER_TOKEN_LEN + 1);
        }
        return AUTH_OK;
    }

    if (compute_user_token(cfg, cur_bucket - 1, expected) == 0 &&
        strcmp(normalized, expected) == 0) {
        if (challenge_in_grace_window(now)) {
            if (matched_token) {
                memcpy(matched_token, expected, USER_TOKEN_LEN + 1);
            }
            return AUTH_OK;
        }
        return AUTH_EXPIRED;
    }

    return AUTH_FAIL;
}

AuthStatus auth_verify_admin(const ServerConfig *cfg,
                             const char *session_user_token,
                             const char *candidate_hash) {
    if (strlen(candidate_hash) != SHA256_HEX_LEN) {
        return AUTH_FAIL;
    }

    // Ensure the underlying Arduino user token has not expired
    AuthStatus base = auth_verify_user(cfg, session_user_token, NULL);
    if (base != AUTH_OK) {
        return base;
    }

    char payload[128];
    char expected[SHA256_HEX_LEN + 1];
    char normalized[SHA256_HEX_LEN + 1];

    int n = snprintf(payload, sizeof(payload), "%s:%s",
                     session_user_token, cfg->admin_pin);
    if (n < 0 || (size_t)n >= sizeof(payload)) {
        return AUTH_FAIL;
    }
    if (sha256_hex(payload, (size_t)n, expected) != 0) {
        return AUTH_FAIL;
    }

    to_lower_copy(candidate_hash, normalized, SHA256_HEX_LEN);
    return (strcmp(normalized, expected) == 0) ? AUTH_OK : AUTH_FAIL;
}