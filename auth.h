// auth.h
#ifndef AUTH_H
#define AUTH_H

#include "config.h"

#define USER_TOKEN_LEN 8

typedef enum {
    ROLE_NONE  = 0,
    ROLE_USER  = 1,
    ROLE_ADMIN = 2
} UserRole;

typedef enum {
    AUTH_FAIL    = 0,
    AUTH_OK      = 1,
    AUTH_EXPIRED = 2
} AuthStatus;

AuthStatus auth_verify_user(const ServerConfig *cfg,
                            const char *candidate,
                            char matched_token[USER_TOKEN_LEN + 1]);

AuthStatus auth_verify_admin(const ServerConfig *cfg,
                             const char *session_user_token,
                             const char *candidate_hash);

#endif