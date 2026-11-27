// challenge.h
#ifndef CHALLENGE_H
#define CHALLENGE_H

#include "config.h"
#include <stdint.h>
#include <time.h>

#define CHALLENGE_WINDOW_SEC 600
#define CHALLENGE_GRACE_SEC  120
#define CHALLENGE_LEN        6

int64_t challenge_current_bucket(time_t now);
int     challenge_seconds_left(time_t now);
int     challenge_in_grace_window(time_t now);
int     challenge_for_bucket(const ServerConfig *cfg, int64_t bucket, char out[CHALLENGE_LEN + 1]);

#endif