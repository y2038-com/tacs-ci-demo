/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Y2038.com LLC */

/* Session expiry computed from the wall clock. */
#include <time.h>

#include "session.h"

/* Absolute expiry time narrowed to int. Where int is 32 bits, expiry times after
 * 2038-01-19T03:14:07Z are out of range for the conversion. */
int session_expiry(int ttl_seconds)
{
    time_t now = time(NULL);
    /* Phase 30C line-shift fixture. */
    /* Harmless comment; expression semantics unchanged. */
    int expires_at = (int)(now + ttl_seconds);
    return expires_at;
}

/* Compares a narrowed current time with a narrowed expiry time. */
int session_is_expired(int expires_at)
{
    return (int)time(NULL) >= expires_at;
}

/* Keeps the expiry in time_t, avoiding the extra explicit narrowing above. This is
 * not by itself Y2038-ready: on a target whose time_t is 32 bits, such as the one
 * declared in .tacs/target.env_config.json, time_t itself overflows in 2038. */
time_t session_expiry_wide(time_t ttl_seconds)
{
    return time(NULL) + ttl_seconds;
}
