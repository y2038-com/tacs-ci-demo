/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Y2038.com LLC */

#ifndef SESSION_H
#define SESSION_H

#include <time.h>

int session_expiry(int ttl_seconds);
int session_is_expired(int expires_at);
time_t session_expiry_wide(time_t ttl_seconds);

#endif
