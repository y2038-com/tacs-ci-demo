/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Y2038.com LLC */

#include <stdint.h>
#include <stdio.h>

#include "event_log.h"
#include "session.h"
#include "uptime.h"

int main(void)
{
    uint32_t start = uptime_ms();
    FILE *fp = tmpfile();
    if (fp == NULL) {
        return 1;
    }
    event_log_append(fp, 1);
    event_log_write_raw_time(fp);
    fclose(fp);

    int expiry = session_expiry(3600);
    printf("expired=%d wide=%lld elapsed=%u\n", session_is_expired(expiry),
           (long long)session_expiry_wide(3600), (unsigned)elapsed_ms(start));
    return 0;
}
