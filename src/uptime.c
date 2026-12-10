/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Y2038.com LLC */

/* Relative durations from a monotonic clock. */
#include <stdint.h>
#include <time.h>

#include "uptime.h"

/* Elapsed milliseconds as an unsigned 32-bit counter. It wraps after about 49.7
 * days; unsigned subtraction still yields correct intervals shorter than that.
 * Wraparound here is a duration-handling concern, not a calendar-time rollover. */
uint32_t uptime_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)ts.tv_sec * 1000u + (uint32_t)(ts.tv_nsec / 1000000);
}

uint32_t elapsed_ms(uint32_t start)
{
    return uptime_ms() - start;
}
