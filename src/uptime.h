/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Y2038.com LLC */

#ifndef UPTIME_H
#define UPTIME_H

#include <stdint.h>

uint32_t uptime_ms(void);
uint32_t elapsed_ms(uint32_t start);

#endif
