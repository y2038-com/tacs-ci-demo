/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Y2038.com LLC */

#ifndef EVENT_LOG_H
#define EVENT_LOG_H

#include <stdint.h>
#include <stdio.h>

struct event_record;

void event_record_init(struct event_record *rec, uint16_t code);
int event_log_append(FILE *fp, uint16_t code);
int event_log_write_raw_time(FILE *fp);

#endif
