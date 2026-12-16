/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Y2038.com LLC */

/* Event log with a fixed on-disk record layout. */
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#include "event_log.h"

/* Absolute Unix timestamp persisted in a signed 32-bit field. Such a field cannot
 * represent times after 2038-01-19T03:14:07Z. Converting a later time_t value to
 * int32_t is out of range: C leaves the result implementation-defined (or allows an
 * implementation-defined signal), so no particular stored value can be relied on. */
struct event_record {
    int32_t timestamp;
    uint16_t code;
    uint16_t flags;
};

void event_record_init(struct event_record *rec, uint16_t code)
{
    time_t now = time(NULL);
    rec->timestamp = (int32_t)now;
    rec->code = code;
    rec->flags = 0;
}

int event_log_append(FILE *fp, uint16_t code)
{
    struct event_record rec;
    event_record_init(&rec, code);
    /* The record size is part of the file format, so widening it later needs a migration. */
    return fwrite(&rec, sizeof rec, 1, fp) == 1 ? 0 : -1;
}

int event_log_write_raw_time(FILE *fp)
{
    time_t now = time(NULL);
    /* Writes the first four bytes of the in-memory time_t object. What they contain
     * depends on the width, representation and byte order of time_t on the host, so
     * this is not a portable serialization of the timestamp. */
    return fwrite(&now, 4, 1, fp) == 1 ? 0 : -1;
}
