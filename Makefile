# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Y2038.com LLC

CFLAGS ?= -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wconversion -O2
OBJS = src/main.o src/event_log.o src/session.o src/uptime.o

demo: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS)

clean:
	rm -f demo $(OBJS)

.PHONY: clean
