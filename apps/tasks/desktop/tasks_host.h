/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: typed task operations supplied by the trusted desktop host. */
#ifndef TASKS_DESKTOP_HOST_H
#define TASKS_DESKTOP_HOST_H
#include "ztasks/ztasks.h"
#include <stdbool.h>
#include <stdint.h>
struct tasks_host;
struct tasks_view { struct ta_state state; bool can_undo; };
enum tasks_action { TASKS_READ, TASKS_ADD, TASKS_COMPLETE, TASKS_REOPEN, TASKS_UNDO };
enum tasks_result { TASKS_OK, TASKS_STALE, TASKS_ERROR };
struct tasks_host *tasks_host_open(const char *directory);
bool tasks_host_close(struct tasks_host *host);
bool tasks_host_submit(struct tasks_host *host, uint64_t revision,
    enum tasks_action action, uint64_t id, const char *title);
bool tasks_host_poll(struct tasks_host *host, enum tasks_action *action,
    enum tasks_result *result, struct tasks_view *out);
#endif
