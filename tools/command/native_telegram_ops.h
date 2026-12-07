/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: private poll helpers shared by ops.telegram.inbox and
 * ops.telegram.watch. The token stays inside the credentials struct. */
#ifndef ZCL_TOOLS_NATIVE_TELEGRAM_OPS_H
#define ZCL_TOOLS_NATIVE_TELEGRAM_OPS_H

#include "command/native_telegram.h"

#include <stddef.h>
#include <stdint.h>

struct zcl_command_reply;

bool tg_load(struct zcl_command_reply *reply, struct tg_config *cfg);
bool tg_poll_lock_path(char *out, size_t cap);
/* 1 handled, 0 no batch, -1 refused. The caller holds poll.lock. */
int tg_batch_existing(struct zcl_command_reply *reply, const struct tg_config *cfg,
                      const char *dir, bool reliable, int64_t group, const char *ack);
void tg_inbox_poll(struct zcl_command_reply *reply, const struct tg_config *cfg,
                   const char *dir, int64_t wait_s, bool reliable, int64_t group);

#endif
