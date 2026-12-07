/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: shared loaders for the contributor autopilot command. */
#ifndef ZCL_NATIVE_CONTRIB_AUTOPILOT_CMD_PRIV_H
#define ZCL_NATIVE_CONTRIB_AUTOPILOT_CMD_PRIV_H

#include "command/native_contrib_autopilot.h"
#include "kernel/command_registry.h"

#include <stddef.h>

enum { APC_TIMEOUT_MS = 20000 };

int apc_path_ok(const char *path, int allow_dot);
int apc_hex64(const char *text);
int apc_load_policy(struct zcl_command_reply *reply, const char *path,
                    struct zcl_contrib_worker_policy *out);
int apc_load_board(struct zcl_command_reply *reply, const char *path,
                   struct zcl_contrib_autopilot_candidate **out, size_t *count);
void apc_limits(const struct zcl_contrib_worker_policy *policy,
                struct zcl_contrib_budget_limits *out);
int apc_default_state(char *buf, size_t cap);
int apc_default_config(char *buf, size_t cap);
int apc_default_board(char *buf, size_t cap, const char *state_dir);
int apc_env_pubkey(const char **out);

#endif
