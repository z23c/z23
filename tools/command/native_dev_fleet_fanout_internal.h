/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Shared internal types between dev.fleet.fanout command frontend,
 *          pool discovery/JSON parser, and dev.fleet.job execution driver. */

#ifndef ZCL_TOOLS_COMMAND_NATIVE_DEV_FLEET_FANOUT_INTERNAL_H
#define ZCL_TOOLS_COMMAND_NATIVE_DEV_FLEET_FANOUT_INTERNAL_H

#include "dev/fleet_fanout_plan.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct fleet_fanout_route {
    char host_alias[65];
    char peer_binary[512];
};

struct fleet_fanout_exec_opts {
    char kind[16];
    char cwd[1024];
    char expected_head[65];
    char peer_binary[512];
    char transport[16];
};

struct fleet_fanout_slice_result {
    size_t task_index;
    size_t machine_index;
    bool ok;
    int exit_code;
    int64_t wall_ms;
    char job_id[65];
    char state[32];
    char error_code[64];
    char error_message[192];
};

struct fleet_fanout_exec_report {
    struct fleet_fanout_slice_result slices[FLEET_FANOUT_MAX_TASKS];
    size_t slice_count;
    int64_t actual_makespan_ms;
    bool all_ok;
    size_t first_failed_idx;
};

bool zcl_fleet_fanout_clean_token(const char *s, size_t max_len);
bool zcl_fleet_fanout_normalize_os(const char *s, char *out, size_t cap);
bool zcl_fleet_fanout_normalize_toolchain(const char *s, char out[65]);
const char *zcl_fleet_fanout_opt_str(const struct json_value *obj,
                                     const char *key, bool *ok);
bool zcl_fleet_fanout_opt_bool(const struct json_value *obj, const char *key,
                               bool def, bool *ok);
int64_t zcl_fleet_fanout_opt_int(const struct json_value *obj, const char *key,
                                 int64_t def, bool *ok);

bool zcl_fleet_fanout_parse_machines_json(const struct json_value *val,
                                          struct fleet_fanout_machine *machines,
                                          struct fleet_fanout_route *routes,
                                          size_t *count_out);

void zcl_fleet_fanout_discover_live_pool(struct fleet_fanout_machine *machines,
                                         struct fleet_fanout_route *routes,
                                         size_t *count_out);

#ifdef ZCL_TESTING
bool zcl_fleet_fanout_test_live_machine(const struct json_value *row,
                                        struct fleet_fanout_machine *m);
#endif

size_t zcl_fleet_fanout_format_summary(const struct fleet_fanout_machine *machines,
                                       const struct fleet_fanout_plan *plan,
                                       const char *kind, bool dry_run,
                                       char *out, size_t cap);

void zcl_fleet_fanout_load_weights(struct zcl_command_reply *reply,
                                   const char *root,
                                   struct fleet_fanout_task *tasks,
                                   size_t task_count);

bool zcl_fleet_fanout_execute(const struct zcl_command_request *request,
                              const struct fleet_fanout_machine *machines,
                              const struct fleet_fanout_route *routes,
                              const struct fleet_fanout_task *tasks,
                              const struct fleet_fanout_plan *plan,
                              const struct fleet_fanout_exec_opts *opts,
                              struct fleet_fanout_exec_report *report);

#endif /* ZCL_TOOLS_COMMAND_NATIVE_DEV_FLEET_FANOUT_INTERNAL_H */
