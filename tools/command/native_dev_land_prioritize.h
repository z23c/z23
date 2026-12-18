/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: audited operator reprioritization of queued dev.land rows under
 *          queue.lock (tools/command/native_dev_land_prioritize.c). */
#ifndef ZCL_COMMAND_NATIVE_DEV_LAND_PRIORITIZE_H
#define ZCL_COMMAND_NATIVE_DEV_LAND_PRIORITIZE_H

#include <stdbool.h>

struct dl_dirs;
struct zcl_command_reply;
struct zcl_command_request;

bool dl_prioritize_in(const struct zcl_command_request *req,
                      long long seq, long long *priority_out);
void dl_prioritize_row(const struct dl_dirs *d, long long seq,
                       long long priority, struct zcl_command_reply *reply);

#endif
