/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Ledger snapshot shared by the contributor REST routes. */
#ifndef ZCL_BOOT_AGENT_REST_CONTRIB_STATS_INTERNAL_H
#define ZCL_BOOT_AGENT_REST_CONTRIB_STATS_INTERNAL_H

#include "command/native_contrib_stats.h"

#include <stdbool.h>
#include <stddef.h>

struct rpc_http_rest_request;

bool boot_agent_rest_contrib_stats_path(const struct rpc_http_rest_request *req,
                                        char *dst, size_t cap);
bool boot_agent_rest_contrib_stats_snapshot(const char *path,
                                            struct zcl_contrib_stats_ledger *out);
bool boot_agent_rest_contrib_stats_load(const struct rpc_http_rest_request *req,
                                        struct zcl_contrib_stats_ledger *out);

#endif
