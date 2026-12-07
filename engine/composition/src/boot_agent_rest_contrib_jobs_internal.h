/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Cached jobs.jsonl snapshot shared by the jobs REST route. */
#ifndef ZCL_BOOT_AGENT_REST_CONTRIB_JOBS_INTERNAL_H
#define ZCL_BOOT_AGENT_REST_CONTRIB_JOBS_INTERNAL_H

#include "command/native_contrib_schema.h"

#include <stdbool.h>
#include <stddef.h>

struct rpc_http_rest_request;

bool boot_agent_rest_contrib_jobs_path(const struct rpc_http_rest_request *req,
                                      char *dst, size_t cap);
/* *out is a fresh copy the caller frees. A missing file yields true,
 * *out NULL and *count 0. The copy is deduped and sorted. */
bool boot_agent_rest_contrib_jobs_snapshot(const char *path,
                                          struct zcl_contrib_job **out,
                                          size_t *count);

#endif
