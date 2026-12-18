/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Read-only open volunteer jobs for Agent REST. */
#ifndef ZCL_CONFIG_BOOT_AGENT_REST_CONTRIB_JOBS_H
#define ZCL_CONFIG_BOOT_AGENT_REST_CONTRIB_JOBS_H

#include <stdbool.h>

struct rpc_http_rest_request;
struct rpc_http_rest_response;

bool boot_agent_rest_contrib_jobs(const struct rpc_http_rest_request *req,
                                  struct rpc_http_rest_response *resp);

#endif
