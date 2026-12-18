/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Agent REST entry point and shared route helpers. */
#ifndef ZCL_CONFIG_BOOT_AGENT_REST_H
#define ZCL_CONFIG_BOOT_AGENT_REST_H

#include "rpc/httpserver.h"

#define BOOT_AGENT_REST_WALLET_SNAPSHOT "/api/v1/wallet/snapshot"

bool boot_agent_rest_handle(const struct rpc_http_rest_request *req,
                            struct rpc_http_rest_response *resp, void *user_ctx);
bool boot_agent_rest_ux(const struct rpc_http_rest_request *req,
                        struct rpc_http_rest_response *resp);
bool boot_agent_rest_observe(const struct rpc_http_rest_request *req,
                             struct rpc_http_rest_response *resp);
bool boot_agent_rest_blocks(const struct rpc_http_rest_request *req,
                            struct rpc_http_rest_response *resp);
bool boot_agent_rest_contrib_stats(const struct rpc_http_rest_request *req,
                                   struct rpc_http_rest_response *resp);
bool boot_agent_rest_contrib_badge(const struct rpc_http_rest_request *req,
                                   struct rpc_http_rest_response *resp);
bool boot_agent_rest_contrib_missions(const struct rpc_http_rest_request *req,
                                      struct rpc_http_rest_response *resp);
bool boot_agent_rest_wallet(const struct rpc_http_rest_request *req,
                            struct rpc_http_rest_response *resp);
bool boot_agent_rest_events(const struct rpc_http_rest_request *req,
                            struct rpc_http_rest_response *resp);
bool boot_agent_rest_snapshot(const struct rpc_http_rest_request *req,
                             bool include_wallet, struct json_value *out);
/* Warmup, when supplied, is a mutable phase buffer of at least 256 bytes. */
bool boot_agent_rest_snapshot_status(struct json_value *out, char *warmup,
                                     bool serving, bool ibd, const struct json_value *chain);
bool boot_agent_rest_snapshot_rpc(const struct rpc_http_rest_request *req,
                                 const char *method, struct json_value *out,
                                 enum json_type type);
bool boot_agent_rest_access(const struct rpc_http_rest_request *req,
                            struct json_value *out);
bool boot_agent_rest_auth_required(struct rpc_http_rest_response *resp);
bool boot_agent_rest_require_denied(const struct rpc_http_rest_request *req,
    struct rpc_http_rest_response *resp, const char *cap);
bool boot_agent_rest_auth_route(const struct rpc_http_rest_request *req,
                                struct rpc_http_rest_response *resp);
bool boot_agent_rest_board(const struct rpc_http_rest_request *req,
                           struct rpc_http_rest_response *resp);
bool boot_agent_rest_contrib(const struct rpc_http_rest_request *req,
                             struct rpc_http_rest_response *resp);
bool boot_agent_rest_error(struct rpc_http_rest_response *resp, int status,
                           const char *code, const char *message);
bool boot_agent_rest_json(struct rpc_http_rest_response *resp, int status,
                          const struct json_value *value);
/* Callers initialize and dispose of output JSON values. */
bool boot_agent_rest_body(const struct rpc_http_rest_request *req,
                          struct json_value *out);
bool boot_agent_rest_query(const char *query, struct json_value *out);
bool boot_agent_rest_run(const struct rpc_http_rest_request *req,
                         struct rpc_http_rest_response *resp, const char *path,
                         const struct json_value *input);

#endif
