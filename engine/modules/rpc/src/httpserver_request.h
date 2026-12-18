/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Private request-dispatch boundary for the RPC HTTP server. */
#ifndef ZCL_RPC_HTTPSERVER_REQUEST_H
#define ZCL_RPC_HTTPSERVER_REQUEST_H

#include "httpserver_transport.h"
#include "rpc/http_middleware.h"
#include "rpc/rpc_timeout.h"
#include "rpc/httpserver.h"
#include <stdbool.h>

#define HTTP_MAX_BODY_BYTES (10u * 1024u * 1024u)
#define HTTP_MAX_REQUEST_HEADERS 512
/* General request workers. Eight keeps five workers free even when the
 * three pinned SSE streams (MAX_SSE_STREAMS in httpserver_rest.c) are
 * all open, and the reserved fast-lane worker answers the lock-free
 * status reads on top, so parked wallet/node.db calls cannot starve
 * GET /api/v1/status, GET /api/v1/health or getblockchaininfo (the
 * 2026-12-07 Windows "No Connection" wedge). */
#define RPC_HTTP_WORKERS 8

enum rpc_http_content_length_status {
    RPC_HTTP_LENGTH_VALID,
    RPC_HTTP_LENGTH_INVALID,
    RPC_HTTP_LENGTH_TOO_LARGE
};

/* NUL-terminated field value; output is set only for VALID. */
enum rpc_http_content_length_status rpc_http_parse_content_length(
    const char *value, size_t *length);
bool rpc_http_field_line_valid(const char *line);

struct rpc_http_request_context {
    const struct rpc_table *table;
    const char *datadir;
    rpc_http_rest_handler_fn rest_handler;
    void *rest_ctx;
    struct rpc_http_middleware *middleware;
    struct rpc_timeout_mgr *timeout;
    bool metrics_http_enable;
    bool started_local;
    bool rest_auth_configured;
    bool fast_lane; /* serve only fastlane-allowlisted calls */
};

struct trace_span;

void rpc_http_cap_start(void);
void rpc_http_cap_stop(void);
int rpc_http_idempotency_begin(const struct rpc_http_rest_request *req, const char *key,
                               struct rpc_http_rest_response *resp, size_t *slot);
void rpc_http_idempotency_finish(size_t slot, const struct rpc_http_rest_response *resp);
void rpc_http_idempotency_clear(void);

void rpc_http_rest_dispatch(
    struct rpc_conn *conn, const struct rpc_http_request_context *context,
    struct rpc_http_peer_key peer, const char *method, char *path,
    const char *version,
    int *tmo_slot, struct trace_span *span);

void rpc_http_request_handle(
    struct rpc_conn conn,
    const struct rpc_http_request_context *context);

#endif
