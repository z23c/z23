/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: shared contract between the ops.api command leaf
 * (tools/command/native_api_command.c, the policy: input validation, auth
 * choice, reply emission) and its wire transport
 * (tools/command/native_api_transport.c, the mechanics: dial, request
 * build, bounded exchange, HTTP parse). */
#ifndef ZCL_TOOLS_NATIVE_API_TRANSPORT_H
#define ZCL_TOOLS_NATIVE_API_TRANSPORT_H

#include "kernel/command_registry.h"
#include <stdbool.h>
#include <stddef.h>

#define ZA_METHOD_MAX 8
#define ZA_PATH_MAX 1024
#define ZA_BODY_MAX (64u * 1024u)
#define ZA_KEY_MAX 128

/* One normalized call: method GET or POST (uppercase), the effective
 * /api/v1-prefixed path, the serialized POST body (reply scratch, NULL
 * when absent), the optional idempotency token, and the target. */
struct za_call {
    char method[ZA_METHOD_MAX];
    char path[ZA_PATH_MAX];
    char *body;
    size_t body_len;
    const char *idem;
    const char *datadir;
    int port;
};

/* One parsed HTTP answer; raw is reply scratch owned by the caller's
 * reply frame, and body points into it after the header block. */
struct za_http {
    int status;
    char *raw;
    size_t raw_len;
    const char *body;
    size_t body_len;
};

/* AF_UNIX <datadir>/api.sock roundtrip (POSIX only; no Windows build).
 * *dialed reports whether the socket connected: a dial failure (return
 * false, *dialed false) falls back to TCP in the caller, while a failure
 * after a successful connect has already failed the reply. */
bool za_unix_roundtrip(const struct za_call *c, struct za_http *h,
                       struct zcl_command_reply *reply, bool *dialed);

/* Loopback TCP 127.0.0.1:<port> roundtrip with the literal
 * Host: 127.0.0.1:<port> header. auth is the caller's Authorization
 * header line or NULL (the cookie-free first attempt). The one 401 retry
 * with Basic auth is the caller's policy, not this transport's. */
bool za_tcp_roundtrip(const struct za_call *c, const char *auth,
                      struct za_http *h, struct zcl_command_reply *reply);

#endif /* ZCL_TOOLS_NATIVE_API_TRANSPORT_H */
