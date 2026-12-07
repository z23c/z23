/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: shared contract between the ops.api command leaf
 * (tools/command/native_api_command.c, the policy: input validation, auth
 * choice, GET/POST reply emission), its wire transport
 * (tools/command/native_api_transport.c, the mechanics: dial, request
 * build, bounded exchange, HTTP parse) and the STREAM/SSE consumer
 * (tools/command/native_api_sse.c: the Server-Sent Events half of the
 * same cookie-free surface). */
#ifndef ZCL_TOOLS_NATIVE_API_TRANSPORT_H
#define ZCL_TOOLS_NATIVE_API_TRANSPORT_H

#include "kernel/command_registry.h"
#include "platform/socket_compat.h"
#include <stdbool.h>
#include <stddef.h>

#define ZA_METHOD_MAX 8
#define ZA_PATH_MAX 1024
#define ZA_BODY_MAX (64u * 1024u)
#define ZA_KEY_MAX 128
#define ZA_LAST_ID_MAX 64
#define ZA_EVENT_MAX 32
#define ZA_WIRE_MAX (2u * 1024u * 1024u)
#define ZA_IO_MS 10000
#define ZA_EMIT_MAX 64000u

/* One normalized call: method GET, POST or STREAM (uppercase), the
 * effective /api/v1-prefixed path, the serialized POST body (reply
 * scratch, NULL when absent), the optional idempotency token, the
 * target, the STREAM-only resume token (empty when absent), the
 * event budget (0 when unset; the STREAM half applies its default), and
 * the optional SSE type filter (empty when unset). */
struct za_call {
    char method[ZA_METHOD_MAX];
    char path[ZA_PATH_MAX];
    char *body;
    size_t body_len;
    const char *idem;
    const char *datadir;
    int port;
    char last_event_id[ZA_LAST_ID_MAX + 1];
    char event_filter[ZA_EVENT_MAX + 1];
    int max_events;
};

/* One parsed HTTP answer; raw is reply scratch owned by the caller's
 * reply frame, and body points into it after the header block. */
struct za_http {
    int status;
    char *raw;
    size_t raw_len;
    const char *body;
    size_t body_len;
    size_t sse_filtered; /* STREAM events dropped by event_filter; else 0 */
};

/* Dial <datadir>/api.sock (AF_UNIX, POSIX only; on Windows the
 * declaration stays but no definition exists, so nothing may call it).
 * Returns PLATFORM_SOCKET_INVALID when the socket does not connect. */
platform_socket_t za_dial_unix(const char *datadir);

/* Dial loopback TCP 127.0.0.1:<port>, nonblocking connect resolved with
 * the same 2s bound. Returns PLATFORM_SOCKET_INVALID on refusal. */
platform_socket_t za_dial_tcp(int port);

/* Strict status-line and header-block parse over the bounded wire bytes
 * in h->raw[0..h->raw_len); on success sets status, body and body_len. */
bool za_parse_http(struct za_http *h);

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

/* The STREAM (Server-Sent Events) half. Input validation is
 * tools/command/native_api_sse_input.c; the reader is native_api_sse.c.
 * max_events (1..100, default 3), last_event_id (1..64 printable ASCII
 * bytes) and event (1..32 bytes of [a-zA-Z0-9._-]) are valid with STREAM
 * only. event keeps that SSE type on the client (a frame with no event
 * field is message) and does not count skipped frames toward max_events.
 * When event is set and the path does not already name max_events=, the
 * request omits that query parameter. Every refusal fails the reply
 * before any socket is opened. */
bool za_sse_input_set(const struct json_value *in,
                      struct zcl_command_reply *reply, struct za_call *c);

/* One STREAM roundtrip: the unix socket first (cookie-free, POSIX only),
 * loopback TCP with the caller's auth line as the fallback. events is
 * the caller's JSON array, filled with the parsed event objects as they
 * complete; reading stops at max_events matching events or a clean close.
 * The reply is failed on any transport, wire or parser error. */
bool za_sse_roundtrip(const struct za_call *c, const char *auth,
                      struct za_http *h, struct json_value *events,
                      bool *unix_wire, struct zcl_command_reply *reply);

/* The zcl.ops_api.v1 STREAM success reply: body is the parsed events
 * array, budget-checked like the GET/POST emission. */
void za_sse_emit(struct zcl_command_reply *reply, const struct za_call *c,
                 const struct za_http *h, struct json_value *events,
                 bool unix_wire);

#endif /* ZCL_TOOLS_NATIVE_API_TRANSPORT_H */
