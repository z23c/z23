/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#ifndef ZCL_RPC_HTTPSERVER_H
#define ZCL_RPC_HTTPSERVER_H

#include "rpc/server.h"
#include "json/json.h"
#include "platform/socket_compat.h"
#include <stdbool.h>
#include <stdint.h>

#define RPC_HTTP_MAX_RESP_BYTES ((size_t)128 * 1024 * 1024)

enum rpc_rest_principal {
    RPC_REST_PRINCIPAL_PUBLIC = 0,
    RPC_REST_PRINCIPAL_PEERCRED,
    RPC_REST_PRINCIPAL_LEGACY_COOKIE,
    RPC_REST_PRINCIPAL_ZCAP,
};

#define RPC_REST_CAP_PUBLIC_READ   (1ULL << 0)
#define RPC_REST_CAP_OPERATOR_READ (1ULL << 1)
#define RPC_REST_CAP_COMMONS_WRITE (1ULL << 2)
#define RPC_REST_CAP_TX_INTENT     (1ULL << 3)
/* REST never grants ambient custody signing. */
#define RPC_REST_ZCAP_CAPS (RPC_REST_CAP_PUBLIC_READ | RPC_REST_CAP_OPERATOR_READ | RPC_REST_CAP_COMMONS_WRITE)
#define RPC_HTTP_CAP_TOKEN_SIZE 513

struct rpc_http_cap {
    uint64_t caps;
    int64_t expires_at;
    char agent_id[32];
    char path_prefix[128];
};

enum rpc_http_cap_field {
    RPC_HTTP_CAP_MASK = 1, RPC_HTTP_CAP_EXP = 2,
    RPC_HTTP_CAP_AGENT = 4, RPC_HTTP_CAP_PATH = 8,
};

bool rpc_http_cap_mint(const struct rpc_http_cap *cap, char out[RPC_HTTP_CAP_TOKEN_SIZE]);
bool rpc_http_cap_attenuate(const char *token, const struct rpc_http_cap *limits,
                           unsigned fields, char out[RPC_HTTP_CAP_TOKEN_SIZE]);
bool rpc_http_cap_verify(const char *token, int64_t now, struct rpc_http_cap *cap);
bool rpc_http_cap_path_matches(const char *prefix, const char *path);

bool rpc_http_unix_socket_path(char *out, size_t cap);

/* Request strings are borrowed for the duration of the callback. */
struct rpc_http_rest_request {
    const char *method;
    const char *path;
    const char *query;
    const char *content_type;
    const char *x_z23_title;
    const char *x_z23_card;
    const char *body;
    size_t body_len;
    const struct rpc_table *rpc_table;
    const char *datadir;
    enum rpc_rest_principal principal;
    char agent_id[32];
    char path_prefix[128];
    const char *bearer_token; /* Borrowed, only on the attenuation route. */
    uint64_t caps;
    uint32_t peer_uid;
    uint32_t peer_pid;
    bool via_unix_socket;
    const char *unix_socket_path;
    int64_t last_event_id;
    int64_t capability_expires_at;
    const char *if_none_match; /* Borrowed. Empty when the header is absent. */
};

#define RPC_HTTP_REST_EVENTS "/api/v1/events"

struct rpc_http_rest_stream {
    void *ctx;
    bool (*alive)(void *ctx);
    bool (*write)(void *ctx, const char *data, size_t size);
};

typedef void (*rpc_http_rest_stream_fn)(const struct rpc_http_rest_request *req,
                                       const struct rpc_http_rest_stream *stream);

struct rpc_http_rest_response {
    int status_code;
    const char *status_text;
    const char *content_type; /* NULL selects JSON with UTF-8. */
    char *body;               /* Ownership transfers to the HTTP worker. */
    size_t body_len;
    rpc_http_rest_stream_fn stream; /* Synchronous SSE callback after admission. */
    char etag[48]; /* Quoted strong tag. Empty omits the ETag header. */
    /* Optional header lines, each ending in CRLF. NULL omits them.
     * Callers pass static text only; the transport copies it into the
     * response bytes and does not take ownership. */
    const char *extra_headers;
};

typedef bool (*rpc_http_rest_handler_fn)(
    const struct rpc_http_rest_request *req,
    struct rpc_http_rest_response *resp, void *user_ctx);

/* Register before start; clear after stop. The callback and its context
 * must remain valid until the request workers have joined. */
void rpc_http_set_rest_handler(rpc_http_rest_handler_fn handler, void *user_ctx);

bool rpc_http_start(const struct rpc_table *table, uint16_t port,
                     const char *rpc_user, const char *rpc_password,
                     const char *datadir);
/* The boot owner serializes local start, deferred start and stop. */
bool rpc_http_start_local(const struct rpc_table *table, uint16_t port,
                         const char *rpc_user, const char *rpc_password,
                         const char *datadir);
void rpc_http_start_deferred(uint16_t port);
void rpc_http_stop(void);
bool rpc_http_is_running(void);

bool rpc_http_tls_active(void);

/* Forbids the optional TLS listener that ZCL_RPC_TLS_CERT and ZCL_RPC_TLS_KEY
 * request. Call before rpc_http_start; the setting holds until changed. */
void rpc_http_forbid_tls(bool forbid);

/* Disables cookie generation and rotation. Basic auth requires explicit
 * credentials in this mode. Call before rpc_http_start; holds until changed. */
void rpc_http_forbid_cookie(bool forbid);

/* Sets the literal IPv4 or IPv6 address the optional TLS listener binds, from
 * -bind. NULL or empty keeps every IPv4 interface. Returns false, changing
 * nothing, when the text is not a literal address. Call before rpc_http_start;
 * the setting holds until changed. The plain-text listener stays on 127.0.0.1. */
bool rpc_http_set_tls_bind(const char *address);

/* Numeric address and port the TLS listener is bound to; false while it is
 * not listening. */
bool rpc_http_tls_listener_name(char *text, size_t text_size, uint16_t *port);

/* Cookie rotation — call manually for testing; background thread calls
 * automatically every ZCL_RPC_COOKIE_ROTATE_SEC seconds (default 24h). */
void rpc_http_cookie_rotate(void);
int  rpc_http_cookie_rotate_sec(void);

/* test surface: hook run at the start of every cookie-file write, before any
 * file IO. A test blocks inside it to model a stalled disk. NULL clears it. */
void rpc_http_cookie_write_test_hook(void (*hook)(void));

/* test surface: builds the standard JSON-RPC response envelope
 * used by the HTTP server. Safe to call on stack-dirtied / uninitialized
 * `response` storage. Production code also routes through this helper. */
bool rpc_http_test_build_response_envelope(bool rpc_ok,
                                           const char *method,
                                           struct json_value *rpc_result,
                                           const struct json_value *id,
                                           struct json_value *response);

/* test surface: two-pass serialization of an RPC response. Sizes the
 * body with a zero-length json_write probe, rejects anything past the
 * internal cap, then allocates exactly len+1 and writes the body — so
 * the length sent to write() can never exceed the allocation (the heap
 * OOB-read fix). Production code routes through this same helper.
 *
 * On true: *out_buf owns a heap buffer the caller must free() and
 * *out_len is the exact body length. On false (OOM / over cap):
 * *out_buf == NULL and *out_len == 0. */
bool rpc_http_test_serialize_response(const struct json_value *response,
                                      char **out_buf, size_t *out_len);

/* Retire response copies after the synchronous send completes. Sensitive RPC
 * methods cleanse their result tree, envelope copy and serialized buffer;
 * ordinary methods leave the caller-owned values untouched. */
void rpc_http_retire_response_copies(const char *method,
                                     struct json_value *rpc_result,
                                     struct json_value *response,
                                     char *serialized, size_t serialized_size);

/* Accept-queue admission accounting. The HTTP front door refuses new
 * clients when the admission queue is full, so these are the numbers
 * that say WHY a node is answering "RPC server busy" — how deep the
 * queue got, how many entries the queue had to surrender because their
 * peer hung up or because they waited past the residency deadline, and
 * how many clients were refused while every slot held a live, in-budget
 * request. */
struct rpc_http_queue_stats {
    size_t   capacity;
    size_t   depth;
    size_t   peak_depth;
    uint64_t admitted;
    uint64_t reclaimed_hangup;
    uint64_t reclaimed_stale;
    uint64_t rejected_busy;
};

/* test surface: drive the real admission path — enqueue_client() and
 * the queue's reclaim rule — on plain fds, so the single-owner
 * invariant is proved against production code rather than a copy.
 *
 * rpc_http_test_queue_admit()  — admit fd; false means genuinely full.
 * rpc_http_test_queue_take()   — pop the head, or -1 when empty. Never
 *                                blocks (dequeue_client() would wait).
 * rpc_http_test_queue_reset()  — close every queued fd, zero the
 *                                counters, and set the residency
 *                                deadline (ms; <0 restores the default,
 *                                0 disables age-based reclaim).
 * Not for production use — the server owns this queue while running. */
bool rpc_http_test_queue_admit(platform_socket_t fd);
platform_socket_t rpc_http_test_queue_take(void);
void rpc_http_test_queue_reset(int wait_ms);
void rpc_http_test_queue_stats(struct rpc_http_queue_stats *out);

/* test surface: whether (method, params_json) is on the fast-lane allowlist. */
bool rpc_http_test_fastlane_allows(const char *method, const char *params_json);

/* test surface: whether the peeked bytes of one raw request are fast-lane
 * classifiable (complete, single Content-Length, allowlisted body). */
bool rpc_http_test_fastlane_peek_matches(const char *raw);

/* test surface: run the rpc_http_start phase timer over an injected clock.
 * phases[i] ends at ends_ms[i]; the first phase starts at start_ms. Phases of
 * 500 ms or more are logged as slow (count in *slow_phases); *sum_ms is the
 * sum of the phase times and breakdown receives "name=ms ..." for every
 * phase. Returns true when the whole start (last end - start_ms) reached
 * 500 ms and the total line was logged. */
bool rpc_http_test_start_timing(const char *const *phases, const int64_t *ends_ms,
                                size_t count, int64_t start_ms,
                                size_t *slow_phases, int64_t *sum_ms,
                                char *breakdown, size_t breakdown_size);

#endif
