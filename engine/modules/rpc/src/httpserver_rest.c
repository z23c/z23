/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Authenticated loopback REST framing and dispatch. */

#include "httpserver_request.h"
#include "httpserver_auth.h"
#include "httpserver_fastlane.h"
#include "platform/time_compat.h"
#include "support/cleanse.h"
#include "util/safe_alloc.h"
#include "util/trace.h"

#include <stdio.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define REST_JSON "application/json; charset=utf-8"
/* Pinned at three concurrent SSE streams, the exact cap
 * test_agent_rest_v1.c's stream-capacity case exercises, independently
 * of the worker count. RPC_HTTP_WORKERS is 8, so with every stream
 * open five general workers stay free, plus the reserved fast-lane
 * worker: status reads never queue behind streams. */
#define MAX_SSE_STREAMS 3

static _Atomic int rest_sse_streams;

enum rest_header_flag {
    REST_AUTH = 1u << 0,
    REST_HOST = 1u << 4,
    REST_ORIGIN = 1u << 5,
    REST_FETCH_SITE = 1u << 6,
};

#define REST_OPERATOR_CAPS (RPC_REST_CAP_PUBLIC_READ | RPC_REST_CAP_OPERATOR_READ | \
                            RPC_REST_CAP_COMMONS_WRITE | RPC_REST_CAP_TX_INTENT)

struct rest_headers {
    size_t length;
    bool seen_length;
    unsigned seen_fields;
    char auth[4096];
    bool accept_key;
    bool seen_key;
    bool invalid_key;
    char key[129];
    char type[256];
    char title[4096];
    char card[4096];
    char host[4096];
    char origin[4096];
    char fetch_site[4096];
    char inm[128];
    int64_t last_event_id;
};

static int64_t rest_event_id(const char *s)
{
    if (!*s || s[strspn(s, "0123456789")])
        return 0;
    errno = 0;
    long long id = strtoll(s, NULL, 10);
    return errno == ERANGE || id > INT64_MAX ? 0 : (int64_t)id;
}

static void rest_refuse(struct rpc_conn *conn, int status, const char *reason,
                        const char *code, const char *message)
{
    char body[768];
    int n = snprintf(body, sizeof(body),
        "{\"ok\":false,\"error\":{\"code\":\"%s\",\"message\":\"%s\"%s}}",
        code, message, status == 401
            ? ",\"hint\":\"Use curl --unix-socket <datadir>/api.sock http://localhost/api/v1/... for zero-cookie local access\""
            : "");
    if (n > 0 && (size_t)n < sizeof(body))
        rpc_conn_send_response_with_type(conn, status, reason, REST_JSON,
                                        body, (size_t)n);
}

/* Field values borrow the line only until the next read. */
static bool rest_key_store(struct rest_headers *headers, const char *value, size_t len)
{
    if (!headers->accept_key)
        return true;
    if (headers->seen_key)
        return false;
    headers->seen_key = true;
    headers->invalid_key = !len || len >= sizeof(headers->key);
    for (size_t i = 0; i < len; ++i) {
        unsigned char byte = (unsigned char)value[i];
        if (byte < 0x21 || byte > 0x7e)
            headers->invalid_key = true;
    }
    if (!headers->invalid_key)
        memcpy(headers->key, value, len + 1);
    return true;
}

static bool rest_fields_store(struct rest_headers *headers, const char *name,
                              const char *value, size_t len)
{
    const struct { const char *name; char *dest; size_t capacity; } fields[] = {
        {"Authorization", headers->auth, sizeof(headers->auth)},
        {"Content-Type", headers->type, sizeof(headers->type)},
        {"X-Z23-Title", headers->title, sizeof(headers->title)},
        {"X-Z23-Card", headers->card, sizeof(headers->card)},
        {"Host", headers->host, sizeof(headers->host)},
        {"Origin", headers->origin, sizeof(headers->origin)},
        {"Sec-Fetch-Site", headers->fetch_site, sizeof(headers->fetch_site)},
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        if (strcasecmp(name, fields[i].name) != 0)
            continue;
        unsigned flag = 1u << i;
        if (len >= fields[i].capacity || (headers->seen_fields & flag))
            return false;
        headers->seen_fields |= flag;
        memcpy(fields[i].dest, value, len + 1);
        break;
    }
    return true;
}

static bool rest_store_inm(struct rest_headers *headers, const char *value, size_t len)
{
    if (len >= sizeof headers->inm)
        return false;
    memcpy(headers->inm, value, len + 1);
    return true;
}

static bool rest_header_store(struct rest_headers *headers, char *line)
{
    if (!rpc_http_field_line_valid(line))
        return false;
    char *value = strchr(line, ':');
    *value++ = '\0';
    value += strspn(value, " \t");
    size_t len = strlen(value);
    while (len && (value[len - 1] == ' ' || value[len - 1] == '\t'))
        value[--len] = '\0';

    if (strcasecmp(line, "Content-Length") == 0) {
        if (headers->seen_length)
            return false;
        headers->seen_length = true;
        return rpc_http_parse_content_length(value, &headers->length) ==
               RPC_HTTP_LENGTH_VALID;
    }
    if (strcasecmp(line, "Transfer-Encoding") == 0)
        return false;
    if (strcasecmp(line, "Idempotency-Key") == 0)
        return rest_key_store(headers, value, len);
    if (strcasecmp(line, "Last-Event-ID") == 0) {
        headers->last_event_id = rest_event_id(value);
        return true;
    }
    if (strcasecmp(line, "If-None-Match") == 0)
        return rest_store_inm(headers, value, len);
    return rest_fields_store(headers, line, value, len);
}

static bool rest_read_headers(struct rpc_conn *conn, struct rest_headers *headers)
{
    char line[4096];
    bool valid = true;
    for (size_t count = 0; count <= HTTP_MAX_REQUEST_HEADERS; count++) {
        if (!read_line(conn, line, sizeof(line)))
            break;
        if (!line[0]) {
            memory_cleanse(line, sizeof(line));
            return valid;
        }
        if (headers && !rest_header_store(headers, line))
            valid = false;
    }
    memory_cleanse(line, sizeof(line));
    return false;
}

static bool rest_authenticate(struct rpc_conn *conn,
                              const struct rpc_http_request_context *context,
                              struct rpc_http_peer_key peer,
                              struct rest_headers *headers)
{
    bool ok = context->rest_auth_configured && headers->auth[0] &&
              rpc_http_auth_check(headers->auth);
    if (!ok) {
        if (context->middleware)
            rpc_http_middleware_record_auth_fail(context->middleware, peer);
        rest_refuse(conn, 401, "Unauthorized", "UNAUTHORIZED",
                    "HTTP Basic auth with .cookie or rpcuser:rpcpassword required");
        return false;
    }
    if (context->middleware)
        rpc_http_middleware_record_success(context->middleware, peer);
    return true;
}

static bool rest_literal_host(const char *host)
{
    const char *suffix;
    if (strncmp(host, "127.0.0.1", 9) == 0)
        suffix = host + 9;
    else if (strncmp(host, "[::1]", 5) == 0)
        suffix = host + 5;
    else
        return false;
    if (!*suffix)
        return true;
    return suffix[0] == ':' && suffix[1] &&
           suffix[1 + strspn(suffix + 1, "0123456789")] == '\0';
}

static bool rest_tcp_guard(struct rpc_conn *conn, const struct rest_headers *headers,
                           const char *version)
{
    (void)version;
    bool host_ok = (headers->seen_fields & REST_HOST) != 0 &&
                   rest_literal_host(headers->host);
    if (!host_ok) {
        rest_refuse(conn, 421, "Misdirected Request", "DNS_REBINDING_BLOCKED",
                    "Host header must be literal 127.0.0.1 or [::1]");
        return false;
    }
    if ((headers->seen_fields & REST_ORIGIN) ||
        ((headers->seen_fields & REST_FETCH_SITE) &&
         strcasecmp(headers->fetch_site, "none") != 0)) {
        rest_refuse(conn, 403, "Forbidden", "CROSS_SITE_BLOCKED",
                    "Browser cross-site requests to local Agent REST API are blocked");
        return false;
    }
    return true;
}

static bool rest_blocks_route(const char *path)
{
    static const char prefix[] = "/api/v1/blocks/";
    size_t len = sizeof(prefix) - 1;
    return path && strncmp(path, prefix, len) == 0 && !strchr(path + len, '/');
}

static bool rest_public_read(const char *path)
{
    static const char *const exact[] = {
        "/api/v1", "/api/v1/", "/api/v1/openapi.json", "/api/v1/status",
        "/api/v1/health", "/api/v1/mempool", "/api/v1/peers",
        "/api/v1/commands", "/api/v1/board/posts", "/api/v1/board/status",
        "/api/v1/work", "/api/v1/wiki", "/api/v1/contrib/badge.svg",
        "/api/v1/contrib/missions",
        RPC_HTTP_REST_EVENTS,
    };
    static const char *const detail[] = {
        "/api/v1/commands/", "/api/v1/board/posts/", "/api/v1/work/", "/api/v1/wiki/",
    };
    if (rest_blocks_route(path))
        return true;
    for (size_t i = 0; i < sizeof(exact) / sizeof(*exact); i++)
        if (strcmp(path, exact[i]) == 0)
            return true;
    for (size_t i = 0; i < sizeof(detail) / sizeof(*detail); i++) {
        size_t len = strlen(detail[i]);
        if (strncmp(path, detail[i], len) == 0 && path[len] && !strchr(path + len, '/'))
            return true;
    }
    return false;
}

static bool rest_mint_route(const char *path)
{
    return strcmp(path, "/api/v1/auth/mint") == 0;
}

static bool rest_auth_route(const char *path)
{
    return rest_mint_route(path) ||
           strcmp(path, "/api/v1/auth/attenuate") == 0;
}

static bool rest_bearer(struct rpc_conn *conn,
                        const struct rpc_http_request_context *context,
                        struct rpc_http_peer_key peer, const char *token,
                        struct rpc_http_rest_request *req)
{
    struct rpc_http_cap cap;
    if (!rpc_http_cap_verify(token, platform_time_wall_unix(), &cap)) {
        if (context->middleware)
            rpc_http_middleware_record_auth_fail(context->middleware, peer);
        rest_refuse(conn, 401, "Unauthorized", "UNAUTHORIZED",
                    "Use a valid, unexpired zcap1_ Bearer capability");
        return false;
    }
    if (context->middleware)
        rpc_http_middleware_record_success(context->middleware, peer);
    if (!rest_auth_route(req->path) && !rpc_http_cap_path_matches(cap.path_prefix, req->path)) {
        static const char body[] =
            "{\"ok\":false,\"error\":{\"code\":\"CAPABILITY_DENIED\",\""
            "required_cap\":\"path_prefix\",\"hint\":\"Use a capability scoped to this route\"}}";
        rpc_conn_send_response_with_type(conn, 403, "Forbidden", REST_JSON, body, sizeof(body) - 1);
        return false;
    }
    req->principal = RPC_REST_PRINCIPAL_ZCAP;
    req->capability_expires_at = cap.expires_at;
    req->caps = cap.caps;
    memcpy(req->agent_id, cap.agent_id, sizeof(req->agent_id));
    memcpy(req->path_prefix, cap.path_prefix, sizeof(req->path_prefix));
    if (strcmp(req->path, "/api/v1/auth/attenuate") == 0)
        req->bearer_token = token;
    return true;
}

static bool rest_authorize(struct rpc_conn *conn,
                            const struct rpc_http_request_context *context,
                            struct rpc_http_peer_key peer, struct rest_headers *headers,
                            struct rpc_http_rest_request *req)
{
    if (strncasecmp(headers->auth, "Bearer", 6) == 0) {
        const char *token = headers->auth[6] == ' ' ? headers->auth + 7 : "";
        return rest_bearer(conn, context, peer, token, req);
    }
    if (conn->peercred_verified) {
        if (rest_mint_route(req->path) && (headers->seen_fields & REST_AUTH))
            return true;
        req->principal = RPC_REST_PRINCIPAL_PEERCRED;
        req->caps = REST_OPERATOR_CAPS;
        return true;
    }
    if (headers->seen_fields & REST_AUTH) {
        if (!rest_authenticate(conn, context, peer, headers))
            return false;
        req->principal = RPC_REST_PRINCIPAL_LEGACY_COOKIE;
        req->caps = REST_OPERATOR_CAPS;
        return true;
    }
    if (rest_auth_route(req->path))
        return true;
    if (strcmp(req->method, "GET") == 0 && rest_public_read(req->path)) {
        req->caps = RPC_REST_CAP_PUBLIC_READ;
        return true;
    }
    rest_refuse(conn, 401, "Unauthorized", "AUTH_REQUIRED",
                "Write and private routes require local AF_UNIX api.sock or Basic auth");
    return false;
}

static bool rest_admit(struct rpc_conn *conn,
                       const struct rpc_http_request_context *context,
                       struct rpc_http_peer_key peer, const char *method,
                       const char *path, const char *version,
                       struct rest_headers *headers)
{
    if (conn->ssl || (!conn->peercred_verified && !rpc_http_peer_key_is_loopback(peer))) {
        (void)rest_read_headers(conn, NULL);
        rest_refuse(conn, 403, "Forbidden", "LOOPBACK_ONLY",
                    "Agent REST API is loopback-only");
        return false;
    }
    if (context->fast_lane && !rpc_http_fastlane_allows_rest(method, path)) {
        /* The request-level boundary in httpserver_request.c already
         * refuses non-allowlisted REST after warmup; this check keeps
         * the refusal fail-closed in every state (warmup included) and
         * admits only the two lock-free GET status reads. */
        rest_refuse(conn, 503, "Service Unavailable", "RPC_BUSY",
                    "Agent REST API requires a regular RPC worker");
        return false;
    }
    if (!rest_read_headers(conn, headers)) {
        memory_cleanse(headers->auth, sizeof(headers->auth));
        rest_refuse(conn, 413, "Payload Too Large", "INVALID_FRAMING",
                    "Use valid headers and Content-Length of at most 10 MiB");
        return false;
    }
    if (strcmp(method, "GET") != 0 && strcmp(method, "POST") != 0) {
        memory_cleanse(headers->auth, sizeof(headers->auth));
        rest_refuse(conn, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED",
                    "Use GET or POST");
        return false;
    }
    if (headers->invalid_key) {
        rest_refuse(conn, 400, "Bad Request", "INVALID_IDEMPOTENCY_KEY",
                    "Use 1 to 128 visible ASCII characters without whitespace");
        return false;
    }
    return conn->peercred_verified || rest_tcp_guard(conn, headers, version);
}

static void rest_response_fallback(struct rpc_http_rest_response *resp, bool handled)
{
    static char missing[] = "{\"ok\":false,\"error\":{\"code\":\"NOT_FOUND\",\""
        "message\":\"REST route not found\"}}";
    static char failed[] = "{\"ok\":false,\"error\":{\"code\":\"RESPONSE_FAILED\",\""
        "message\":\"Could not construct REST response\"}}";
    resp->status_code = handled ? 500 : 404;
    resp->status_text = handled ? "Internal Server Error" : "Not Found";
    resp->body = handled ? failed : missing;
    resp->body_len = handled ? sizeof(failed) - 1 : sizeof(missing) - 1;
}

static bool rest_stream_alive(void *ctx)
{
    return rpc_http_is_running() && !rpc_conn_peer_gone(ctx);
}

static bool rest_stream_write(void *ctx, const char *data, size_t size)
{
    return rpc_http_is_running() && conn_write_all(ctx, data, size);
}

static bool rest_stream_reserve(void)
{
    int count = atomic_load(&rest_sse_streams);
    while (count < MAX_SSE_STREAMS) {
        if (atomic_compare_exchange_weak(&rest_sse_streams, &count, count + 1))
            return true;
    }
    return false;
}

static void rest_stream_run(struct rpc_conn *conn, struct rpc_timeout_mgr *timeout,
                            int *slot, const struct rpc_http_rest_request *req,
                            rpc_http_rest_stream_fn run)
{
    if (!rest_stream_reserve()) {
        static const char body[] = "{\"error\":\"SSE stream limit reached\",\"code\":\"SSE_LIMIT\"}";
        rpc_conn_send_response_with_type(conn, 503, "Service Unavailable",
                                        REST_JSON, body, sizeof(body) - 1);
        return;
    }
    if (platform_socket_set_nonblocking(conn->fd, true)) {
        rpc_timeout_unregister(timeout, *slot);
        *slot = -1;
        const struct rpc_http_rest_stream stream = {
            .ctx = conn, .alive = rest_stream_alive, .write = rest_stream_write,
        };
        run(req, &stream);
    } else {
        rest_refuse(conn, 500, "Internal Server Error", "STREAM_FAILED",
                    "Could not configure nonblocking stream");
    }
    atomic_fetch_sub(&rest_sse_streams, 1);
}

static bool rest_write_tagged(const struct rpc_conn *conn,
                              const struct rpc_http_rest_response *resp)
{
    char header[1024];
    const char *type = resp->content_type ? resp->content_type : REST_JSON;
    const char *text = resp->status_text ? resp->status_text : "OK";
    const char *extra = resp->extra_headers ? resp->extra_headers : "";
    int n = snprintf(header, sizeof header,
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "ETag: %s\r\n"
        "%s"
        "Connection: close\r\n"
        "\r\n",
        resp->status_code, text, type, resp->body_len, resp->etag, extra);
    if (n < 0 || (size_t)n >= sizeof header)
        return false;
    if (!conn_write_all(conn, header, (size_t)n))
        return false;
    if (resp->body_len > 0 && resp->body)
        return conn_write_all(conn, resp->body, resp->body_len);
    return true;
}

static void rest_send(struct rpc_conn *conn, struct rpc_http_rest_response *resp,
                       bool handled, size_t slot)
{
    char *owned = resp->body;
    size_t owned_len = resp->body_len;
    if (!handled || !resp->body)
        rest_response_fallback(resp, handled);
    if (slot != SIZE_MAX)
        rpc_http_idempotency_finish(slot, resp);
    if (resp->etag[0])
        (void)rest_write_tagged(conn, resp);
    else
        rpc_conn_send_response_with_type(conn, resp->status_code, resp->status_text,
            resp->content_type ? resp->content_type : REST_JSON, resp->body, resp->body_len);
    if (owned) {
        memory_cleanse(owned, owned_len);
        free(owned);
    }
}

static void rest_invoke(struct rpc_conn *conn,
                        const struct rpc_http_request_context *context,
                        const struct rpc_http_rest_request *req, const char *key,
                        int *tmo_slot)
{
    struct rpc_http_rest_response resp = {0};
    size_t slot = SIZE_MAX;
    int replay = *key && !rest_auth_route(req->path)
        ? rpc_http_idempotency_begin(req, key, &resp, &slot) : 0;
    if (replay == 409) {
        rest_refuse(conn, 409, "Conflict", "IDEMPOTENCY_CONFLICT",
                    "This key already identifies a different request");
        return;
    }
    if (replay == 503) {
        rest_refuse(conn, 503, "Service Unavailable", "IDEMPOTENCY_UNAVAILABLE",
                    "The retry cache is full or this request cannot be replayed yet");
        return;
    }
    bool handled = replay == 200 || (context->rest_handler &&
        context->rest_handler(req, &resp, context->rest_ctx));
    if (handled && resp.stream && !resp.body && !*key)
        rest_stream_run(conn, context->timeout, tmo_slot, req, resp.stream);
    else
        rest_send(conn, &resp, handled, slot);
}

static char *rest_read_body(struct rpc_conn *conn, size_t len)
{
    char *body = zcl_malloc(len + 1, "rpc.rest.request");
    if (!body) {
        rest_refuse(conn, 500, "Internal Server Error", "OUT_OF_MEMORY",
                    "Could not allocate REST request body");
        return NULL;
    }
    if (!read_exact(conn, body, len)) {
        memory_cleanse(body, len);
        free(body);
        rest_refuse(conn, 400, "Bad Request", "INCOMPLETE_BODY",
                    "Request body ended before Content-Length");
        return NULL;
    }
    body[len] = '\0';
    return body;
}

static void rest_dispatch_body(struct rpc_conn *conn,
                               const struct rpc_http_request_context *context,
                               struct rpc_http_rest_request *req,
                               const struct rest_headers *headers,
                               int *tmo_slot, struct trace_span *span)
{
    size_t len = strcmp(req->method, "POST") == 0 ? headers->length : 0;
    char *body = len ? rest_read_body(conn, len) : NULL;
    if (len && !body)
        return;
    req->body = body ? body : "";
    req->body_len = len;
    if (*tmo_slot >= 0)
        rpc_timeout_set_method(context->timeout, *tmo_slot, req->path);
    trace_attr_str(span, "method", req->path);
    rest_invoke(conn, context, req, headers->key, tmo_slot);
    if (body) {
        memory_cleanse(body, len);
        free(body);
    }
}

static bool rest_get_only(const char *path)
{
    static const char *const paths[] = {
        RPC_HTTP_REST_EVENTS, "/api/v1/health", "/api/v1/mempool", "/api/v1/peers",
    };
    if (rest_blocks_route(path))
        return true;
    for (size_t i = 0; i < sizeof(paths) / sizeof(*paths); i++)
        if (strcmp(path, paths[i]) == 0)
            return true;
    return false;
}

void rpc_http_rest_dispatch(
    struct rpc_conn *conn, const struct rpc_http_request_context *context,
    struct rpc_http_peer_key peer, const char *method, char *path,
    const char *version, int *tmo_slot, struct trace_span *span)
{
    struct rest_headers headers = {.accept_key = strcmp(method, "POST") == 0};
    bool admitted = rest_admit(conn, context, peer, method, path, version,
                               &headers);
    if (!admitted || strlen(path) == 1023) {
        memory_cleanse(headers.auth, sizeof(headers.auth));
        if (admitted)
            rest_refuse(conn, 414, "URI Too Long", "URI_TOO_LONG",
                        "REST request target exceeds the supported length");
        return;
    }

    char *query = strchr(path, '?');
    if (query)
        *query++ = '\0';
    if (rest_get_only(path) && strcmp(method, "GET") != 0) {
        memory_cleanse(headers.auth, sizeof(headers.auth));
        rest_refuse(conn, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED", "Use GET for this route");
        return;
    }
    char socket_path[RPC_HTTP_UNIX_PATH_CAP];
    (void)rpc_http_unix_socket_path(socket_path, sizeof(socket_path));
    struct rpc_http_rest_request req = {
        .method = method,
        .path = path,
        .query = query ? query : "",
        .content_type = headers.type,
        .x_z23_title = headers.title,
        .x_z23_card = headers.card,
        .rpc_table = context->table,
        .datadir = context->datadir ? context->datadir : "",
        .peer_uid = conn->peer_uid,
        .peer_pid = conn->peer_pid,
        .via_unix_socket = conn->is_unix_socket,
        .unix_socket_path = socket_path,
        .last_event_id = headers.last_event_id,
        .if_none_match = headers.inm,
    };
    if (rest_authorize(conn, context, peer, &headers, &req))
        rest_dispatch_body(conn, context, &req, &headers, tmo_slot, span);
    memory_cleanse(headers.auth, sizeof(headers.auth));
}
