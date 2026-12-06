/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Authenticated loopback REST framing and dispatch. */

#include "httpserver_request.h"
#include "httpserver_auth.h"
#include "support/cleanse.h"
#include "util/safe_alloc.h"
#include "util/trace.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define REST_JSON "application/json; charset=utf-8"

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
    char auth[512];
    char type[256];
    char title[4096];
    char card[4096];
    char host[4096];
    char origin[4096];
    char fetch_site[4096];
};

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
        if (strcasecmp(line, fields[i].name) != 0)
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
    memory_cleanse(headers->auth, sizeof(headers->auth));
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
    bool host_ok = headers->seen_fields & REST_HOST
        ? rest_literal_host(headers->host) : strcmp(version, "HTTP/1.0") == 0;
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

static bool rest_public_read(const char *path)
{
    static const char *const exact[] = {
        "/api/v1", "/api/v1/", "/api/v1/openapi.json", "/api/v1/status",
        "/api/v1/commands", "/api/v1/board/posts", "/api/v1/board/status",
        "/api/v1/work", "/api/v1/wiki",
    };
    static const char *const detail[] = {
        "/api/v1/commands/", "/api/v1/board/posts/", "/api/v1/work/", "/api/v1/wiki/",
    };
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

static bool rest_authorize(struct rpc_conn *conn,
                            const struct rpc_http_request_context *context,
                            struct rpc_http_peer_key peer, struct rest_headers *headers,
                            struct rpc_http_rest_request *req)
{
    if (conn->peercred_verified) {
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
                       const char *version, struct rest_headers *headers)
{
    if (conn->ssl || (!conn->peercred_verified && !rpc_http_peer_key_is_loopback(peer))) {
        (void)rest_read_headers(conn, NULL);
        rest_refuse(conn, 403, "Forbidden", "LOOPBACK_ONLY",
                    "Agent REST API is loopback-only");
        return false;
    }
    if (context->fast_lane) {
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
    return conn->peercred_verified || rest_tcp_guard(conn, headers, version);
}

static void rest_invoke(struct rpc_conn *conn,
                        const struct rpc_http_request_context *context,
                        const struct rpc_http_rest_request *req)
{
    struct rpc_http_rest_response resp = {0};
    if (!context->rest_handler ||
        !context->rest_handler(req, &resp, context->rest_ctx)) {
        rest_refuse(conn, 404, "Not Found", "NOT_FOUND", "REST route not found");
    } else if (!resp.body) {
        rest_refuse(conn, 500, "Internal Server Error", "RESPONSE_FAILED",
                    "Could not construct REST response");
    } else {
        rpc_conn_send_response_with_type(conn, resp.status_code, resp.status_text,
            resp.content_type ? resp.content_type : REST_JSON, resp.body, resp.body_len);
    }
    if (resp.body) {
        memory_cleanse(resp.body, resp.body_len);
        free(resp.body);
    }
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

void rpc_http_rest_dispatch(
    struct rpc_conn *conn, const struct rpc_http_request_context *context,
    struct rpc_http_peer_key peer, const char *method, char *path,
    const char *version, int tmo_slot, struct trace_span *span)
{
    struct rest_headers headers = {0};
    bool admitted = rest_admit(conn, context, peer, method, version, &headers);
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
    };
    bool authorized = rest_authorize(conn, context, peer, &headers, &req);
    memory_cleanse(headers.auth, sizeof(headers.auth));
    if (!authorized)
        return;
    size_t len = strcmp(method, "POST") == 0 ? headers.length : 0;
    char *body = len ? rest_read_body(conn, len) : NULL;
    if (len && !body)
        return;
    req.body = body ? body : "";
    req.body_len = len;
    if (tmo_slot >= 0)
        rpc_timeout_set_method(context->timeout, tmo_slot, path);
    trace_attr_str(span, "method", path);
    rest_invoke(conn, context, &req);
    if (body) {
        memory_cleanse(body, len);
        free(body);
    }
}
