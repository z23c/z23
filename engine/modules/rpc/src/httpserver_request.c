/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Authenticated request dispatch for an already-admitted RPC connection.
 *
 * Listener and queue ownership end at this interface. The caller supplies a
 * read-only runtime context; this unit owns the connection until it closes it
 * or explicitly transfers the raw descriptor to ws_events. */

#include "httpserver_request.h"
#include "httpserver_fastlane.h"

#include "httpserver_auth.h"
#include "httpserver_transport.h"
#include "json/json.h"
#include "metrics/prometheus_metrics.h"
#include "net/ws_events.h"
#include "rpc/httpserver.h"
#include "rpc/protocol.h"
#include "support/cleanse.h"
#include "util/safe_alloc.h"
#include "util/trace.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* The peer key for an admitted connection: the accept path resolved it
 * into the conn when it could; a conn that reached the worker without
 * one (the test hooks drive the handler directly) resolves it here from
 * the socket. A peer that still cannot be named keeps the all-zero key,
 * which is NOT loopback: the abuse layers bucket and can ban it (fail
 * closed; the old IPv4-only lookup fell back to 127.0.0.1, which
 * exempted every IPv6 peer from the per-peer buckets and the ban). */
static struct rpc_http_peer_key http_request_peer(const struct rpc_conn *conn)
{
    struct rpc_http_peer_key key;
    memset(&key, 0, sizeof(key));
    if (conn->peer_resolved)
        return conn->peer;
    struct sockaddr_storage peer;
#if defined(_WIN32)
    int peer_len = sizeof(peer);
#else
    socklen_t peer_len = sizeof(peer);
#endif
    if (getpeername(conn->fd, (struct sockaddr *)&peer, &peer_len) == 0)
        (void)rpc_http_middleware_peer_key((struct sockaddr *)&peer,
                                           (size_t)peer_len, &key);
    return key;
}

/* Pre-flight for one admitted connection, in the original order: drop a
 * peer that already hung up, resolve the source address, register the
 * timeout slot, then run the ban + rate-limit middleware. Returns false
 * when the caller must head straight for its single exit; *tmo_slot is
 * written before any false return so that exit always sees a valid slot
 * id. A TLS connection the accept loop's bounded gate already admitted
 * (conn->mw_admitted) is not charged twice. */
static bool http_request_preflight(
    struct rpc_conn *conn,
    const struct rpc_http_request_context *context,
    platform_socket_t client_fd,
    struct rpc_http_peer_key *peer,
    int *tmo_slot)
{
    /* Cheapest possible drop for a client that already hung up. It
     * costs one poll(), and it keeps a dead peer from consuming a
     * middleware decision and one of rpc_timeout's 128 slots on its way
     * to being closed anyway. */
    if (rpc_conn_peer_gone(conn))
        return false;

    /* Resolve the source address so we can drive the middleware (rate
     * limit + ban check) without changing the queue shape. */
    *peer = http_request_peer(conn);

    /* Register this request with the timeout watchdog. The watchdog
     * will shutdown() our fd if the dispatch phase runs past
     * ZCL_RPC_TIMEOUT_MS — our in-flight read/write then fails and
     * we unwind cleanly. The slot label carries the peer's IPv4 when
     * it has one; an IPv6 peer reports 0 (unknown) rather than
     * impersonating loopback. */
    if (context->timeout != NULL) {
        *tmo_slot = rpc_timeout_register(context->timeout, client_fd,
            rpc_http_middleware_peer_ipv4_be(peer));
    }

    /* Pre-flight: ban + rate limit BEFORE we touch the request.
     * The middleware is loopback-aware and will exempt 127.0.0.0/8 and
     * ::1 from ban + per-peer buckets. */
    if (context->middleware != NULL && !conn->mw_admitted) {
        enum rpc_http_decision d =
            rpc_http_middleware_check(context->middleware, *peer);
        if (d == RPC_HTTP_BANNED) {
            char errbuf[256];
            size_t elen = json_rpc_error_response(errbuf, sizeof(errbuf),
                -32003, "IP banned", NULL, NULL);
            rpc_conn_send_response(conn, 403, "Forbidden", errbuf, elen);
            return false;
        }
        if (d == RPC_HTTP_RATE_LIMITED_GLOBAL ||
            d == RPC_HTTP_RATE_LIMITED_PER_IP) {
            char errbuf[256];
            size_t elen = json_rpc_error_response(errbuf, sizeof(errbuf),
                -32005, "Rate limit exceeded", NULL, NULL);
            rpc_conn_send_response(conn, 429, "Too Many Requests",
                          errbuf, elen);
            return false;
        }
    }

    return true;
}

/* Read the /metrics request headers up to the blank line, keeping the
 * Authorization value when auth is non-NULL. False on the header-count
 * guard or a failed or refused read (never an end of headers); both are
 * terminal for the caller. */
static bool http_metrics_read_headers(struct rpc_conn *conn, char *line,
                                      size_t line_sz, char *auth,
                                      size_t auth_sz)
{
    int hdrs = 0;
    for (;;) {
        if (!read_line(conn, line, line_sz)) return false;
        if (line[0] == '\0') return true;
        if (++hdrs > HTTP_MAX_REQUEST_HEADERS) return false;
        if (auth && strncasecmp(line, "Authorization:", 14) == 0)
            snprintf(auth, auth_sz, "%s", line + 14);
    }
}

/* GET /metrics. Every path in here is terminal in the original, so the
 * caller unconditionally falls through to its single exit afterwards. */
static void http_handle_metrics_route(
    struct rpc_conn *conn,
    const struct rpc_http_request_context *context,
    struct rpc_http_peer_key peer,
    char *line,
    size_t line_sz)
{
    if (!context->metrics_http_enable ||
        (context->started_local && rpc_is_in_warmup(NULL, 0))) {
        /* Drain request headers so the socket closes cleanly. */
        if (!http_metrics_read_headers(conn, line, line_sz, NULL, 0))
            return;
        const char *msg = "metrics endpoint disabled "
                          "(set ZCL_METRICS_HTTP_ENABLE=1)";
        rpc_conn_send_response_with_type(conn, 404, "Not Found",
                                "text/plain; charset=utf-8",
                                msg, strlen(msg));
        return;
    }

    char metrics_auth[512] = {0};
    if (!http_metrics_read_headers(conn, line, line_sz, metrics_auth,
                                   sizeof(metrics_auth)))
        return;

    if (!rpc_http_auth_check(metrics_auth[0] ? metrics_auth : NULL)) {
        if (context->middleware != NULL)
            rpc_http_middleware_record_auth_fail(context->middleware,
                                                 peer);
        const char *msg = "authentication required";
        rpc_conn_send_response_with_type(conn, 401, "Unauthorized",
                                "text/plain; charset=utf-8",
                                msg, strlen(msg));
        return;
    }
    if (context->middleware != NULL)
        rpc_http_middleware_record_success(context->middleware,
                                           peer);

    size_t cap = 131072;
    char *buf = zcl_malloc(cap, "http_read_buf");
    if (!buf) {
        const char *oom = "out of memory";
        rpc_conn_send_response_with_type(conn, 500,
                                "Internal Server Error",
                                "text/plain; charset=utf-8",
                                oom, strlen(oom));
        return;
    }
    size_t n = metrics_prometheus_render_prometheus(buf, cap);
    /* Prometheus exposition format 0.0.4 */
    rpc_conn_send_response_with_type(conn, 200, "OK",
        "text/plain; version=0.0.4; charset=utf-8",
        buf, n);
    free(buf);
}

/* The /events path match, verbatim from the original guard: the path may
 * carry a query string (/events?domain=chain,peer) but nothing else. */
static bool http_path_is_events(const char *path)
{
    return strncmp(path, "/events", 7) == 0 &&
           (path[7] == '\0' || path[7] == '?');
}

/* Read headers looking for WebSocket upgrade fields. Returns false on the
 * header-count guard or when the headers do not end in a blank line (a
 * failed or refused read is never an end of headers); both are terminal
 * for the caller. This loop
 * keeps its own HTTP_MAX_REQUEST_HEADERS counter, exactly as the other
 * header readers in this file do. */
static bool http_events_read_headers(
    struct rpc_conn *conn,
    char *line,
    size_t line_sz,
    char *ws_key,
    size_t ws_key_sz,
    char *ws_auth,
    size_t ws_auth_sz,
    bool *is_upgrade)
{
    int ws_hdrs = 0;
    for (;;) {
        if (!read_line(conn, line, line_sz)) return false;
        if (line[0] == '\0') break;
        if (++ws_hdrs > HTTP_MAX_REQUEST_HEADERS) return false;
        if (strncasecmp(line, "Upgrade:", 8) == 0 &&
            strstr(line + 8, "websocket"))
            *is_upgrade = true;
        if (strncasecmp(line, "Authorization:", 14) == 0)
            snprintf(ws_auth, ws_auth_sz, "%s", line + 14);
        if (strncasecmp(line, "Sec-WebSocket-Key:", 18) == 0) {
            const char *p = line + 18;
            while (*p == ' ') p++;
            snprintf(ws_key, ws_key_sz, "%s", p);
            /* Trim trailing whitespace */
            size_t kl = strlen(ws_key);
            while (kl > 0 && (ws_key[kl-1] == '\r' ||
                   ws_key[kl-1] == '\n' || ws_key[kl-1] == ' '))
                ws_key[--kl] = '\0';
        }
    }
    return true;
}

/* WebSocket event stream at GET /events. Returns true when the route is
 * terminal (the caller goes to its single exit), false when the request
 * was not a WebSocket upgrade and must fall through to the non-POST
 * rejection below — exactly the original "fall through to reject". */
static bool http_handle_events_route(
    struct rpc_conn *conn,
    const struct rpc_http_request_context *context,
    const char *path,
    platform_socket_t client_fd,
    struct rpc_http_peer_key peer,
    char *line,
    size_t line_sz,
    bool *fd_transferred)
{
    char ws_key[128] = {0};
    char ws_auth[512] = {0};
    bool is_upgrade = false;
    if (!http_events_read_headers(conn, line, line_sz,
                                  ws_key, sizeof(ws_key),
                                  ws_auth, sizeof(ws_auth), &is_upgrade))
        return true;
    if (context->started_local && rpc_is_in_warmup(NULL, 0))
        return false;
    if (is_upgrade && ws_key[0]) {
        /* Same Basic-auth gate as the JSON-RPC path: the event
         * stream exposes chain/peer/wallet activity, so an
         * unauthenticated upgrade is an information leak. */
        if (!rpc_http_auth_check(ws_auth[0] ? ws_auth : NULL)) {
            if (context->middleware != NULL)
                rpc_http_middleware_record_auth_fail(context->middleware,
                                                     peer);
            char errbuf[256];
            size_t elen = json_rpc_error_response(errbuf, sizeof(errbuf),
                HTTP_UNAUTHORIZED, "Unauthorized", NULL, NULL);
            rpc_conn_send_response(conn, 401, "Unauthorized",
                          errbuf, elen);
            return true;
        }
        if (context->middleware != NULL)
            rpc_http_middleware_record_success(context->middleware,
                                               peer);
        /* ws_events owns a raw fd only — handing it a TLS socket
         * would write the 101 handshake plaintext beneath the TLS
         * stream and orphan the SSL object on the early return.
         * Refuse over SSL instead; done: SSL_frees via conn_close. */
        if (conn->ssl) {
            char errbuf[256];
            size_t elen = json_rpc_error_response(errbuf, sizeof(errbuf),
                RPC_INVALID_REQUEST,
                "WebSocket /events not supported on the TLS listener",
                NULL, NULL);
            rpc_conn_send_response(conn, 501, "Not Implemented",
                          errbuf, elen);
            return true;
        }
        const char *query = strchr(path, '?');
        if (ws_events_upgrade(client_fd, path, ws_key, query)) {
            /* Ownership moves to ws_events (which polls for
             * POLLHUP and reaps idle clients itself). Record the
             * hand-off and fall through to the ONE exit — the old
             * bare `return` skipped trace_end() and leaked the
             * rpc.dispatch span on every successful upgrade. */
            *fd_transferred = true;
            return true;
        }
        /* Upgrade failed — fall through to 503 */
        char errbuf[256];
        size_t elen = json_rpc_error_response(errbuf, sizeof(errbuf),
            -32006, "WebSocket capacity full (max 100)", NULL, NULL);
        rpc_conn_send_response(conn, 503, "Service Unavailable",
                      errbuf, elen);
        return true;
    }
    /* Not a WebSocket upgrade — fall through to reject */
    return false;
}

static const char *http_skip_ows(const char *value)
{
    while (*value == ' ' || *value == '\t') value++;
    return value;
}

enum rpc_http_content_length_status rpc_http_parse_content_length(
    const char *value, size_t *length)
{
    value = http_skip_ows(value);
    if (*value < '0' || *value > '9') return RPC_HTTP_LENGTH_INVALID;
    size_t n = 0;
    bool too_large = false;
    while (*value >= '0' && *value <= '9') {
        unsigned digit = (unsigned)(*value++ - '0');
        if (n > (HTTP_MAX_BODY_BYTES - digit) / 10u)
            too_large = true;
        else if (!too_large)
            n = n * 10u + digit;
    }
    value = http_skip_ows(value);
    if (*value != '\0') return RPC_HTTP_LENGTH_INVALID;
    if (too_large) return RPC_HTTP_LENGTH_TOO_LARGE;
    *length = n;
    return RPC_HTTP_LENGTH_VALID;
}

struct http_post_framing {
    bool seen_content_length;
    bool invalid_framing;
    bool body_too_large;
};

static void http_post_content_length(struct http_post_framing *framing,
                                      const char *value, size_t *length)
{
    if (framing->seen_content_length) framing->invalid_framing = true;
    framing->seen_content_length = true;
    enum rpc_http_content_length_status status =
        rpc_http_parse_content_length(value, length);
    if (status == RPC_HTTP_LENGTH_INVALID) framing->invalid_framing = true;
    if (status == RPC_HTTP_LENGTH_TOO_LARGE) framing->body_too_large = true;
}

/* RFC 9110 token character, the only bytes a field name may hold. */
static bool http_tchar(unsigned char c)
{
    if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
        (c >= 'a' && c <= 'z'))
        return true;
    return c != '\0' && strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

/* A field line is a token name followed directly by ':'. Obs-fold (a line
 * opening with SP or HT), whitespace before the colon and a line with no
 * colon must be refused (RFC 9112 5.1, 5.2): the substring matches below
 * skip such a line, while a lenient intermediary may honour it as
 * Transfer-Encoding or Content-Length and frame the body differently. */
bool rpc_http_field_line_valid(const char *line)
{
    size_t i = 0;
    while (http_tchar((unsigned char)line[i])) i++;
    return i > 0 && line[i] == ':';
}

/* Scan the POST request headers for framing and Authorization.
 * Returns false on the header-count guard or when the headers do not end
 * in a blank line: a failed or refused read is never an end of headers,
 * or the bytes after it would be framed as the body. Both are terminal
 * for the caller. Keeps its own HTTP_MAX_REQUEST_HEADERS counter. */
static bool http_post_read_headers(
    struct rpc_conn *conn,
    char *line,
    size_t line_sz,
    size_t *content_length,
    char *auth_value,
    size_t auth_value_sz,
    struct http_post_framing *framing)
{
    int post_hdrs = 0;
    for (;;) {
        if (!read_line(conn, line, line_sz)) return false;
        if (line[0] == '\0') break;
        if (++post_hdrs > HTTP_MAX_REQUEST_HEADERS) return false;
        if (!rpc_http_field_line_valid(line)) {
            framing->invalid_framing = true;
            continue;
        }
        if (strncasecmp(line, "Content-Length:", 15) == 0) {
            http_post_content_length(framing, line + 15, content_length);
        }
        if (strncasecmp(line, "Transfer-Encoding:", 18) == 0)
            framing->invalid_framing = true;
        if (strncasecmp(line, "Authorization:", 14) == 0)
            snprintf(auth_value, auth_value_sz, "%s", line + 14);
    }
    return true;
}

static bool http_post_framing_valid(struct rpc_conn *conn,
                                    const struct http_post_framing *framing)
{
    if (!framing->invalid_framing && !framing->body_too_large) return true;
    bool invalid = framing->invalid_framing;
    char errbuf[256];
    size_t elen = json_rpc_error_response(errbuf, sizeof(errbuf),
        RPC_INVALID_REQUEST,
        invalid ? "Cannot read this request: check the Content-Length header and send without Transfer-Encoding"
                : "Request body is too large; send a smaller request",
        NULL, NULL);
    rpc_conn_send_response(conn, invalid ? 400 : 413,
        invalid ? "Bad Request" : "Payload Too Large", errbuf, elen);
    return false;
}

/* Non-POST rejection, POST header scan, Basic-auth gate and the body
 * bounds check. Returns false when the caller must go to its single
 * exit; framing errors are reported only after authentication. */
static bool http_parse_and_authenticate_post(
    struct rpc_conn *conn,
    const struct rpc_http_request_context *context,
    const char *method,
    char *line,
    size_t line_sz,
    struct rpc_http_peer_key peer,
    size_t *content_length)
{
    /* No blog over clearnet. Blog is Tor-only via dynhost.
     * Clearnet serves ONLY authenticated RPC (POST). */
    if (strcmp(method, "POST") != 0) {
        char errbuf[256];
        size_t elen = json_rpc_error_response(errbuf, sizeof(errbuf),
            RPC_INVALID_REQUEST, "Method not allowed", NULL, NULL);
        rpc_conn_send_response(conn, 405, "Method Not Allowed",
                      errbuf, elen);
        return false;
    }

    char auth_value[512] = {0};
    struct http_post_framing framing = {0};
    if (!http_post_read_headers(conn, line, line_sz, content_length,
                                auth_value, sizeof(auth_value), &framing))
        return false;

    if (!rpc_http_auth_check(auth_value[0] ? auth_value : NULL)) {
        if (context->middleware != NULL)
            rpc_http_middleware_record_auth_fail(context->middleware,
                                                 peer);
        char errbuf[256];
        size_t elen = json_rpc_error_response(errbuf, sizeof(errbuf),
            HTTP_UNAUTHORIZED, "Unauthorized", NULL, NULL);
        rpc_conn_send_response(conn, 401, "Unauthorized", errbuf, elen);
        return false;
    }
    if (context->middleware != NULL)
        rpc_http_middleware_record_success(context->middleware,
                                           peer);

    if (!http_post_framing_valid(conn, &framing)) return false;
    return *content_length != 0;
}

/* A request that reached the fast lane but is not allowlisted (the
 * pre-read classification can be fooled by a crafted body) is refused
 * so the lane never runs a method that may block. */
static void http_send_lane_refusal(struct rpc_conn *conn)
{
    char errbuf[256];
    size_t elen = json_rpc_error_response(errbuf, sizeof(errbuf),
        RPC_INTERNAL_ERROR, "RPC server busy", NULL, NULL);
    rpc_conn_send_response(conn, 503, "Service Unavailable", errbuf, elen);
}

/* Reserved-lane execution boundary for the REST tree, mirroring the
 * JSON-RPC guard in http_dispatch_json_rpc: after warmup the lane runs
 * only the two bodyless GET status reads. During warmup both reads are
 * served anyway, and rest_admit keeps refusing everything else, so no
 * non-allowlisted request can bypass the lane in any state. */
static bool http_lane_refuses_rest(
    const struct rpc_http_request_context *context,
    const char *method, const char *path)
{
    return context->fast_lane && !rpc_is_in_warmup(NULL, 0) &&
           !rpc_http_fastlane_allows_rest(method, path);
}

/* The GET /metrics and GET /events routes, including their reserved-lane
 * refusal. Returns true when the request is fully handled (caller exits);
 * false when it must fall through to the non-POST rejection below,
 * exactly as the inline branches did. */
static bool http_handle_get_routes(
    struct rpc_conn *conn,
    const struct rpc_http_request_context *context,
    struct rpc_http_peer_key peer,
    const char *method,
    const char *path,
    platform_socket_t client_fd,
    char *line,
    size_t line_sz,
    bool *fd_transferred)
{
    if (strcmp(method, "GET") != 0)
        return false;
    /* GET /metrics serves Prometheus text when enabled via
     * ZCL_METRICS_HTTP_ENABLE=1. Auth required -- same Basic-auth
     * cookie the wallet endpoints use. Scrapers point
     * `basic_auth.password_file` at the cookie and authenticate as
     * `zclassic-cli` does. Rate-limit + ban middleware has already
     * run for this connection above. The reserved lane never scrapes
     * metrics: the renderer is not on the lock-free allowlist. */
    if (strcmp(path, "/metrics") == 0) {
        if (context->fast_lane) {
            http_send_lane_refusal(conn);
            return true;
        }
        http_handle_metrics_route(conn, context, peer, line, line_sz);
        return true;
    }
    /* WebSocket event stream at GET /events.
     * Check for WebSocket upgrade request before rejecting non-POST.
     * The path may include a query string: /events?domain=chain,peer
     * The reserved lane never streams events: an SSE/WebSocket stream
     * would park the one status worker. */
    if (http_path_is_events(path)) {
        if (context->fast_lane) {
            http_send_lane_refusal(conn);
            return true;
        }
        return http_handle_events_route(conn, context, path, client_fd,
                                        peer, line, line_sz, fd_transferred);
    }
    return false;
}

/* Read the body, parse it, execute the method and write the envelope.
 * Every path in the original flows to the same point just before the
 * single exit, so this is one unconditional call for the caller. */
static void http_dispatch_json_rpc(
    struct rpc_conn *conn,
    const struct rpc_http_request_context *context,
    size_t content_length,
    int tmo_slot,
    struct trace_span *rpc_span)
{
    char *body = zcl_malloc(content_length + 1, "http_body");
    if (!body) return;

    if (!read_exact(conn, body, content_length)) {
        memory_cleanse(body, content_length + 1);
        free(body);
        return;
    }
    body[content_length] = '\0';

    struct json_value request;
    json_init(&request);
    bool parsed = json_read(&request, body, content_length);
    memory_cleanse(body, content_length + 1);
    free(body);
    if (!parsed) {
        json_cleanse_strings(&request);
        json_free(&request);
        char errbuf[256];
        size_t elen = json_rpc_error_response(errbuf, sizeof(errbuf),
            RPC_PARSE_ERROR, "Parse error", NULL, NULL);
        rpc_conn_send_response(conn, 200, "OK", errbuf, elen);
        return;
    }
    struct json_request req;
    json_request_init(&req);
    parsed = json_request_parse(&req, &request);
    json_cleanse_strings(&request);
    json_free(&request);
    if (!parsed) {
        json_request_free(&req);
        char errbuf[256];
        size_t elen = json_rpc_error_response(errbuf, sizeof(errbuf),
            RPC_INVALID_REQUEST, "Invalid request", NULL, NULL);
        rpc_conn_send_response(conn, 200, "OK", errbuf, elen);
        return;
    }
    if (context->fast_lane && !rpc_is_in_warmup(NULL, 0) &&
        !rpc_http_fastlane_allows(req.method, &req.params)) {
        http_send_lane_refusal(conn);
        json_request_free(&req);
        return;
    }

    /* Now that we know the method name, label the timeout slot so
     * EV_RPC_TIMEOUT carries useful context if the watchdog kills us
     * during dispatch. */
    if (tmo_slot >= 0) {
        rpc_timeout_set_method(context->timeout, tmo_slot, req.method);
    }
    trace_attr_str(rpc_span, "method", req.method);

    struct json_value result;
    json_init(&result);
    bool rpc_ok = rpc_table_execute(context->table, req.method,
                                    &req.params, &result);

    /* Build standard JSON-RPC response:
     *   success: {result: <data>, error: null, id: <id>}
     *   failure: {result: null, error: {code, message, method}, id: <id>}
     * Route through the shared helper so the HTTP path and the
     * regression test exercise the same stack-init discipline. */
    struct json_value response;
    json_init(&response);
    bool response_ok = rpc_http_test_build_response_envelope(
        rpc_ok, req.method, &result, &req.id, &response);

    char *resp_buf = NULL;
    size_t resp_len = 0;
    if (response_ok &&
        rpc_http_test_serialize_response(&response, &resp_buf, &resp_len)) {
        /* Body sized and written by the same value: send exactly the
         * bytes we wrote — never an unclamped length past the buffer. */
        rpc_conn_send_response(conn, 200, "OK", resp_buf, resp_len);
    } else {
        char errbuf[256];
        size_t elen = json_rpc_error_response(errbuf, sizeof(errbuf),
            RPC_OUT_OF_MEMORY, "Internal error: response too large or "
            "out of memory", req.method, NULL);
        rpc_conn_send_response(conn, 500, "Internal Server Error",
                      errbuf, elen);
    }

    rpc_http_retire_response_copies(req.method, &result, &response,
                                    resp_buf, resp_buf ? resp_len + 1 : 0);
    free(resp_buf);
    json_free(&result);
    json_free(&response);
    json_request_free(&req);
}

void rpc_http_request_handle(
    struct rpc_conn conn,
    const struct rpc_http_request_context *context)
{
    struct trace_span *rpc_span = trace_start("rpc.dispatch");
        platform_socket_t client_fd = conn.fd;
    /* Ownership hand-off flag. Set only where another module takes the
     * fd; done: is then the SINGLE exit that closes what we still own
     * (including the rpc_span trace_start() allocated above). */
    bool fd_transferred = false;
    /* Declared before the first `goto done` so the label never reads an
     * indeterminate slot id. -1 means table full or module disabled;
     * either way we proceed without tracking. */
    int tmo_slot = -1;
    /* All-zero until preflight resolves it: the unnamed-peer bucket,
     * which is not loopback (fail closed). */
    struct rpc_http_peer_key peer;
    memset(&peer, 0, sizeof(peer));

    /* Bound both directions before touching the wire: slowloris on the
     * read side, a client that stops reading on the write side. */
    rpc_conn_set_deadlines(client_fd);

    if (!http_request_preflight(&conn, context, client_fd, &peer,
                                &tmo_slot))
        goto done;

    char method[16];
    char path[1024];
    char line[4096];

    if (!read_line(&conn, line, sizeof(line)))
        goto done;

    char version[16] = "";
    if (sscanf(line, "%15s %1023s %15s", method, path, version) < 2)
        goto done;

    if (strcmp(path, "/api/v1") == 0 || strncmp(path, "/api/v1/", 8) == 0 ||
        strncmp(path, "/api/v1?", 8) == 0) {
        if (http_lane_refuses_rest(context, method, path)) {
            http_send_lane_refusal(&conn);
            goto done;
        }
        rpc_http_rest_dispatch(&conn, context, peer, method, path, version,
                               &tmo_slot, rpc_span);
        goto done;
    }

    if (http_handle_get_routes(&conn, context, peer, method, path,
                               client_fd, line, sizeof(line),
                               &fd_transferred))
        goto done;

    size_t content_length = 0;
    if (!http_parse_and_authenticate_post(&conn, context, method, line,
                                          sizeof(line), peer,
                                          &content_length))
        goto done;

    http_dispatch_json_rpc(&conn, context, content_length, tmo_slot,
                           rpc_span);

/* THE single exit. Every path out of this function lands here, so the
 * worker's ownership of the connection ends in exactly one place. */
done:
    if (tmo_slot >= 0) {
        rpc_timeout_unregister(context->timeout, tmo_slot);
    }
    trace_end(rpc_span);
    if (!fd_transferred)
        rpc_conn_close(&conn);
}
