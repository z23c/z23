/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: ops.api STREAM, the Server-Sent Events half of the local
 * node's cookie-free /api/v1 surface. Owns the STREAM input contract
 * (fail-closed before any socket), the wire request, the incremental
 * read and frame parser, and the zcl.ops_api.v1 reply. Dialers and the
 * HTTP parse live in native_api_transport.c; auth stays in command.c. */

#include "command/native_api_transport.h"
#include "base/cleanse.h"
#include "json/json.h"
#include "platform/socket_compat.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZA_SSE_REQ_MAX 4096
#define ZA_SSE_DATA_MAX 65536u

static void za_fail(struct zcl_command_reply *reply, enum zcl_command_exit code,
                    const char *err, const char *phase, bool retryable, const char *message, const char *hint)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, code, err, phase,
                           retryable, false, message, hint);
}

static bool za_sse_invalid(struct zcl_command_reply *reply, const char *err,
                           const char *message, const char *hint)
{
    za_fail(reply, ZCL_COMMAND_EXIT_INVALID, err, "normalize", false, message,
            hint);
    return false;
}

static bool za_sse_number(const struct json_value *v, int64_t *out)
{
    const char *text = v->type == JSON_STR ? json_get_str(v) : NULL;
    if (!text || !text[0])
        return false;
    char *end = NULL;
    errno = 0;
    long long n = strtoll(text, &end, 10);
    if (errno == ERANGE || !end || end == text || *end != '\0')
        return false;
    *out = (int64_t)n;
    return true;
}

/* max_events: the JSON integer the CLI types, or one bounded decimal
 * string, parsed with strtoll and ERANGE, fail-closed on any residue. */
static bool za_sse_events_set(const struct json_value *v, struct za_call *c)
{
    int64_t n = 0;
    if (v->type == JSON_INT)
        n = json_get_int(v);
    else if (!za_sse_number(v, &n))
        return false;
    if (n < 1 || n > 100)
        return false;
    c->max_events = (int)n;
    return true;
}

/* last_event_id: a single-line ASCII token; a purely numeric token the
 * CLI typed as a JSON integer is rendered back to its decimal form. */
static bool za_sse_last_id_set(const struct json_value *v, struct za_call *c)
{
    char digits[32];
    const char *id = v->type == JSON_STR ? json_get_str(v) : NULL;
    if (!id && v->type == JSON_INT) {
        if (snprintf(digits, sizeof(digits), "%lld",
                     (long long)json_get_int(v)) >= (int)sizeof(digits))
            return false;
        id = digits;
    }
    size_t n = id ? strlen(id) : 0;
    if (n == 0 || n > ZA_LAST_ID_MAX)
        return false;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)id[i] < 0x21u || (unsigned char)id[i] > 0x7eu)
            return false;
    memcpy(c->last_event_id, id, n + 1);
    return true;
}

/* The STREAM-only inputs: max_events (an integer 1..100, default 3) and
 * last_event_id (1..64 printable ASCII bytes, no CR, LF or whitespace).
 * Both are refused on GET and POST; every refusal fails the reply before
 * any socket is opened. */
bool za_sse_input_set(const struct json_value *in,
                      struct zcl_command_reply *reply, struct za_call *c)
{
    bool stream = strcmp(c->method, "STREAM") == 0;
    const struct json_value *m = in ? json_get(in, "max_events") : NULL;
    const struct json_value *l = in ? json_get(in, "last_event_id") : NULL;
    if (m && !stream)
        return za_sse_invalid(reply, "API_BAD_MAX_EVENTS",
                              "max_events is only valid with STREAM",
                              "z23 api STREAM /events --max_events=5");
    if (l && !stream)
        return za_sse_invalid(reply, "API_BAD_LAST_EVENT_ID",
                              "last_event_id is only valid with STREAM",
                              "z23 api STREAM /events --last_event_id=41");
    c->max_events = stream ? 3 : 0;
    if (m && !za_sse_events_set(m, c))
        return za_sse_invalid(reply, "API_BAD_MAX_EVENTS",
                              "max_events must be an integer from 1 to 100",
                              "z23 api STREAM /events --max_events=5");
    if (l && !za_sse_last_id_set(l, c))
        return za_sse_invalid(reply, "API_BAD_LAST_EVENT_ID",
                              "last_event_id must be 1..64 printable ASCII "
                              "bytes without CR, LF or whitespace",
                              "z23 api STREAM /events --last_event_id=41");
    return true;
}

static size_t za_sse_append(char *out, size_t at, size_t cap, const char *text)
{
    size_t n = strlen(text);
    if (at == 0 || at + n + 1 > cap)
        return 0;
    memcpy(out + at, text, n);
    return at + n;
}

/* The request target: the path with max_events appended to its query
 * unless the caller's query already names it. */
static bool za_sse_target(const struct za_call *c, char *out, size_t cap)
{
    const char *q = strchr(c->path, '?');
    bool named = q && strstr(q, "max_events=") != NULL;
    int wrote = named
        ? snprintf(out, cap, "%s", c->path)
        : snprintf(out, cap, "%s%cmax_events=%d", c->path, q ? '&' : '?',
                   c->max_events);
    return wrote > 0 && (size_t)wrote < cap;
}

/* The STREAM request: HTTP GET on the target with the SSE Accept header,
 * the optional Last-Event-ID line, and the caller's auth on TCP only
 * (the unix wire carries neither Host nor Authorization). */
static size_t za_sse_request(const struct za_call *c, bool unix_wire,
                             const char *auth, char *out, size_t cap)
{
    char target[ZA_PATH_MAX + 32];
    if (!za_sse_target(c, target, sizeof(target)))
        return 0;
    int wrote = unix_wire
        ? snprintf(out, cap, "GET %s HTTP/1.1\r\n", target)
        : snprintf(out, cap, "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n",
                   target, c->port);
    if (wrote <= 0 || (size_t)wrote >= cap)
        return 0;
    size_t at = (size_t)wrote;
    if ((at = za_sse_append(out, at, cap, "Accept: text/event-stream\r\n")) == 0)
        return 0;
    if (c->last_event_id[0]) {
        char id_line[ZA_LAST_ID_MAX + 32];
        int n = snprintf(id_line, sizeof(id_line), "Last-Event-ID: %s\r\n",
                         c->last_event_id);
        if (n <= 0 || (size_t)n >= sizeof(id_line) ||
            (at = za_sse_append(out, at, cap, id_line)) == 0)
            return 0;
    }
    if (auth && (at = za_sse_append(out, at, cap, auth)) == 0)
        return 0;
    return za_sse_append(out, at, cap, "Connection: close\r\n\r\n");
}

/* One STREAM read: the wire buffer, the event array under construction,
 * the per-event join buffer, and the parse cursor into the body. */
struct za_sse {
    struct json_value *events;
    struct zcl_command_reply *reply;
    char *raw;
    char *data;
    const char *id;   /* current event's id, NULL when absent */
    const char *name; /* current event's name, NULL when absent */
    size_t data_len, max_events, pushed;
    size_t head;    /* body start, 0 until the header block is located */
    size_t line_at; /* start of the pending body line */
    bool has_data;
};

/* The field value after the colon: one optional leading space. */
static const char *za_sse_value(const char *at)
{
    return at[0] == ' ' ? at + 1 : at;
}

/* One data line: joined with '\n' when the event already carries data. */
static bool za_sse_data(struct za_sse *s, const char *value)
{
    size_t n = strlen(value);
    if (s->data_len + n + 2u > ZA_SSE_DATA_MAX) {
        za_fail(s->reply, ZCL_COMMAND_EXIT_FAILED, "API_RESPONSE_TOO_LARGE",
                "parse", false, "one event's data exceeded the 64 KiB bound",
                "narrow the query; the node's HTTP listener serves it in full");
        return false;
    }
    if (s->has_data)
        s->data[s->data_len++] = '\n';
    memcpy(s->data + s->data_len, value, n + 1);
    s->data_len += n;
    s->has_data = true;
    return true;
}

/* One blank line: the current event is complete; push it when it carried
 * data (an event without a data line is never dispatched), then reset. */
static bool za_sse_dispatch(struct za_sse *s)
{
    bool ok = true;
    if (s->has_data && s->pushed < s->max_events) {
        struct json_value ev, val;
        json_init(&ev);
        json_set_object(&ev);
        ok = (s->id ? json_push_kv_str(&ev, "id", s->id) : true) &&
             json_push_kv_str(&ev, "event", s->name ? s->name : "message");
        if (ok) {
            json_init(&val);
            ok = json_read(&val, s->data, s->data_len)
                ? json_push_kv(&ev, "data", &val)
                : json_push_kv_str(&ev, "data", s->data);
            json_free(&val);
        }
        ok = ok && json_push_back(s->events, &ev);
        json_free(&ev);
        s->pushed++;
        if (!ok)
            za_fail(s->reply, ZCL_COMMAND_EXIT_INTERNAL, "API_INTERNAL",
                    "parse", false, "one event could not be recorded", "retry");
    }
    s->id = NULL;
    s->name = NULL;
    s->data_len = 0;
    s->has_data = false;
    return ok;
}

/* One complete line [ls, le): le is the '\n' position, which becomes the
 * in-place NUL; a trailing '\r' is stripped the same way. Comment lines
 * start with ':', a blank line dispatches, and every field carries its
 * value after the colon. */
static bool za_sse_line(struct za_sse *s, size_t ls, size_t le)
{
    s->raw[le] = '\0';
    if (le > ls && s->raw[le - 1] == '\r')
        s->raw[le - 1] = '\0';
    const char *line = s->raw + ls;
    if (line[0] == '\0')
        return za_sse_dispatch(s);
    if (line[0] == ':')
        return true; /* comment line, such as a keepalive */
    if (strncmp(line, "id:", 3) == 0)
        s->id = za_sse_value(line + 3);
    else if (strncmp(line, "event:", 6) == 0)
        s->name = za_sse_value(line + 6);
    else if (strncmp(line, "data:", 5) == 0)
        return za_sse_data(s, za_sse_value(line + 5));
    return true; /* any other field name is ignored */
}

/* Feed the bytes received so far: every terminated line from the pending
 * line start up to total is one line; once the budget is met, no further
 * line is parsed, so trailing bytes cannot fail the call. */
static bool za_sse_feed(struct za_sse *s, size_t total)
{
    for (size_t i = s->line_at; i < total && s->pushed < s->max_events; i++) {
        if (s->raw[i] != '\n')
            continue;
        if (!za_sse_line(s, s->line_at, i))
            return false;
        s->line_at = i + 1;
    }
    return true;
}

/* Locate the header block once: the first "\r\n\r\n" bounds it. The
 * search keeps a cursor so a separator straddling two reads is found. */
static void za_sse_locate_head(struct za_sse *s, size_t *searched, size_t total)
{
    if (s->head != 0)
        return;
    size_t at = *searched > 3 ? *searched - 3 : 0;
    for (size_t i = at; i + 4 <= total; i++) {
        if (memcmp(s->raw + i, "\r\n\r\n", 4) == 0) {
            s->head = i + 4;
            s->line_at = s->head;
            return;
        }
    }
    *searched = total;
}

/* Stop at max_events or a clean EOF. Errors and the 2 MiB cap fail closed. */
static bool za_sse_exchange(platform_socket_t fd, const char *req,
                            size_t len, struct za_sse *s, struct za_http *h,
                            struct zcl_command_reply *reply)
{
    h->raw = zcl_reply_alloc(reply, ZA_WIRE_MAX + 1, "ops.api.stream");
    if (!h->raw) {
        za_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "API_INTERNAL", "exchange", false,
                "the response buffer could not be allocated", "retry");
        return false;
    }
    if (platform_socket_set_send_timeout(fd, ZA_IO_MS) != 0 ||
        platform_socket_set_receive_timeout(fd, ZA_IO_MS) != 0 ||
        !platform_socket_send_all(fd, req, len)) {
        za_fail(reply, ZCL_COMMAND_EXIT_TRANSIENT, "API_TRANSPORT", "exchange",
                true, "the request could not be delivered to the node",
                "check that the node is running and its API listener answers");
        return false;
    }
    size_t total = 0, searched = 0;
    s->raw = h->raw;
    while (total + 1 < ZA_WIRE_MAX) {
        int got = platform_socket_receive(fd, h->raw + total,
                                          ZA_WIRE_MAX - total - 1);
        if (got < 0) {
            za_fail(reply, ZCL_COMMAND_EXIT_TRANSIENT, "API_TRANSPORT", "read",
                    true, "reading the node response failed or timed out",
                    "retry; if it repeats, check the node's API listener");
            return false;
        }
        if (got == 0)
            break; /* the peer closed cleanly */
        total += (size_t)got;
        za_sse_locate_head(s, &searched, total);
        if (s->head == 0)
            continue; /* the header block is still incomplete */
        if (!za_sse_feed(s, total))
            return false;
        if (s->pushed >= s->max_events)
            break; /* enough events parsed; no more bytes are needed */
    }
    h->raw[total] = '\0';
    h->raw_len = total;
    if (total + 1 >= ZA_WIRE_MAX) {
        za_fail(reply, ZCL_COMMAND_EXIT_FAILED, "API_RESPONSE_TOO_LARGE", "read",
                false, "the response exceeded the 2 MiB read bound",
                "narrow the query; the node's HTTP listener serves it in full");
        return false;
    }
    if (!za_parse_http(h)) {
        za_fail(reply, ZCL_COMMAND_EXIT_TRANSIENT, "API_BAD_RESPONSE", "parse",
                true, "the node's answer was not a parseable HTTP response",
                "retry; if it repeats, check the node's API listener");
        return false;
    }
    return true;
}

/* One STREAM exchange over a connected socket: build, send, read, close. */
static bool za_sse_wire(platform_socket_t fd, const struct za_call *c,
                        bool unix_wire, const char *auth, struct za_sse *s,
                        struct za_http *h, struct zcl_command_reply *reply)
{
    char *req = zcl_reply_alloc(reply, ZA_SSE_REQ_MAX, "ops.api.stream.request");
    size_t len = req ? za_sse_request(c, unix_wire, auth, req, ZA_SSE_REQ_MAX) : 0;
    if (len == 0) {
        if (req)
            memory_cleanse(req, ZA_SSE_REQ_MAX);
        za_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "API_INTERNAL", "build", false,
                "the stream request could not be built within its bounds",
                "retry with a shorter path");
        platform_socket_close(fd);
        return false;
    }
    bool ok = za_sse_exchange(fd, req, len, s, h, reply);
    memory_cleanse(req, len);
    platform_socket_close(fd);
    return ok;
}

/* One STREAM roundtrip: the unix socket first (POSIX, cookie-free), then
 * loopback TCP with the caller's auth line; a connected unix socket whose
 * exchange failed is terminal, exactly as for GET/POST. */
bool za_sse_roundtrip(const struct za_call *c, const char *auth,
                      struct za_http *h, struct json_value *events,
                      bool *unix_wire, struct zcl_command_reply *reply)
{
    struct za_sse s;
    memset(&s, 0, sizeof(s));
    s.events = events;
    s.reply = reply;
    s.max_events = (size_t)(c->max_events > 0 ? c->max_events : 3);
    s.data = zcl_reply_alloc(reply, ZA_SSE_DATA_MAX, "ops.api.stream.data");
    if (!s.data) {
        za_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "API_INTERNAL", "alloc", false,
                "the event data buffer could not be allocated", "retry");
        return false;
    }
#if !defined(_WIN32)
    {
        platform_socket_t fd = za_dial_unix(c->datadir);
        if (fd != PLATFORM_SOCKET_INVALID) {
            *unix_wire = true;
            return za_sse_wire(fd, c, true, NULL, &s, h, reply);
        }
    }
#endif
    platform_socket_t fd = za_dial_tcp(c->port);
    if (fd == PLATFORM_SOCKET_INVALID) {
        za_fail(reply, ZCL_COMMAND_EXIT_TRANSIENT, "API_UNREACHABLE", "dial", true,
                c->port > 0 ? "no node answered on 127.0.0.1 and no api.sock connected"
                            : "no rpc port is configured and no api.sock connected",
                "start the node, or pass --datadir and --rpc_port");
        return false;
    }
    *unix_wire = false;
    return za_sse_wire(fd, c, false, auth, &s, h, reply);
}

/* The zcl.ops_api.v1 STREAM success reply: body is the parsed event
 * array, and the reply budget check mirrors the GET/POST emission. */
void za_sse_emit(struct zcl_command_reply *reply, const struct za_call *c,
                 const struct za_http *h, struct json_value *events,
                 bool unix_wire)
{
    json_set_object(&reply->data);
    reply->error.mutated = false; /* STREAM reads; it never writes */
    bool ok = json_push_kv_str(&reply->data, "schema", "zcl.ops_api.v1") &&
              json_push_kv_str(&reply->data, "transport",
                               unix_wire ? "unix_socket" : "loopback_tcp") &&
              json_push_kv_int(&reply->data, "http_status", h->status) &&
              json_push_kv_str(&reply->data, "method", c->method) &&
              json_push_kv_str(&reply->data, "path", c->path) &&
              json_push_kv(&reply->data, "body", events);
    if (!ok) {
        json_free(&reply->data);
        json_init(&reply->data);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "API_INTERNAL",
                               "emit", false, false,
                               "the reply could not be built", "retry");
    } else if (json_write(&reply->data, NULL, 0) >= ZA_EMIT_MAX) {
        json_free(&reply->data);
        json_init(&reply->data);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED, "API_BODY_TOO_LARGE",
                               "emit", false, false,
                               "the response body does not fit the reply budget",
                               "lower --max_events or use the node's listener");
    }
}
