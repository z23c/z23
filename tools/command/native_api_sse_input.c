/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: ops.api STREAM input contract. Fail-closed before any socket:
 * max_events, last_event_id and event are valid with STREAM only. The
 * wire reader lives in native_api_sse.c. */
#include "command/native_api_transport.h"
#include "json/json.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static_assert(ZA_EVENT_MAX == 32,
              "ops.api event bound shared with command_registry_input_types.c");

static void za_fail(struct zcl_command_reply *reply, enum zcl_command_exit code,
                    const char *err, const char *phase, bool retryable,
                    const char *message, const char *hint)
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

static bool za_sse_event_char(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
}

/* event: 1..32 bytes of [a-zA-Z0-9._-]. A numeric token the CLI typed as
 * a JSON integer is rendered back to its decimal form, then checked. */
static bool za_sse_event_text(const char *text, struct za_call *c)
{
    size_t n = text ? strlen(text) : 0;
    if (n == 0 || n > ZA_EVENT_MAX)
        return false;
    for (size_t i = 0; i < n; i++)
        if (!za_sse_event_char((unsigned char)text[i]))
            return false;
    memcpy(c->event_filter, text, n + 1);
    return true;
}

static bool za_sse_event_set(const struct json_value *v, struct za_call *c)
{
    char digits[32];
    const char *text = v->type == JSON_STR ? json_get_str(v) : NULL;
    if (!text && v->type == JSON_INT) {
        if (snprintf(digits, sizeof(digits), "%lld",
                     (long long)json_get_int(v)) >= (int)sizeof(digits))
            return false;
        text = digits;
    }
    return za_sse_event_text(text, c);
}

/* STREAM-only keys are refused on every other method before a socket. */
static bool za_sse_only_stream(struct zcl_command_reply *reply, bool stream,
                               const struct json_value *m,
                               const struct json_value *l,
                               const struct json_value *e)
{
    if (m && !stream)
        return za_sse_invalid(reply, "API_BAD_MAX_EVENTS",
                              "max_events is only valid with STREAM",
                              "z23 api STREAM /events --max_events=5");
    if (l && !stream)
        return za_sse_invalid(reply, "API_BAD_LAST_EVENT_ID",
                              "last_event_id is only valid with STREAM",
                              "z23 api STREAM /events --last_event_id=41");
    if (e && !stream)
        return za_sse_invalid(reply, "API_BAD_EVENT",
                              "event is only valid with STREAM",
                              "z23 api STREAM /events --event=chain");
    return true;
}

/* max_events is an integer 1..100 (default 3). last_event_id is 1..64
 * printable ASCII bytes. event is the optional client-side type filter. */
bool za_sse_input_set(const struct json_value *in,
                      struct zcl_command_reply *reply, struct za_call *c)
{
    bool stream = strcmp(c->method, "STREAM") == 0;
    const struct json_value *m = NULL;
    const struct json_value *l = NULL;
    const struct json_value *e = NULL;
    if (in) {
        m = json_get(in, "max_events");
        l = json_get(in, "last_event_id");
        e = json_get(in, "event");
    }
    if (!za_sse_only_stream(reply, stream, m, l, e))
        return false;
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
    if (e && !za_sse_event_set(e, c))
        return za_sse_invalid(reply, "API_BAD_EVENT",
                              "event must be 1..32 characters of "
                              "[a-zA-Z0-9._-]",
                              "z23 api STREAM /events --event=chain");
    return true;
}
