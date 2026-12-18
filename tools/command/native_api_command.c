/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: ops.api -- the zero-quote native REST client for the local node's
 * /api/v1 surface. This half owns the policy: input validation (fail-closed
 * before any socket), the auth decision (Z23_CAP bearer, .cookie basic,
 * cookie-free public GET with one 401 retry -- each secret read once and
 * cleansed immediately), and the GET/POST reply emission. The wire
 * mechanics live in native_api_transport.c; the STREAM (SSE) wire path
 * and emission live in native_api_sse.c, and its input contract lives in
 * native_api_sse_input.c. */

#include "command/native_command.h"
#include "command/native_api_transport.h"
#include "base/cleanse.h"
#include "controllers/rpc_client.h"
#include "encoding/utilstrencodings.h"
#include "json/json.h"
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZA_COOKIE_MAX 512
#define ZA_B64_MAX 768
#define ZA_CAP_MAX 256
#define ZA_DATADIR_MAX 480
#define ZA_HEADER_MAX 832

static void za_fail(struct zcl_command_reply *reply, enum zcl_command_exit code,
                    const char *err, const char *phase, bool retryable,
                    const char *message, const char *hint)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, code, err, phase,
                           retryable, false, message, hint);
}

static bool za_invalid(struct zcl_command_reply *reply, const char *err,
                       const char *message, const char *hint)
{
    za_fail(reply, ZCL_COMMAND_EXIT_INVALID, err, "normalize", false, message, hint);
    return false;
}

static const char *za_str(const struct json_value *in, const char *key)
{
    const struct json_value *v = in ? json_get(in, key) : NULL;
    return v && v->type == JSON_STR ? json_get_str(v) : NULL;
}

/* GET is the default; GET, POST and STREAM exist, case-insensitively. */
static bool za_method_set(struct za_call *c, const char *method)
{
    if (!method || !method[0]) {
        memcpy(c->method, "GET", 4);
        return true;
    }
    size_t i = 0;
    for (; method[i] && i < sizeof(c->method) - 1; i++)
        c->method[i] = (char)toupper((unsigned char)method[i]);
    c->method[i] = '\0';
    if (method[i])
        return false;
    return strcmp(c->method, "GET") == 0 || strcmp(c->method, "POST") == 0 ||
           strcmp(c->method, "STREAM") == 0;
}

/* One request path: leading '/', printable ASCII only (no space, CR, LF or
 * control bytes, so nothing can escape the request line), and /api/v1 is
 * prefixed onto every path that does not already carry it. */
static bool za_path_set(struct za_call *c, const char *path)
{
    if (!path || path[0] != '/' || strlen(path) >= ZA_PATH_MAX)
        return false;
    for (size_t i = 0; path[i]; i++)
        if ((unsigned char)path[i] < 0x21u || (unsigned char)path[i] > 0x7eu)
            return false;
    bool prefixed = strcmp(path, "/api/v1") == 0 || strncmp(path, "/api/v1/", 8) == 0;
    int wrote = prefixed ? snprintf(c->path, sizeof(c->path), "%s", path)
                         : snprintf(c->path, sizeof(c->path), "/api/v1%s", path);
    return wrote > 0 && (size_t)wrote < sizeof(c->path);
}

/* The POST body: verbatim JSON text or one JSON object serialized cleanly. */
static bool za_body_set(const struct zcl_command_request *request,
                        struct zcl_command_reply *reply, struct za_call *c)
{
    const struct json_value *b = request->input ? json_get(request->input, "body") : NULL;
    if (!b)
        return true;
    const char *text = b->type == JSON_STR ? json_get_str(b) : NULL;
    size_t need = text ? strlen(text) : (b->type == JSON_OBJ ? json_write(b, NULL, 0) : 0);
    if (strcmp(c->method, "POST") != 0 || need == 0 || need > ZA_BODY_MAX)
        return za_invalid(reply, "API_BAD_BODY",
                          "body must be non-empty JSON text or an object, on POST only, at most 65536 bytes",
                          "z23 api POST /board/posts --body='{\"room\":\"contrib\"}'");
    c->body = zcl_reply_alloc(reply, need + 1, "ops.api.body");
    if (!c->body)
        return za_invalid(reply, "API_INTERNAL", "the request body could not be allocated", "retry");
    if (text)
        memcpy(c->body, text, need + 1);
    else if (json_write(b, c->body, need + 1) != need)
        return za_invalid(reply, "API_INTERNAL", "the request body could not be serialized", "retry");
    c->body_len = need;
    return true;
}

/* An idempotency token is 1..128 printable ASCII bytes; printable excludes
 * space, so no byte can end a header line early. */
static bool za_idem_set(const struct json_value *in, struct za_call *c)
{
    const char *key = za_str(in, "idempotency_key");
    if (!key)
        return true;
    size_t n = strlen(key);
    if (n == 0 || n > ZA_KEY_MAX)
        return false;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)key[i] < 0x21u || (unsigned char)key[i] > 0x7eu)
            return false;
    c->idem = key;
    return true;
}

static bool za_target_set(const struct json_value *in,
                          struct zcl_command_reply *reply, struct za_call *c)
{
    const char *datadir = za_str(in, "datadir");
    if ((!datadir || !datadir[0]) && node_rpc_client_datadir()[0])
        datadir = node_rpc_client_datadir();
    if (!datadir || !datadir[0] || strlen(datadir) >= ZA_DATADIR_MAX)
        return za_invalid(reply, "API_BAD_DATADIR",
                          "no usable datadir: pass datadir or run through z23 with --datadir",
                          "z23 api GET /status --datadir=<node datadir>");
    const struct json_value *port = json_get(in, "rpc_port");
    int64_t want = port && port->type == JSON_INT ? json_get_int(port) : 0;
    if (want == 0)
        want = node_rpc_client_port();
    if (want < 0 || want > 65535)
        return za_invalid(reply, "API_BAD_PORT",
                          "rpc_port must be 0..65535 (0 selects the node's configured port)",
                          "z23 api GET /status --rpc_port=8332");
    c->datadir = datadir;
    c->port = (int)want;
    return true;
}

static bool za_input_parse(const struct zcl_command_request *request,
                           struct zcl_command_reply *reply, struct za_call *c)
{
    const struct json_value *in = request->input;
    const char *method = za_str(in, "method");
    const char *path = za_str(in, "path");
    /* `z23 api /status`: a lone path word lands in the method slot first. */
    if (method && !path && method[0] == '/') {
        path = method;
        method = NULL;
    }
    if (!za_method_set(c, method))
        return za_invalid(reply, "API_BAD_METHOD",
                          "method must be GET, POST or STREAM (GET is the default)",
                          "z23 api POST /board/posts --body='{\"room\":\"contrib\"}'");
    if (!za_path_set(c, path))
        return za_invalid(reply, "API_BAD_PATH",
                          "path must start with / and hold printable ASCII bytes only",
                          "z23 api GET /board/posts?limit=5");
    if (!za_body_set(request, reply, c))
        return false;
    if (!za_idem_set(in, c))
        return za_invalid(reply, "API_BAD_IDEMPOTENCY_KEY",
                          "idempotency_key must be 1..128 printable ASCII bytes",
                          "z23 api POST /board/posts --idempotency_key=build-42");
    if (c->idem && strcmp(c->method, "POST") != 0)
        return za_invalid(reply, "API_KEY_NOT_POST",
                          "idempotency_key is forwarded with POST requests only",
                          "omit idempotency_key or use POST");
    if (!za_sse_input_set(in, reply, c))
        return false;
    return za_target_set(in, reply, c);
}

/* Z23_CAP wins when it names a well-formed zcap1_ token; anything else is
 * ignored rather than emitted, so no env value can inject header bytes. */
static bool za_bearer_header(char *out, size_t cap)
{
    char line[ZA_HEADER_MAX];
    const char *token = getenv("Z23_CAP");
    if (!token || strncmp(token, "zcap1_", 6) != 0)
        return false;
    size_t n = strlen(token);
    if (n < 7 || n > ZA_CAP_MAX)
        return false;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)token[i] < 0x21u || (unsigned char)token[i] > 0x7eu)
            return false;
    int wrote = snprintf(line, sizeof(line), "Authorization: Bearer %s\r\n", token);
    bool ok = wrote > 0 && (size_t)wrote < sizeof(line) && (size_t)wrote < cap;
    if (ok)
        memcpy(out, line, (size_t)wrote + 1);
    memory_cleanse(line, sizeof(line));
    return ok;
}

/* Basic auth from <datadir>/.cookie (user:pass), base64-encoded with the
 * shared encoder; the cookie and its encoding are cleansed immediately. */
static bool za_cookie_header(const char *datadir, char *out, size_t cap)
{
    char path[ZA_DATADIR_MAX + 16];
    char cookie[ZA_COOKIE_MAX];
    char b64[ZA_B64_MAX];
    char line[ZA_HEADER_MAX];
    size_t n = 0;
    bool ok = snprintf(path, sizeof(path), "%s/.cookie", datadir) < (int)sizeof(path) &&
              node_rpc_client_read_file(path, cookie, sizeof(cookie) - 1, &n);
    if (ok) {
        cookie[n] = '\0';
        char *cut = strchr(cookie, '\n');
        if (cut)
            *cut = '\0';
        size_t len = strlen(cookie);
        if (len > 0 && cookie[len - 1] == '\r')
            cookie[--len] = '\0';
        size_t encoded = len > 0
            ? EncodeBase64((const unsigned char *)cookie, len, b64, sizeof(b64)) : 0;
        ok = encoded >= 4;
        if (ok) {
            int wrote = snprintf(line, sizeof(line), "Authorization: Basic %s\r\n", b64);
            ok = wrote > 0 && (size_t)wrote < sizeof(line) && (size_t)wrote < cap;
            if (ok)
                memcpy(out, line, (size_t)wrote + 1);
        }
    }
    memory_cleanse(cookie, sizeof(cookie));
    memory_cleanse(b64, sizeof(b64));
    memory_cleanse(line, sizeof(line));
    return ok;
}

/* Cookie-free by design: bearer from Z23_CAP, basic from .cookie for POST,
 * and nothing at all for a public GET (the 401 retry reads the cookie only
 * after the node actually answers 401, and cleanses it immediately). */
static void za_auth_plan(const struct za_call *c, char *auth)
{
    auth[0] = '\0';
    if (za_bearer_header(auth, ZA_HEADER_MAX))
        return;
    if (strcmp(c->method, "POST") == 0)
        (void)za_cookie_header(c->datadir, auth, ZA_HEADER_MAX);
}

static void za_emit(struct zcl_command_reply *reply, const struct za_call *c,
                    const struct za_http *h, bool unix_wire)
{
    struct json_value body;
    json_init(&body);
    bool parsed = h->body_len > 0 && json_read(&body, h->body, h->body_len) &&
                  body.type != JSON_NULL;
    json_set_object(&reply->data);
    reply->error.mutated = strcmp(c->method, "POST") == 0;
    bool ok = json_push_kv_str(&reply->data, "schema", "zcl.ops_api.v1") &&
              json_push_kv_str(&reply->data, "transport",
                               unix_wire ? "unix_socket" : "loopback_tcp") &&
              json_push_kv_int(&reply->data, "http_status", h->status) &&
              json_push_kv_str(&reply->data, "method", c->method) &&
              json_push_kv_str(&reply->data, "path", c->path) &&
              (parsed ? json_push_kv(&reply->data, "body", &body)
                      : json_push_kv_str(&reply->data, "body", h->body));
    json_free(&body);
    if (!ok) {
        json_free(&reply->data);
        json_init(&reply->data);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "API_INTERNAL", "emit",
                               false, strcmp(c->method, "POST") == 0,
                               "the reply could not be built", "retry");
    } else if (json_write(&reply->data, NULL, 0) >= ZA_EMIT_MAX) {
        json_free(&reply->data);
        json_init(&reply->data);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED, "API_BODY_TOO_LARGE", "emit",
                               false, strcmp(c->method, "POST") == 0,
                               "the response body does not fit this command's reply budget",
                               "narrow the query or use the node's HTTP listener directly");
    }
}

/* Parses the answer body as a JSON object and lifts the node's error
 * fields: the message text ("error" or "message", never empty), a machine
 * "code", and an operator "hint". doc is caller-owned and must be freed by
 * the caller; the returned pointers point into it. */
static bool za_error_fields(const struct za_http *h, struct json_value *doc,
                            const char **text, const char **code, const char **hint)
{
    *text = *code = *hint = NULL;
    if (h->body_len == 0 || !json_read(doc, h->body, h->body_len) ||
        doc->type != JSON_OBJ)
        return false;
    *text = za_str(doc, "error");
    if (!*text || !(*text)[0])
        *text = za_str(doc, "message");
    if (*text && !(*text)[0])
        *text = NULL;
    *code = za_str(doc, "code");
    *hint = za_str(doc, "hint");
    return true;
}

static void za_http_fail(struct zcl_command_reply *reply, const struct za_call *c,
                         const struct za_http *h)
{
    struct json_value doc;
    char message[192], evidence[256];
    const char *text, *code, *hint;
    json_init(&doc);
    (void)za_error_fields(h, &doc, &text, &code, &hint);
    const char *detail = text ? text : code;
    (void)snprintf(message, sizeof(message), "HTTP %d from %s %s%s%s", h->status,
                   c->method, c->path, detail ? ": " : "", detail ? detail : "");
    (void)snprintf(evidence, sizeof(evidence), "HTTP %d%s%s", h->status,
                   hint ? "; " : "", hint ? hint : "");
    enum zcl_command_status status = ZCL_COMMAND_STATUS_FAILED;
    enum zcl_command_exit code_out = ZCL_COMMAND_EXIT_FAILED;
    bool retryable = false;
    if (h->status == 401 || h->status == 403) {
        status = ZCL_COMMAND_STATUS_BLOCKED;
        code_out = ZCL_COMMAND_EXIT_DENIED;
    } else if (h->status == 429 || h->status >= 500) {
        code_out = ZCL_COMMAND_EXIT_TRANSIENT;
        retryable = true;
    }
    zcl_command_reply_fail(reply, status, code_out, "API_HTTP_ERROR", "http",
                           retryable, strcmp(c->method, "POST") == 0 && h->status >= 500,
                           message, evidence);
    json_free(&doc);
}

/* The cookie-free GET 401 retry: exactly once, and only when the first
 * attempt carried no auth, the method is GET, and <datadir>/.cookie is
 * readable (its bytes are cleansed immediately after the header is built). */
static bool za_retry_once(struct za_call *c, struct za_http *h, const char *auth,
                          struct zcl_command_reply *reply)
{
    char retry[ZA_HEADER_MAX];
    if (h->status != 401 || auth[0] != '\0' || strcmp(c->method, "GET") != 0)
        return true;
    retry[0] = '\0';
    bool ok = true;
    if (za_cookie_header(c->datadir, retry, sizeof retry))
        ok = za_tcp_roundtrip(c, retry, h, reply);
    memory_cleanse(retry, sizeof(retry));
    return ok;
}

/* STREAM is terminal: the SSE path owns dial, parse and emission, and a
 * non-2xx answer fails through the same za_http_fail as GET and POST. */
static bool za_stream_dispatch(struct za_call *c, char *auth, struct za_http *h,
                               bool *unix_wire, struct zcl_command_reply *reply)
{
    struct json_value events;
    if (strcmp(c->method, "STREAM") != 0)
        return false;
    json_init(&events);
    json_set_array(&events);
    if (za_sse_roundtrip(c, auth[0] ? auth : NULL, h, &events, unix_wire, reply)) {
        if (h->status >= 200 && h->status < 300)
            za_sse_emit(reply, c, h, &events, *unix_wire);
        else
            za_http_fail(reply, c, h);
    }
    json_free(&events);
    return true;
}

void zcl_native_handle_ops_api(const struct zcl_command_request *request,
                               struct zcl_command_reply *reply)
{
    struct za_call c = {0};
    struct za_http h = {0};
    char auth[ZA_HEADER_MAX];
    bool unix_wire = false, answered = false;
    auth[0] = '\0';
    if (!request || !reply)
        return;
    if (!za_input_parse(request, reply, &c))
        return;
    za_auth_plan(&c, auth);
    if (za_stream_dispatch(&c, auth, &h, &unix_wire, reply))
        goto cleanup;
#if !defined(_WIN32)
    {
        bool dialed = false;
        if (za_unix_roundtrip(&c, &h, reply, &dialed))
            answered = unix_wire = true;
        else if (dialed)
            goto cleanup; /* the socket connected; its failure is terminal */
    }
#endif
    if (!answered &&
        (!za_tcp_roundtrip(&c, auth[0] ? auth : NULL, &h, reply) ||
         !za_retry_once(&c, &h, auth, reply)))
        goto cleanup;
    if (h.status >= 200 && h.status < 300)
        za_emit(reply, &c, &h, unix_wire);
    else
        za_http_fail(reply, &c, &h);
cleanup:
    memory_cleanse(auth, sizeof(auth));
}
