/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: ops.api against real mock listeners -- an AF_UNIX api.sock and a
 * loopback TCP listener -- proving transport priority, header shape, the
 * cookie-free 401 retry, prefixing, and fail-closed input validation. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "test/test_core.h"
#include "command/native_command.h"
#include "config/command_catalog.h"
#include "encoding/utilstrencodings.h"
#include "json/json.h"
#include "platform/temp_directory.h"
#include <stdio.h>
#include <string.h>

#if defined(__linux__) || defined(__APPLE__)
#include <stdarg.h>
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define ZAM_CONNECTIONS 4
#define ZAM_REQUEST_MAX 8192
#define ZAM_POLL_MS 2000

#define ZAM_R200 "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" \
                 "Connection: close\r\n\r\n{\"ok\":true,\"height\":12345}"
#define ZAM_R201 "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n" \
                 "Connection: close\r\n\r\n{\"post_id\":77}"
#define ZAM_R401 "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n" \
                 "Connection: close\r\n\r\n{\"error\":\"cookie required\"}"
#define ZAM_R404 "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n" \
                 "Connection: close\r\n\r\n" \
                 "{\"error\":\"no such resource\",\"code\":\"not_found\"," \
                 "\"hint\":\"GET /api/v1 lists the resources\"}"
/* A text/event-stream answer: a comment line to ignore, an id-carrying
 * LF-framed event, a CRLF-framed event without id, and a raw-text data
 * payload, so both blank-line forms and both data parses are proven. */
#define ZAM_SSE200 "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n" \
                   "Connection: close\r\n\r\n" \
                   ": keepalive\n\n" \
                   "id: 41\nevent: status\ndata: {\"height\":12345}\n\n" \
                   "event: chain\r\ndata: {\"blocks\":99}\r\n\r\n" \
                   "event: wallet\ndata: syncing\n\n"
/* Interleaved status and wallet frames around chain, so a client filter
 * has to keep reading past events it will not return. */
#define ZAM_SSE_MIXED "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n" \
                      "Connection: close\r\n\r\n" \
                      "event: status\ndata: {\"n\":1}\n\n" \
                      "event: chain\ndata: {\"blocks\":1}\n\n" \
                      "event: wallet\ndata: {\"n\":1}\n\n" \
                      "event: chain\ndata: {\"blocks\":2}\n\n" \
                      "event: status\ndata: {\"n\":2}\n\n" \
                      "event: chain\ndata: {\"blocks\":3}\n\n"
/* No event field: the SSE default type is message. */
#define ZAM_SSE_MESSAGE "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n" \
                        "Connection: close\r\n\r\n" \
                        ": keepalive\n\n" \
                        "data: {\"ok\":true}\n\n" \
                        "event: status\ndata: {\"n\":9}\n\n"

struct zam_server {
    int listener;
    int family; /* AF_INET or AF_UNIX */
    uint16_t port;
    char sock_path[PLATFORM_TEMP_PATH_MAX];
    const char *responses[ZAM_CONNECTIONS];
    int responses_n;
    char requests[ZAM_CONNECTIONS][ZAM_REQUEST_MAX];
    int accepted;
    pthread_t thread;
};

static struct zam_server g_unix;
static struct zam_server g_tcp;
static struct zcl_command_reply g_reply;
static char g_dir_sock[PLATFORM_TEMP_PATH_MAX];
static char g_dir_plain[PLATFORM_TEMP_PATH_MAX];

static bool zam_write_all(int fd, const char *data, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, data + sent, len - sent);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        sent += (size_t)n;
    }
    return true;
}

/* Request Content-Length via strtoll with the ERANGE check; -1 absent. */
static long long zam_content_length(const char *req, size_t len)
{
    static const char needle[] = "content-length:";
    for (size_t i = 0; i + sizeof(needle) - 1 <= len; i++) {
        if (strncasecmp(req + i, needle, sizeof(needle) - 1) != 0)
            continue;
        char *end = NULL;
        errno = 0;
        long long value = strtoll(req + i + sizeof(needle) - 1, &end, 10);
        if (errno == ERANGE || !end || value < 0)
            return -1;
        return value;
    }
    return -1;
}

/* Reads one full request: the header block plus its Content-Length body. */
static ssize_t zam_read_request(int fd, char *buf, size_t cap)
{
    size_t used = 0;
    while (used + 1 < cap) {
        ssize_t n = read(fd, buf + used, cap - 1 - used);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        used += (size_t)n;
        buf[used] = '\0';
        const char *sep = strstr(buf, "\r\n\r\n");
        if (sep) {
            long long want = zam_content_length(buf, used);
            size_t head = (size_t)(sep - buf) + 4;
            if (want <= 0 || used >= head + (size_t)want)
                break;
        }
    }
    return (ssize_t)used;
}

static void *zam_serve(void *opaque)
{
    struct zam_server *s = opaque;
    while (s->accepted < s->responses_n) {
        struct pollfd ready = {.fd = s->listener, .events = POLLIN};
        if (poll(&ready, 1, ZAM_POLL_MS) <= 0)
            break;
        int fd = accept(s->listener, NULL, NULL);
        if (fd < 0)
            break;
        char buf[ZAM_REQUEST_MAX];
        ssize_t got = zam_read_request(fd, buf, sizeof(buf));
        if (got <= 0)
            got = 0;
        int slot = s->accepted;
        if (slot < ZAM_CONNECTIONS)
            snprintf(s->requests[slot], ZAM_REQUEST_MAX, "%.*s", (int)got, buf);
        if (slot < ZAM_CONNECTIONS && s->responses[slot])
            (void)!zam_write_all(fd, s->responses[slot], strlen(s->responses[slot]));
        close(fd);
        s->accepted++;
    }
    return NULL;
}

static void zam_script(struct zam_server *s, int family,
                       const char *const *responses, int count)
{
    memset(s, 0, sizeof(*s));
    s->family = family;
    s->responses_n = count > ZAM_CONNECTIONS ? ZAM_CONNECTIONS : count;
    for (int i = 0; i < s->responses_n; i++)
        s->responses[i] = responses[i];
}

static bool zam_listen_tcp(struct zam_server *s)
{
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    s->listener = socket(AF_INET, SOCK_STREAM, 0);
    return s->listener >= 0 &&
           bind(s->listener, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
           listen(s->listener, 4) == 0 &&
           getsockname(s->listener, (struct sockaddr *)&addr, &len) == 0 &&
           (s->port = ntohs(addr.sin_port)) != 0;
}

static bool zam_listen_unix(struct zam_server *s, const char *datadir)
{
    struct sockaddr_un addr;
    if (snprintf(s->sock_path, sizeof(s->sock_path), "%s/api.sock", datadir) >=
        (int)sizeof(s->sock_path))
        return false;
    unlink(s->sock_path);
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t n = strlen(s->sock_path);
    if (n >= sizeof(addr.sun_path))
        return false;
    memcpy(addr.sun_path, s->sock_path, n + 1);
    s->listener = socket(AF_UNIX, SOCK_STREAM, 0);
    return s->listener >= 0 &&
           bind(s->listener, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
           listen(s->listener, 4) == 0;
}

static bool zam_start(struct zam_server *s)
{
    return pthread_create(&s->thread, NULL, zam_serve, s) == 0;
}

static void zam_stop(struct zam_server *s)
{
    pthread_join(s->thread, NULL);
    close(s->listener);
    if (s->family == AF_UNIX)
        unlink(s->sock_path);
}

/* Invokes the real handler with one JSON input document. */
static bool zam_call(const char *input_json)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec = zcl_command_registry_find(reg, "ops.api", NULL);
    struct json_value input;
    json_init(&input);
    zcl_command_reply_init(&g_reply, "zcl.ops_api.v1");
    bool ok = spec && spec->handler &&
              json_read(&input, input_json, strlen(input_json)) &&
              input.type == JSON_OBJ;
    if (ok) {
        struct zcl_command_request request = {.spec = spec, .input = &input};
        spec->handler(&request, &g_reply);
    }
    json_free(&input);
    return ok;
}

static bool zam_callf(const char *fmt, ...)
{
    char input[1024];
    va_list args;
    va_start(args, fmt);
    int wrote = vsnprintf(input, sizeof(input), fmt, args);
    va_end(args);
    return wrote > 0 && (size_t)wrote < sizeof(input) && zam_call(input);
}

static bool zam_write_cookie(const char *datadir, const char *text)
{
    char path[PLATFORM_TEMP_PATH_MAX + 16];
    if (snprintf(path, sizeof(path), "%s/.cookie", datadir) >= (int)sizeof(path))
        return false;
    FILE *file = fopen(path, "w");
    if (!file)
        return false;
    fputs(text, file);
    return fclose(file) == 0;
}

static void zam_remove_cookie(const char *datadir)
{
    char path[PLATFORM_TEMP_PATH_MAX + 16];
    if (snprintf(path, sizeof(path), "%s/.cookie", datadir) < (int)sizeof(path))
        unlink(path);
}

/* One listener pair, both live: proves the unix socket is preferred by
 * asserting the TCP side never sees a connection. */
static bool zam_pair_start(const char *const *unix_responses, int unix_count,
                           const char *const *tcp_responses, int tcp_count)
{
    zam_script(&g_unix, AF_UNIX, unix_responses, unix_count);
    zam_script(&g_tcp, AF_INET, tcp_responses, tcp_count);
    return zam_listen_unix(&g_unix, g_dir_sock) && zam_start(&g_unix) &&
           zam_listen_tcp(&g_tcp) && zam_start(&g_tcp);
}

static void zam_pair_stop(void)
{
    zam_stop(&g_unix);
    zam_stop(&g_tcp);
}

static int zam_case_unix_preferred(void)
{
    int failures = 0;
    const char *ok[] = {ZAM_R200};
    if (!zam_pair_start(ok, 1, ok, 1)) {
        printf("ops.api unix-preferred... FAIL (listener setup)\n");
        return 1;
    }
    TEST_CASE("ops.api prefers api.sock, prefixes /api/v1, sends no auth header") {
        ASSERT(zam_callf("{\"method\":\"GET\",\"path\":\"/status\","
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_sock, g_tcp.port));
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "schema")), "zcl.ops_api.v1");
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "transport")), "unix_socket");
        ASSERT_EQ(json_get_int(json_get(&g_reply.data, "http_status")), 200);
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "method")), "GET");
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "path")), "/api/v1/status");
        ASSERT_EQ(json_get_int(json_get(json_get(&g_reply.data, "body"), "height")), 12345);
        ASSERT(strncmp(g_unix.requests[0], "GET /api/v1/status HTTP/1.1\r\n", 29) == 0);
        ASSERT(strstr(g_unix.requests[0], "Authorization:") == NULL);
        ASSERT(strstr(g_unix.requests[0], "Cookie:") == NULL);
        ASSERT_EQ(g_unix.accepted, 1);
        ASSERT_EQ(g_tcp.accepted, 0);
        zcl_command_reply_free(&g_reply);
    } TEST_END
    zam_pair_stop();
    return failures;
}

static int zam_case_tcp_fallback(void)
{
    int failures = 0;
    const char *ok[] = {ZAM_R200};
    zam_script(&g_tcp, AF_INET, ok, 1);
    if (!zam_listen_tcp(&g_tcp) || !zam_start(&g_tcp)) {
        printf("ops.api tcp-fallback... FAIL (listener setup)\n");
        return 1;
    }
    TEST_CASE("ops.api falls back to loopback TCP with the literal Host header") {
        char host[48];
        snprintf(host, sizeof(host), "Host: 127.0.0.1:%u\r\n", g_tcp.port);
        ASSERT(zam_callf("{\"method\":\"GET\",\"path\":\"/status\","
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_plain, g_tcp.port));
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "transport")), "loopback_tcp");
        ASSERT_EQ(json_get_int(json_get(&g_reply.data, "http_status")), 200);
        ASSERT_EQ(json_get_int(json_get(json_get(&g_reply.data, "body"), "height")), 12345);
        ASSERT(strncmp(g_tcp.requests[0], "GET /api/v1/status HTTP/1.1\r\n", 29) == 0);
        ASSERT(strstr(g_tcp.requests[0], host) != NULL);
        ASSERT(strstr(g_tcp.requests[0], "Authorization:") == NULL);
        ASSERT(strstr(g_tcp.requests[0], "Cookie:") == NULL);
        zcl_command_reply_free(&g_reply);
    } TEST_END
    zam_stop(&g_tcp);
    return failures;
}

static int zam_case_explicit_prefix(void)
{
    int failures = 0;
    const char *ok[] = {ZAM_R200};
    zam_script(&g_tcp, AF_INET, ok, 1);
    if (!zam_listen_tcp(&g_tcp) || !zam_start(&g_tcp)) {
        printf("ops.api explicit-prefix... FAIL (listener setup)\n");
        return 1;
    }
    TEST_CASE("ops.api keeps a path that already carries /api/v1") {
        ASSERT(zam_callf("{\"method\":\"GET\",\"path\":\"/api/v1/status\","
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_plain, g_tcp.port));
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "path")), "/api/v1/status");
        ASSERT(strncmp(g_tcp.requests[0], "GET /api/v1/status HTTP/1.1\r\n", 29) == 0);
        zcl_command_reply_free(&g_reply);
    } TEST_END
    zam_stop(&g_tcp);
    return failures;
}

static int zam_case_post_bearer(void)
{
    int failures = 0;
    const char *created[] = {ZAM_R201};
    zam_script(&g_tcp, AF_INET, created, 1);
    if (!zam_listen_tcp(&g_tcp) || !zam_start(&g_tcp)) {
        printf("ops.api post-bearer... FAIL (listener setup)\n");
        return 1;
    }
    TEST_CASE("ops.api POST sends JSON body, Idempotency-Key and Bearer Z23_CAP") {
        setenv("Z23_CAP", "zcap1_localtesttoken", 1);
        ASSERT(zam_callf("{\"method\":\"POST\",\"path\":\"/board/posts\","
                         "\"body\":{\"room\":\"contrib\",\"text\":\"hello\"},"
                         "\"idempotency_key\":\"build-42\","
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_plain, g_tcp.port));
        unsetenv("Z23_CAP");
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&g_reply.data, "http_status")), 201);
        ASSERT_EQ(json_get_int(json_get(json_get(&g_reply.data, "body"), "post_id")), 77);
        ASSERT(g_reply.error.mutated);
        ASSERT(strncmp(g_tcp.requests[0], "POST /api/v1/board/posts HTTP/1.1\r\n", 34) == 0);
        ASSERT(strstr(g_tcp.requests[0], "Content-Type: application/json\r\n") != NULL);
        ASSERT(strstr(g_tcp.requests[0], "\"room\":\"contrib\"") != NULL);
        ASSERT(strstr(g_tcp.requests[0], "\"text\":\"hello\"") != NULL);
        char length[32];
        snprintf(length, sizeof(length), "Content-Length: %zu\r\n",
                 strlen("{\"room\":\"contrib\",\"text\":\"hello\"}"));
        ASSERT(strstr(g_tcp.requests[0], length) != NULL);
        ASSERT(strstr(g_tcp.requests[0], "Idempotency-Key: build-42\r\n") != NULL);
        ASSERT(strstr(g_tcp.requests[0], "Authorization: Bearer zcap1_localtesttoken\r\n") != NULL);
        zcl_command_reply_free(&g_reply);
    } TEST_END
    zam_stop(&g_tcp);
    return failures;
}

static int zam_case_cookie_retry(void)
{
    int failures = 0;
    const char *retry[] = {ZAM_R401, ZAM_R200};
    zam_script(&g_tcp, AF_INET, retry, 2);
    if (!zam_listen_tcp(&g_tcp) || !zam_start(&g_tcp) ||
        !zam_write_cookie(g_dir_plain, "cookieuser:cookiepass\n")) {
        printf("ops.api cookie-retry... FAIL (setup)\n");
        return 1;
    }
    TEST_CASE("ops.api retries a cookie-free GET 401 once with Basic auth") {
        char b64[128];
        size_t n = EncodeBase64((const unsigned char *)"cookieuser:cookiepass",
                                strlen("cookieuser:cookiepass"), b64, sizeof(b64));
        ASSERT(n > 0);
        char basic[192];
        snprintf(basic, sizeof(basic), "Authorization: Basic %s\r\n", b64);
        ASSERT(zam_callf("{\"method\":\"GET\",\"path\":\"/status\","
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_plain, g_tcp.port));
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&g_reply.data, "http_status")), 200);
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "transport")), "loopback_tcp");
        ASSERT_EQ(g_tcp.accepted, 2);
        ASSERT(strstr(g_tcp.requests[0], "Authorization:") == NULL);
        ASSERT(strstr(g_tcp.requests[1], basic) != NULL);
        zcl_command_reply_free(&g_reply);
    } TEST_END
    zam_stop(&g_tcp);
    zam_remove_cookie(g_dir_plain);
    return failures;
}

static int zam_case_cookie_post(void)
{
    int failures = 0;
    const char *created[] = {ZAM_R201};
    zam_script(&g_tcp, AF_INET, created, 1);
    if (!zam_listen_tcp(&g_tcp) || !zam_start(&g_tcp) ||
        !zam_write_cookie(g_dir_plain, "cookieuser:cookiepass\n")) {
        printf("ops.api cookie-post... FAIL (setup)\n");
        return 1;
    }
    TEST_CASE("ops.api POST without Z23_CAP uses .cookie Basic auth") {
        ASSERT(zam_callf("{\"method\":\"POST\",\"path\":\"/board/posts\","
                         "\"body\":\"{\\\"room\\\":\\\"contrib\\\"}\","
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_plain, g_tcp.port));
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&g_reply.data, "http_status")), 201);
        ASSERT(g_reply.error.mutated);
        ASSERT(strstr(g_tcp.requests[0], "Authorization: Basic ") != NULL);
        ASSERT(strstr(g_tcp.requests[0], "Content-Type: application/json\r\n") != NULL);
        ASSERT(strstr(g_tcp.requests[0], "{\"room\":\"contrib\"}") != NULL);
        zcl_command_reply_free(&g_reply);
    } TEST_END
    zam_stop(&g_tcp);
    zam_remove_cookie(g_dir_plain);
    return failures;
}

static int zam_case_http_error(void)
{
    int failures = 0;
    const char *missing[] = {ZAM_R404};
    zam_script(&g_tcp, AF_INET, missing, 1);
    if (!zam_listen_tcp(&g_tcp) || !zam_start(&g_tcp)) {
        printf("ops.api http-error... FAIL (listener setup)\n");
        return 1;
    }
    TEST_CASE("ops.api fails a non-2xx answer with the HTTP status and error text") {
        ASSERT(zam_callf("{\"method\":\"GET\",\"path\":\"/nope\","
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_plain, g_tcp.port));
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT_STR_EQ(g_reply.error.code, "API_HTTP_ERROR");
        ASSERT(strstr(g_reply.error.message, "HTTP 404") != NULL);
        ASSERT(strstr(g_reply.error.message, "no such resource") != NULL);
        ASSERT_STR_EQ(g_reply.error.evidence, "HTTP 404; GET /api/v1 lists the resources");
        ASSERT(!g_reply.error.retryable);
        zcl_command_reply_free(&g_reply);
    } TEST_END
    zam_stop(&g_tcp);
    return failures;
}

static int zam_case_bad_path(void)
{
    int failures = 0;
    TEST_CASE("ops.api rejects a path that does not start with /") {
        ASSERT(zam_callf("{\"method\":\"GET\",\"path\":\"status\","
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_sock, g_tcp.port));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_PATH");
        zcl_command_reply_free(&g_reply);
    } TEST_END
    return failures;
}

static int zam_case_control_path(void)
{
    int failures = 0;
    TEST_CASE("ops.api rejects CR/LF and whitespace inside a path") {
        ASSERT(zam_call("{\"method\":\"GET\",\"path\":\"/a\\r\\nb\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_PATH");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"GET\",\"path\":\"/a b\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_PATH");
        zcl_command_reply_free(&g_reply);
    } TEST_END
    return failures;
}

static int zam_case_bad_method(void)
{
    int failures = 0;
    TEST_CASE("ops.api rejects a method outside GET and POST") {
        ASSERT(zam_callf("{\"method\":\"DELETE\",\"path\":\"/status\","
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_sock, g_tcp.port));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_METHOD");
        zcl_command_reply_free(&g_reply);
    } TEST_END
    return failures;
}

static int zam_case_get_body_or_key(void)
{
    int failures = 0;
    TEST_CASE("ops.api rejects GET with a body and GET with an idempotency key") {
        ASSERT(zam_call("{\"method\":\"GET\",\"path\":\"/status\",\"body\":\"{}\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_BODY");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"GET\",\"path\":\"/s\",\"idempotency_key\":\"k\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_KEY_NOT_POST");
        zcl_command_reply_free(&g_reply);
    } TEST_END
    return failures;
}

/* Joins the fail-closed listeners and proves none of the refused inputs
 * above ever opened a socket. */
static int zam_case_no_socket(void)
{
    int failures = 0;
    TEST_CASE("ops.api failed validation opened no socket") {
        ASSERT_EQ(g_unix.accepted, 0);
        ASSERT_EQ(g_tcp.accepted, 0);
        PASS();
    } TEST_END
    return failures;
}

static int zam_case_normalize(void)
{
    int failures = 0;
    const char *ok[] = {ZAM_R200, ZAM_R200};
    zam_script(&g_tcp, AF_INET, ok, 2);
    if (!zam_listen_tcp(&g_tcp) || !zam_start(&g_tcp)) {
        printf("ops.api normalize... FAIL (listener setup)\n");
        return 1;
    }
    TEST_CASE("ops.api normalizes a lowercase method and a lone path word") {
        ASSERT(zam_callf("{\"method\":\"get\",\"path\":\"/status\","
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_plain, g_tcp.port));
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "method")), "GET");
        ASSERT(strncmp(g_tcp.requests[0], "GET /api/v1/status HTTP/1.1\r\n", 29) == 0);
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_callf("{\"path\":\"/status\",\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_plain, g_tcp.port));
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "method")), "GET");
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "path")), "/api/v1/status");
        ASSERT_EQ(g_tcp.accepted, 2);
        zcl_command_reply_free(&g_reply);
    } TEST_END
    zam_stop(&g_tcp);
    return failures;
}

static int zam_case_stream_unix(void)
{
    int failures = 0;
    const char *sse[] = {ZAM_SSE200};
    if (!zam_pair_start(sse, 1, sse, 1)) {
        printf("ops.api stream-unix... FAIL (listener setup)\n");
        return 1;
    }
    TEST_CASE("ops.api STREAM reads SSE from api.sock with no auth header") {
        ASSERT(zam_callf("{\"method\":\"STREAM\",\"path\":\"/events\","
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_sock, g_tcp.port));
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "schema")), "zcl.ops_api.v1");
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "transport")), "unix_socket");
        ASSERT_EQ(json_get_int(json_get(&g_reply.data, "http_status")), 200);
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "method")), "STREAM");
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "path")), "/api/v1/events");
        const struct json_value *body = json_get(&g_reply.data, "body");
        ASSERT(body && body->type == JSON_ARR && body->num_children == 3);
        const struct json_value *e0 = json_at(body, 0);
        ASSERT_STR_EQ(json_get_str(json_get(e0, "id")), "41");
        ASSERT_STR_EQ(json_get_str(json_get(e0, "event")), "status");
        ASSERT_EQ(json_get_int(json_get(json_get(e0, "data"), "height")), 12345);
        const struct json_value *e1 = json_at(body, 1);
        ASSERT(json_get(e1, "id") == NULL);
        ASSERT_STR_EQ(json_get_str(json_get(e1, "event")), "chain");
        ASSERT_EQ(json_get_int(json_get(json_get(e1, "data"), "blocks")), 99);
        const struct json_value *e2 = json_at(body, 2);
        ASSERT_STR_EQ(json_get_str(json_get(e2, "event")), "wallet");
        ASSERT_STR_EQ(json_get_str(json_get(e2, "data")), "syncing");
        ASSERT(strncmp(g_unix.requests[0], "GET /api/v1/events?max_events=3 HTTP/1.1\r\n", 42) == 0);
        ASSERT(strstr(g_unix.requests[0], "Accept: text/event-stream\r\n") != NULL);
        ASSERT(strstr(g_unix.requests[0], "Last-Event-ID:") == NULL);
        ASSERT(strstr(g_unix.requests[0], "Authorization:") == NULL);
        ASSERT(strstr(g_unix.requests[0], "Cookie:") == NULL);
        ASSERT_EQ(g_unix.accepted, 1);
        ASSERT_EQ(g_tcp.accepted, 0);
        zcl_command_reply_free(&g_reply);
    } TEST_END
    zam_pair_stop();
    return failures;
}

static int zam_case_stream_tcp(void)
{
    int failures = 0;
    const char *sse[] = {ZAM_SSE200, ZAM_SSE200, ZAM_SSE200};
    char host[48];
    zam_script(&g_tcp, AF_INET, sse, 3);
    if (!zam_listen_tcp(&g_tcp) || !zam_start(&g_tcp)) {
        printf("ops.api stream-tcp... FAIL (listener setup)\n");
        return 1;
    }
    snprintf(host, sizeof(host), "Host: 127.0.0.1:%u\r\n", g_tcp.port);
    TEST_CASE("ops.api STREAM over TCP resumes, authenticates and stops at max_events") {
        setenv("Z23_CAP", "zcap1_streamtoken", 1);
        ASSERT(zam_callf("{\"method\":\"STREAM\",\"path\":\"/events\","
                         "\"last_event_id\":\"41\",\"max_events\":2,"
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_plain, g_tcp.port));
        unsetenv("Z23_CAP");
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "transport")), "loopback_tcp");
        ASSERT_EQ(json_get_int(json_get(&g_reply.data, "http_status")), 200);
        const struct json_value *body = json_get(&g_reply.data, "body");
        ASSERT(body && body->type == JSON_ARR && body->num_children == 2);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(body, 0), "id")), "41");
        ASSERT(strncmp(g_tcp.requests[0], "GET /api/v1/events?max_events=2 HTTP/1.1\r\n", 42) == 0);
        ASSERT(strstr(g_tcp.requests[0], host) != NULL);
        ASSERT(strstr(g_tcp.requests[0], "Last-Event-ID: 41\r\n") != NULL);
        ASSERT(strstr(g_tcp.requests[0], "Accept: text/event-stream\r\n") != NULL);
        ASSERT(strstr(g_tcp.requests[0], "Authorization: Bearer zcap1_streamtoken\r\n") != NULL);
        zcl_command_reply_free(&g_reply);
        /* an existing query keeps its own separator */
        ASSERT(zam_callf("{\"method\":\"STREAM\",\"path\":\"/events?source=cli\","
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_plain, g_tcp.port));
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(strncmp(g_tcp.requests[1], "GET /api/v1/events?source=cli&max_events=3 HTTP/1.1\r\n", 53) == 0);
        zcl_command_reply_free(&g_reply);
        /* a caller query that already names max_events is not doubled */
        ASSERT(zam_callf("{\"method\":\"STREAM\",\"path\":\"/events?max_events=7\","
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_plain, g_tcp.port));
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(strncmp(g_tcp.requests[2], "GET /api/v1/events?max_events=7 HTTP/1.1\r\n", 42) == 0);
        zcl_command_reply_free(&g_reply);
    } TEST_END
    zam_stop(&g_tcp);
    return failures;
}

static int zam_case_stream_flags(void)
{
    int failures = 0;
    TEST_CASE("ops.api refuses STREAM inputs on other methods and bad values") {
        ASSERT(zam_call("{\"method\":\"STREAM\",\"path\":\"/events\",\"body\":\"{}\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_BODY");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"STREAM\",\"path\":\"/events\",\"idempotency_key\":\"k\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_KEY_NOT_POST");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"GET\",\"path\":\"/events\",\"max_events\":5}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_MAX_EVENTS");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"POST\",\"path\":\"/e\",\"last_event_id\":\"41\",\"body\":\"{}\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_LAST_EVENT_ID");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"STREAM\",\"path\":\"/events\",\"max_events\":0}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_MAX_EVENTS");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"STREAM\",\"path\":\"/events\",\"max_events\":101}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_MAX_EVENTS");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"STREAM\",\"path\":\"/events\",\"max_events\":\"abc\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_MAX_EVENTS");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"STREAM\",\"path\":\"/events\",\"last_event_id\":\"a b\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_LAST_EVENT_ID");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"STREAM\",\"path\":\"/events\",\"last_event_id\":\"a\\r\\nb\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_LAST_EVENT_ID");
        zcl_command_reply_free(&g_reply);
        char long_id[80];
        memset(long_id, 'x', 65);
        long_id[65] = '\0';
        ASSERT(zam_callf("{\"method\":\"STREAM\",\"path\":\"/events\","
                         "\"last_event_id\":\"%s\"}", long_id));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_LAST_EVENT_ID");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"GET\",\"path\":\"/events\",\"event\":\"chain\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_EVENT");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"POST\",\"path\":\"/e\",\"event\":\"chain\",\"body\":\"{}\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_EVENT");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"STREAM\",\"path\":\"/events\",\"event\":\"\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_EVENT");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"STREAM\",\"path\":\"/events\",\"event\":\"a b\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_EVENT");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"STREAM\",\"path\":\"/events\",\"event\":\"a\\r\\nb\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_EVENT");
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_call("{\"method\":\"STREAM\",\"path\":\"/events\",\"event\":\"a/b\"}"));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_EVENT");
        zcl_command_reply_free(&g_reply);
        char long_ev[40];
        memset(long_ev, 'a', 33);
        long_ev[33] = '\0';
        ASSERT(zam_callf("{\"method\":\"STREAM\",\"path\":\"/events\","
                         "\"event\":\"%s\"}", long_ev));
        ASSERT_EQ(g_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(g_reply.error.code, "API_BAD_EVENT");
        zcl_command_reply_free(&g_reply);
    } TEST_END
    return failures;
}

static int zam_case_stream_event(void)
{
    int failures = 0;
    const char *sse[] = {ZAM_SSE_MIXED, ZAM_SSE_MESSAGE, ZAM_SSE_MIXED,
                         ZAM_SSE_MIXED};
    const struct json_value *body;
    zam_script(&g_tcp, AF_INET, sse, 4);
    if (!zam_listen_tcp(&g_tcp) || !zam_start(&g_tcp)) {
        printf("ops.api stream-event... FAIL (listener setup)\n");
        return 1;
    }
    unsetenv("Z23_CAP");
    TEST_CASE("ops.api STREAM event filter skips other types and leaves max_events off the wire") {
        ASSERT(zam_callf("{\"method\":\"STREAM\",\"path\":\"/events\","
                         "\"event\":\"chain\",\"max_events\":2,"
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_plain, g_tcp.port));
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&g_reply.data, "event_filter")), "chain");
        ASSERT_EQ(json_get_int(json_get(&g_reply.data, "matched")), 2);
        ASSERT_EQ(json_get_int(json_get(&g_reply.data, "filtered_out")), 2);
        body = json_get(&g_reply.data, "body");
        ASSERT(body != NULL);
        ASSERT(body->type == JSON_ARR);
        ASSERT_EQ(body->num_children, 2);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(body, 0), "event")), "chain");
        ASSERT_EQ(json_get_int(json_get(json_get(json_at(body, 0), "data"), "blocks")), 1);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(body, 1), "event")), "chain");
        ASSERT_EQ(json_get_int(json_get(json_get(json_at(body, 1), "data"), "blocks")), 2);
        ASSERT(strncmp(g_tcp.requests[0], "GET /api/v1/events HTTP/1.1\r\n", 29) == 0);
        ASSERT(strstr(g_tcp.requests[0], "max_events=") == NULL);
        ASSERT(strstr(g_tcp.requests[0], "Accept: text/event-stream\r\n") != NULL);
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_callf("{\"method\":\"STREAM\",\"path\":\"/events\","
                         "\"event\":\"message\",\"max_events\":1,"
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_plain, g_tcp.port));
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&g_reply.data, "matched")), 1);
        ASSERT_EQ(json_get_int(json_get(&g_reply.data, "filtered_out")), 0);
        body = json_get(&g_reply.data, "body");
        ASSERT(body != NULL);
        ASSERT_EQ(body->num_children, 1);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(body, 0), "event")), "message");
        ASSERT(json_get(json_at(body, 0), "id") == NULL);
        ASSERT(json_get_bool(json_get(json_get(json_at(body, 0), "data"), "ok")));
        ASSERT(strncmp(g_tcp.requests[1], "GET /api/v1/events HTTP/1.1\r\n", 29) == 0);
        ASSERT(strstr(g_tcp.requests[1], "max_events=") == NULL);
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_callf("{\"method\":\"STREAM\",\"path\":\"/events?max_events=7\","
                         "\"event\":\"chain\",\"max_events\":1,"
                         "\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_plain, g_tcp.port));
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&g_reply.data, "matched")), 1);
        body = json_get(&g_reply.data, "body");
        ASSERT(body != NULL);
        ASSERT_EQ(body->num_children, 1);
        ASSERT(strncmp(g_tcp.requests[2],
                       "GET /api/v1/events?max_events=7 HTTP/1.1\r\n", 42) == 0);
        zcl_command_reply_free(&g_reply);
        ASSERT(zam_callf("{\"method\":\"STREAM\",\"path\":\"/events?source=cli\","
                         "\"event\":\"chain\",\"datadir\":\"%s\",\"rpc_port\":%u}",
                         g_dir_plain, g_tcp.port));
        ASSERT_EQ(g_reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&g_reply.data, "matched")), 3);
        ASSERT_EQ(json_get_int(json_get(&g_reply.data, "filtered_out")), 3);
        body = json_get(&g_reply.data, "body");
        ASSERT(body != NULL);
        ASSERT_EQ(body->num_children, 3);
        ASSERT(strncmp(g_tcp.requests[3],
                       "GET /api/v1/events?source=cli HTTP/1.1\r\n", 40) == 0);
        ASSERT(strstr(g_tcp.requests[3], "max_events=") == NULL);
        zcl_command_reply_free(&g_reply);
    } TEST_END
    zam_stop(&g_tcp);
    return failures;
}

int test_native_rest_cli(void)
{
    int failures = 0;
    if (!platform_temp_directory_create("z23-api-sock", g_dir_sock, sizeof(g_dir_sock)) ||
        !platform_temp_directory_create("z23-api-plain", g_dir_plain, sizeof(g_dir_plain))) {
        printf("native_rest_cli fixture... FAIL (temp directory)\n");
        return 1;
    }
    unsetenv("Z23_CAP");
    failures += zam_case_unix_preferred();
    failures += zam_case_tcp_fallback();
    failures += zam_case_explicit_prefix();
    failures += zam_case_post_bearer();
    failures += zam_case_cookie_retry();
    failures += zam_case_cookie_post();
    failures += zam_case_http_error();
    /* The fail-closed family shares one live listener pair: every refused
     * input runs against it, then the join proves zero connections. */
    {
        const char *ok[] = {ZAM_R200};
        if (!zam_pair_start(ok, 1, ok, 1)) {
            printf("ops.api fail-closed... FAIL (listener setup)\n");
            failures++;
        } else {
            failures += zam_case_bad_path();
            failures += zam_case_control_path();
            failures += zam_case_bad_method();
            failures += zam_case_get_body_or_key();
            failures += zam_case_stream_flags();
            zam_pair_stop();
            failures += zam_case_no_socket();
        }
    }
    failures += zam_case_normalize();
    failures += zam_case_stream_unix();
    failures += zam_case_stream_tcp();
    failures += zam_case_stream_event();
    rmdir(g_dir_sock);
    rmdir(g_dir_plain);
    return failures;
}

#else /* !(__linux__ || __APPLE__) */

int test_native_rest_cli(void)
{
    printf("native_rest_cli... SKIPPED (POSIX-only mock listeners)\n");
    return 0;
}

#endif
