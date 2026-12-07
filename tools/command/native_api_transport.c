/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: ops.api wire transport -- dial <datadir>/api.sock (AF_UNIX,
 * POSIX only) or loopback TCP 127.0.0.1:<port>, build the request, run the
 * bounded exchange, and parse the HTTP answer. The auth policy stays in
 * native_api_command.c; this half only carries what it is handed. The
 * dialers and the HTTP parse are shared with the STREAM half
 * (native_api_sse.c) through native_api_transport.h. */

#include "command/native_api_transport.h"
#include "base/cleanse.h"
#include "platform/socket_compat.h"
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <stddef.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#define ZA_REQ_MAX (ZA_BODY_MAX + 2048u)
#define ZA_DATADIR_MAX 480
#define ZA_CONNECT_MS 2000

static void za_fail(struct zcl_command_reply *reply, enum zcl_command_exit code,
                    const char *err, const char *phase, bool retryable,
                    const char *message, const char *hint)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, code, err, phase,
                           retryable, false, message, hint);
}

/* Both dialers end here: resolve the pending nonblocking connect (2s bound)
 * and return to blocking mode so the SO_*TIMEO bounds govern the exchange. */
static platform_socket_t za_dial_done(platform_socket_t fd, int rc)
{
    bool connected = rc == 0;
    if (!connected && platform_socket_error_in_progress(platform_socket_last_error()) &&
        platform_socket_wait_connected(fd, ZA_CONNECT_MS) > 0) {
        int pending = 0;
        connected = platform_socket_pending_error(fd, &pending) == 0 && pending == 0;
    }
    if (!connected || !platform_socket_set_nonblocking(fd, false)) {
        platform_socket_close(fd);
        return PLATFORM_SOCKET_INVALID;
    }
    return fd;
}

#if !defined(_WIN32)
/* AF_UNIX connect; any failure simply falls back to TCP. Shared with the
 * STREAM half through native_api_transport.h. */
platform_socket_t za_dial_unix(const char *datadir)
{
    char sock[ZA_DATADIR_MAX + 16];
    struct sockaddr_un addr;
    if (snprintf(sock, sizeof(sock), "%s/api.sock", datadir) >= (int)sizeof(sock))
        return PLATFORM_SOCKET_INVALID;
    platform_socket_t fd = platform_socket_open(AF_UNIX, SOCK_STREAM, 0, true, true);
    if (fd == PLATFORM_SOCKET_INVALID)
        return fd;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t n = strlen(sock);
    if (n >= sizeof(addr.sun_path)) {
        platform_socket_close(fd);
        return PLATFORM_SOCKET_INVALID;
    }
    memcpy(addr.sun_path, sock, n + 1);
    return za_dial_done(fd, platform_socket_connect(
        fd, (struct sockaddr *)&addr, offsetof(struct sockaddr_un, sun_path) + n + 1));
}
#endif

/* Loopback TCP connect; shared with the STREAM half through the header. */
platform_socket_t za_dial_tcp(int port)
{
    struct sockaddr_in addr;
    if (port <= 0)
        return PLATFORM_SOCKET_INVALID;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (platform_socket_parse_address(AF_INET, "127.0.0.1", &addr.sin_addr) != 1)
        return PLATFORM_SOCKET_INVALID;
    platform_socket_t fd = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, true);
    if (fd == PLATFORM_SOCKET_INVALID)
        return fd;
    platform_socket_connect_fail_fast(fd);
    return za_dial_done(fd, platform_socket_connect(fd, (struct sockaddr *)&addr,
                                                    sizeof(addr)));
}

static size_t za_append(char *out, size_t at, size_t cap, const char *text)
{
    size_t n = strlen(text);
    if (at == 0 || at + n + 1 > cap)
        return 0;
    memcpy(out + at, text, n);
    return at + n;
}

/* The unix wire carries no Host and no Authorization (peer identity is the
 * local socket itself); TCP carries the literal Host and the caller's auth. */
static size_t za_request_build(const struct za_call *c, bool unix_wire,
                               const char *auth, char *out, size_t cap)
{
    int wrote = unix_wire
        ? snprintf(out, cap, "%s %s HTTP/1.1\r\n", c->method, c->path)
        : snprintf(out, cap, "%s %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n",
                   c->method, c->path, c->port);
    if (wrote <= 0 || (size_t)wrote >= cap)
        return 0;
    size_t at = (size_t)wrote;
    if (auth && (at = za_append(out, at, cap, auth)) == 0)
        return 0;
    if (c->body) {
        char idem_line[ZA_KEY_MAX + 24] = "";
        char framing[ZA_KEY_MAX + 128];
        if (c->idem)
            (void)snprintf(idem_line, sizeof(idem_line), "Idempotency-Key: %s\r\n",
                           c->idem);
        int extra = snprintf(framing, sizeof(framing),
                             "%sContent-Type: application/json\r\n"
                             "Content-Length: %zu\r\n", idem_line, c->body_len);
        if (extra <= 0 || (size_t)extra >= sizeof(framing) ||
            (at = za_append(out, at, cap, framing)) == 0)
            return 0;
    }
    if ((at = za_append(out, at, cap, "Connection: close\r\n\r\n")) == 0)
        return 0;
    if (c->body) {
        if (at + c->body_len + 1 > cap)
            return 0;
        memcpy(out + at, c->body, c->body_len);
        at += c->body_len;
    }
    return at;
}

/* Strict status-line and header-block parse over the bounded wire bytes.
 * Shared with the STREAM half, which locates the same header block
 * incrementally while it reads. */
bool za_parse_http(struct za_http *h)
{
    if (h->raw_len < 16 || memcmp(h->raw, "HTTP/1.", 7) != 0 ||
        (h->raw[7] != '0' && h->raw[7] != '1') || h->raw[8] != ' ')
        return false;
    for (size_t i = 9; i < 12; i++)
        if (!isdigit((unsigned char)h->raw[i]))
            return false;
    if (h->raw[12] != ' ' && h->raw[12] != '\r')
        return false;
    int status = (h->raw[9] - '0') * 100 + (h->raw[10] - '0') * 10 + (h->raw[11] - '0');
    if (status < 100 || status > 599)
        return false;
    for (size_t head = 0; head + 4 <= h->raw_len; head++) {
        if (h->raw[head] == '\r' && memcmp(h->raw + head, "\r\n\r\n", 4) == 0) {
            h->status = status;
            h->body = h->raw + head + 4;
            h->body_len = h->raw_len - head - 4;
            return true;
        }
    }
    return false;
}

/* Send one request and read the answer to EOF: 10s send/receive bounds, a
 * 2 MiB read ceiling, and a fail-closed refusal of a capped (possibly
 * truncated) response. */
static bool za_exchange(platform_socket_t fd, const char *req, size_t len,
                        struct za_http *h, struct zcl_command_reply *reply)
{
    h->raw = zcl_reply_alloc(reply, ZA_WIRE_MAX + 1, "ops.api.response");
    if (!h->raw) {
        za_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "API_INTERNAL", "exchange",
                false, "the response buffer could not be allocated", "retry");
        return false;
    }
    if (platform_socket_set_send_timeout(fd, ZA_IO_MS) != 0 ||
        platform_socket_set_receive_timeout(fd, ZA_IO_MS) != 0 ||
        !platform_socket_send_all(fd, req, len)) {
        za_fail(reply, ZCL_COMMAND_EXIT_TRANSIENT, "API_TRANSPORT", "exchange", true,
                "the request could not be delivered to the node",
                "check that the node is running and its API listener answers");
        return false;
    }
    size_t total = 0;
    while (total + 1 < ZA_WIRE_MAX) {
        int got = platform_socket_receive(fd, h->raw + total, ZA_WIRE_MAX - total - 1);
        if (got < 0) {
            za_fail(reply, ZCL_COMMAND_EXIT_TRANSIENT, "API_TRANSPORT", "read", true,
                    "reading the node response failed or timed out",
                    "retry; if it repeats, check the node's API listener");
            return false;
        }
        if (got == 0)
            break;
        total += (size_t)got;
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
        za_fail(reply, ZCL_COMMAND_EXIT_TRANSIENT, "API_BAD_RESPONSE", "parse", true,
                "the node's answer was not a parseable HTTP response",
                "retry; if it repeats, check the node's API listener");
        return false;
    }
    return true;
}

/* One roundtrip over a connected socket: build, send, receive, close. */
static bool za_wire(platform_socket_t fd, const struct za_call *c, bool unix_wire,
                    const char *auth, struct za_http *h,
                    struct zcl_command_reply *reply)
{
    char *req = zcl_reply_alloc(reply, ZA_REQ_MAX, "ops.api.request");
    size_t len = req ? za_request_build(c, unix_wire, auth, req, ZA_REQ_MAX) : 0;
    if (len == 0) {
        if (req)
            memory_cleanse(req, ZA_REQ_MAX);
        za_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "API_INTERNAL", "build", false,
                "the request could not be built within its bounds",
                "retry with a shorter path or body");
        platform_socket_close(fd);
        return false;
    }
    bool ok = za_exchange(fd, req, len, h, reply);
    memory_cleanse(req, len);
    platform_socket_close(fd);
    return ok;
}

static bool za_tcp_once(const struct za_call *c, const char *auth,
                        struct za_http *h, struct zcl_command_reply *reply)
{
    platform_socket_t fd = za_dial_tcp(c->port);
    if (fd == PLATFORM_SOCKET_INVALID) {
        za_fail(reply, ZCL_COMMAND_EXIT_TRANSIENT, "API_UNREACHABLE", "dial", true,
                c->port > 0 ? "no node answered on 127.0.0.1 and no api.sock connected"
                            : "no rpc port is configured and no api.sock connected",
                "start the node, or pass --datadir and --rpc_port");
        return false;
    }
    return za_wire(fd, c, false, auth, h, reply);
}

bool za_tcp_roundtrip(const struct za_call *c, const char *auth,
                      struct za_http *h, struct zcl_command_reply *reply)
{
    return za_tcp_once(c, auth, h, reply);
}

#if !defined(_WIN32)
bool za_unix_roundtrip(const struct za_call *c, struct za_http *h,
                       struct zcl_command_reply *reply, bool *dialed)
{
    platform_socket_t fd = za_dial_unix(c->datadir);
    *dialed = fd != PLATFORM_SOCKET_INVALID;
    if (!*dialed)
        return false;
    return za_wire(fd, c, true, NULL, h, reply);
}
#endif
