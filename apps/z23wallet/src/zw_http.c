/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: minimal loopback HTTP/1.1 POST client. One total deadline bounds
 * connect, send and every receive together on a real monotonic clock (never
 * the UI clock, which is virtual under the headless backend), so a
 * node that accepts and never answers costs at most the deadline. Waits run
 * in short slices that look at a cancel flag, so another thread can end the
 * request in flight without a cross-thread socket call. Content-Length
 * bodies only (chunked or oversized replies are BAD_REPLY). The
 * authorization value lives on the stack for one send and is cleansed. */
#include <stdatomic.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "platform/socket_compat.h"
#include "zw.h"

#define ZW_REPLY_MAX (8u * 1024u * 1024u)
#define ZW_CONNECT_MS 500
#define WAIT_SLICE_MS 50

/* Lets another thread abort the request in flight. fired is permanent (shutdown:
 * every later request fails before it connects); abort ends only the request in
 * flight and is cleared by the worker before its next job (the watchdog). Both
 * are plain atomic stores: Winsock can block a cross-thread shutdown() while a
 * recv is pending, so the flags are polled between wait slices instead. */
struct zw_cancel {
    atomic_bool fired, abort;
};

struct zw_cancel *zw_cancel_new(void)
{
    return zcl_calloc(1, sizeof(struct zw_cancel), "zw_cancel");
}

void zw_cancel_free(struct zw_cancel *c) { free(c); }

void zw_cancel_fire(struct zw_cancel *c)
{
    if (c) atomic_store(&c->fired, true);
}

void zw_cancel_abort(struct zw_cancel *c)
{
    if (c) atomic_store(&c->abort, true);
}

void zw_cancel_clear_abort(struct zw_cancel *c)
{
    if (c) atomic_store(&c->abort, false);
}

bool zw_cancelled(struct zw_cancel *c)
{
    return c && (atomic_load(&c->fired) || atomic_load(&c->abort));
}

void zw_buf_free(struct zw_buf *b)
{
    if (b->sensitive && b->data) memory_cleanse(b->data, b->len);
    free(b->data);
    *b = (struct zw_buf){.sensitive = b->sensitive};
}

const char *zw_phase_name(int phase)
{
    static const char *const k[] = { "idle", "locate", "connect", "send", "recv" };
    return phase >= 0 && phase <= ZW_PHASE_RECV ? k[phase] : "idle";
}

static void set_phase(atomic_int *p, int v)
{
    if (p) atomic_store(p, v);
}

static char *zw_phrase_grow_buf(struct zw_buf *b, size_t cap)
{
    char *d = zcl_malloc(cap, "zw_http_buf");
    if (d && b->data) {
        memcpy(d, b->data, b->len);
        memory_cleanse(b->data, b->len);
        free(b->data);
    }
    return d;
}

static bool buf_add(struct zw_buf *b, const char *p, size_t n)
{
    if (b->len + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 4096;
        while (cap < b->len + n + 1) cap *= 2;
        char *d = b->sensitive ? zw_phrase_grow_buf(b, cap) : zcl_realloc(b->data, cap, "zw_http_buf");
        if (!d) return false;
        b->data = d;
        b->cap = cap;
    }
    memcpy(b->data + b->len, p, n);
    b->len += n;
    b->data[b->len] = 0;
    return true;
}

/* The write wait also watches the failure set during a pending connect. */
static enum zw_err wait_ready(platform_socket_t s, struct zw_cancel *c, uint64_t deadline, bool for_write)
{
    for (;;) {
        if (zw_cancelled(c)) return ZW_ERR_IO;
        uint64_t now = zw_monotonic_ms();
        if (now >= deadline) return ZW_ERR_TIMEOUT;
        uint64_t left = deadline - now;
        int slice = left < WAIT_SLICE_MS ? (int)left : WAIT_SLICE_MS;
        int r = for_write ? platform_socket_wait_connected(s, slice) : platform_socket_wait_readable(s, slice);
        if (r != 0) return r > 0 ? ZW_OK : ZW_ERR_IO;
    }
}

static enum zw_err connect_tcp(platform_socket_t s, const struct sockaddr_in *addr, uint64_t deadline,
                               struct zw_cancel *c, bool loopback)
{
    if (zw_cancelled(c)) return ZW_ERR_IO;
    if (loopback) platform_socket_connect_fail_fast(s);
    else if (zw_monotonic_ms() >= deadline) return ZW_ERR_TIMEOUT;
    if (!platform_socket_connect(s, (const struct sockaddr *)addr, sizeof(*addr))) return ZW_OK;
    int error = platform_socket_last_error();
    if (!platform_socket_error_in_progress(error))
        return platform_socket_error_refused(error) ? ZW_ERR_REFUSED : ZW_ERR_IO;
    if (loopback) {
        uint64_t cap = zw_monotonic_ms() + ZW_CONNECT_MS;
        if (cap < deadline) deadline = cap;
    }
    enum zw_err ready = wait_ready(s, c, deadline, true);
    if (ready != ZW_OK) return ready;
    error = 0;
    if (!platform_socket_pending_error(s, &error) && !error) return ZW_OK;
    return platform_socket_error_refused(error) ? ZW_ERR_REFUSED : ZW_ERR_IO;
}

static bool reply_status(const char *p, int *status)
{
    for (size_t i = 9; i < 12; i++)
        if (p[i] < '0' || p[i] > '9') return false;
    if (p[12] != ' ' && p[12] != '\r') return false;
    *status = (p[9] - '0') * 100 + (p[10] - '0') * 10 + p[11] - '0';
    return true;
}

static bool reply_length(const char *p, size_t have, size_t *length)
{
    while (*p == ' ' || *p == '\t') p++;
    if (*p < '0' || *p > '9') return false;
    char *end;
    errno = 0;
    unsigned long long n = strtoull(p, &end, 10);
    if (errno == ERANGE || n > ZW_REPLY_MAX || n > have) return false;
    while (*end == ' ' || *end == '\t') end++;
    if (*end && strncmp(end, "\r\n", 2)) return false;
    *length = (size_t)n;
    return true;
}

static void lowercase_headers(char *p)
{
    for (; *p; p++) *p = (char)((*p >= 'A' && *p <= 'Z') ? *p + 32 : *p);
}

/* Parse the status line and framing headers of a complete reply. */
char *zw_http_reply_body(char *raw, size_t *len, int *status)
{
    if (!raw || *len < 12 || strncmp(raw, "HTTP/1.", 7) != 0) return NULL;
    char *end = strstr(raw, "\r\n\r\n");
    if (!end || !reply_status(raw, status)) return NULL;
    *end = 0;
    lowercase_headers(raw);
    if (strstr(raw, "\r\ntransfer-encoding:")) return NULL;
    char *cl = strstr(raw, "\r\ncontent-length:");
    char *body = end + 4;
    *len -= (size_t)(body - raw);
    if (cl && !reply_length(cl + 17, *len, len)) return NULL;
    return body;
}

static enum zw_err send_all(platform_socket_t s, const char *data, size_t len,
                            uint64_t deadline, struct zw_cancel *cancel)
{
    while (len) {
        enum zw_err e = wait_ready(s, cancel, deadline, true);
        if (e != ZW_OK) return e;
        int n = platform_socket_send(s, data, len);
        if (n > 0) {
            data += n;
            len -= (size_t)n;
        } else if (!n || !platform_socket_error_would_block(platform_socket_last_error())) {
            return ZW_ERR_IO;
        }
    }
    return ZW_OK;
}

static enum zw_err send_request(platform_socket_t s, const struct zw_endpoint *ep, const char *body,
                                size_t len, uint64_t deadline, struct zw_cancel *cancel)
{
    char head[sizeof(ep->auth) + 256];
    int hn = snprintf(head, sizeof(head),
                      "POST / HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAuthorization: %s\r\n"
                      "Content-Type: application/json\r\nContent-Length: %zu\r\n"
                      "Connection: close\r\n\r\n", (unsigned)ep->port, ep->auth, len);
    enum zw_err e = hn > 0 && (size_t)hn < sizeof(head) ?
        send_all(s, head, (size_t)hn, deadline, cancel) : ZW_ERR_IO;
    memory_cleanse(head, sizeof(head));
    return e == ZW_OK ? send_all(s, body, len, deadline, cancel) : e;
}

/* Read until the peer closes, the deadline passes or the request is cancelled. */
static enum zw_err receive_all(platform_socket_t s, uint64_t deadline, struct zw_cancel *c,
                               struct zw_buf *raw, size_t limit)
{
    char chunk[4096];
    enum zw_err err;
    for (;;) {
        err = wait_ready(s, c, deadline, false);
        if (err != ZW_OK) break;
        int n = platform_socket_receive(s, chunk, sizeof(chunk));
        if (n == 0) break;
        if (n < 0) {
            int e = platform_socket_last_error();
            if (platform_socket_error_would_block(e)) continue;
            err = platform_socket_error_timed_out(e) ? ZW_ERR_TIMEOUT : ZW_ERR_IO;
            break;
        }
        if (raw->len + (size_t)n > limit) { err = ZW_ERR_BAD_REPLY; break; }
        if (!buf_add(raw, chunk, (size_t)n)) { err = ZW_ERR_NOMEM; break; }
    }
    if (raw->sensitive) memory_cleanse(chunk, sizeof(chunk));
    return err;
}

/* Public faucet traffic has a preformatted request with no authentication. */
enum zw_err zw_http_public(const struct sockaddr_in *addr, const char *request, size_t limit,
                           uint64_t deadline, struct zw_cancel *cancel, struct zw_buf *raw)
{
    platform_socket_t s = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, true);
    if (s == PLATFORM_SOCKET_INVALID) return ZW_ERR_IO;
    enum zw_err e = connect_tcp(s, addr, deadline, cancel, false);
    if (e == ZW_OK) e = send_all(s, request, strlen(request), deadline, cancel);
    if (e == ZW_OK) e = receive_all(s, deadline, cancel, raw, limit);
    platform_socket_close(s);
    return e;
}

void zw_http_warmup(struct zw_rpc *rpc, struct zw_result *out)
{
    uint16_t port = rpc->ep.port;
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    char request[96];
    snprintf(request, sizeof(request), "GET /api/v1/status HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\nConnection: close\r\n\r\n", (unsigned)port);
    struct zw_buf raw = {0};
    uint64_t deadline = zw_monotonic_ms() + 1000;
    if (zw_http_public(&addr, request, 8192, deadline, rpc->cancel, &raw) == ZW_OK) {
        int status;
        char *body = zw_http_reply_body(raw.data, &raw.len, &status);
        struct json_value v = {0};
        if (body && status == 503 && json_read(&v, body, raw.len)) {
            const struct json_value *pct = json_get(&v, "progress_pct");
            const char *phase = json_get_str(json_get(&v, "phase"));
            if (*phase && pct && pct->type == JSON_INT && pct->val.i >= 0 && pct->val.i <= 100) {
                out->warmup_progress = (int)pct->val.i;
                zw_copy(out->warmup_phase, sizeof(out->warmup_phase), phase);
            }
        }
        json_free(&v);
    }
    zw_buf_free(&raw);
}

enum zw_err zw_http_post(const struct zw_endpoint *ep, const char *body, size_t len,
                         struct zw_buf *reply, uint32_t deadline_ms, int *http_status,
                         atomic_int *phase, struct zw_cancel *cancel)
{
    uint32_t ms = deadline_ms ? deadline_ms : 5000u;
    uint64_t deadline = zw_monotonic_ms() + ms;
    set_phase(phase, ZW_PHASE_CONNECT);
    platform_socket_t s = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, true);
    if (s == PLATFORM_SOCKET_INVALID) return ZW_ERR_IO;
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(ep->port),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    enum zw_err e = connect_tcp(s, &addr, deadline, cancel, true);
    if (e != ZW_OK) { platform_socket_close(s); return e; }
    set_phase(phase, ZW_PHASE_SEND);
    e = send_request(s, ep, body, len, deadline, cancel);
    struct zw_buf raw = {.sensitive = reply->sensitive};
    set_phase(phase, ZW_PHASE_RECV);
    if (e == ZW_OK) e = receive_all(s, deadline, cancel, &raw, ZW_REPLY_MAX + 4096);
    platform_socket_close(s);
    if (e == ZW_OK) {
        size_t size = raw.len;
        char *body_start = zw_http_reply_body(raw.data, &size, http_status);
        if (!body_start) e = ZW_ERR_BAD_REPLY;
        else if (!buf_add(reply, body_start, size)) e = ZW_ERR_NOMEM;
    }
    zw_buf_free(&raw);
    return e;
}
