/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Receive coalesced wallet events over the local owner socket. */
#include "platform/socket_compat.h"
#if defined(_WIN32)
#include <afunix.h>
typedef SOCKADDR_UN zw_unix_addr;
#else
#include <sys/un.h>
typedef struct sockaddr_un zw_unix_addr;
#endif

#include <errno.h>
#include <inttypes.h>
#include "zw_thread.h"
#include <stdlib.h>
#include "zw.h"

static bool status_event(struct zw_sse_batch *b, const struct json_value *v)
{
    const struct json_value *serving = json_get(v, "serving");
    int64_t pct = zw_geti(v, "progress_pct", -1);
    const char *phase = json_get_str(json_get(v, "phase"));
    if (!serving || serving->type != JSON_BOOL || pct < 0 || pct > 100 || !*phase) return false;
    b->serving = json_get_bool(serving);
    b->percent = (int)pct;
    zw_copy(b->phase, sizeof(b->phase), phase);
    return true;
}

static bool chain_event(struct zw_sse_batch *b, const struct json_value *v)
{
    const char *name = json_get_str(json_get(v, "chain"));
    if (!*name) return false; /* The initial warmup snapshot has no chain. */
    struct zw_chain c = {
        .blocks = json_get_int(json_get(v, "blocks")),
        .headers = json_get_int(json_get(v, "headers")),
        .tiptime = json_get_int(json_get(v, "best_time")),
        .ibd = zw_json_flag(v, "ibd"),
    };
    if (c.blocks < 0 || c.blocks > INT32_MAX || c.headers < 0 || c.headers > INT32_MAX) return false;
    zw_copy(c.chain, sizeof(c.chain), name);
    b->chain = c;
    b->peers = json_get_int(json_get(v, "peers"));
    b->solps = json_get_real(json_get(v, "solps"));
    b->difficulty = json_get_real(json_get(v, "difficulty"));
    return true;
}

static bool wallet_event(struct zw_sse_batch *b, const struct json_value *v)
{
    const struct json_value *priv = json_get(v, "private_zat");
    int64_t publicf = json_get_int(json_get(v, "transparent_zat"));
    if (!priv || priv->type != JSON_INT || priv->val.i < 0 || priv->val.i > ZW_MAX_MONEY ||
        publicf < 0 || publicf > ZW_MAX_MONEY) return false;
    b->wallet = (struct zw_wallet){
        .private_reported = priv->val.i,
        .publicf = publicf,
        .pending = json_get_int(json_get(v, "pending_zat")),
        .scanned = json_get_int(json_get(v, "scanned_height")),
        .locked = zw_json_flag(v, "locked"),
    };
    b->tx_count = json_get_int(json_get(v, "tx_count"));
    b->phrase_avail = zw_json_flag(v, "phrase_avail");
    zw_json_copy(b->fingerprint, sizeof(b->fingerprint), v, "phrase_fp");
    return true;
}

static bool decode_event(unsigned event, struct zw_sse_batch *b, const struct json_value *v)
{
    switch (event) {
    case ZW_SSE_STATUS: return status_event(b, v);
    case ZW_SSE_CHAIN: return chain_event(b, v);
    case ZW_SSE_WALLET: return wallet_event(b, v);
    case ZW_SSE_TX: return zw_txid_ok(json_get_str(json_get(v, "txid")));
    default: return false;
    }
}

static void dispatch_event(struct zw_sse_parser *p, struct zw_sse_batch *b)
{
    struct json_value v = {0};
    if (!p->dropped && p->event && json_read(&v, p->data, strlen(p->data)) &&
        v.type == JSON_OBJ && decode_event(p->event, b, &v)) {
        b->events |= p->event;
        if (p->id) p->last_id = p->id;
    }
    json_free(&v);
    p->event = 0;
    p->id = 0;
    p->data[0] = 0;
    p->dropped = false;
}

static void event_line(struct zw_sse_parser *p, struct zw_sse_batch *b)
{
    char *line = p->line;
    if (!*line) {
        dispatch_event(p, b);
    } else if (!strncmp(line, "event:", 6)) {
        static const char *const names[] = {"status", "chain", "wallet", "tx"};
        char *name = line + 6 + (line[6] == ' ');
        int i = zw_choice(name, names, 4);
        p->event = i >= 0 ? 1u << i : 0;
    } else if (!strncmp(line, "data:", 5)) {
        const char *data = line + 5 + (line[5] == ' ');
        p->dropped |= p->data[0] != 0; /* The node sends one JSON line per frame. */
        zw_copy(p->data, sizeof(p->data), data);
    } else if (!strncmp(line, "id:", 3)) {
        const char *id = line + 3 + (line[3] == ' ');
        errno = 0;
        if (*id && !id[strspn(id, "0123456789")]) {
            uint64_t value = strtoull(id, NULL, 10);
            if (!errno) p->id = value;
        }
    }
}

bool zw_sse_feed(struct zw_sse_parser *p, struct zw_sse_batch *b, const char *bytes, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        char c = bytes[i];
        if (!p->headers_done) {
            if (!c || p->used >= sizeof(p->line) - 1) return false;
            p->line[p->used++] = c;
            if (p->used < 4 || memcmp(p->line + p->used - 4, "\r\n\r\n", 4)) continue;
            p->line[p->used] = 0;
            int status = 0;
            if (!zw_http_reply_body(p->line, &p->used, &status) || status != 200) return false;
            p->headers_done = true;
        } else if (c == '\n') {
            if (p->used && p->line[p->used - 1] == '\r') p->used--;
            p->line[p->used] = 0;
            event_line(p, b);
            p->used = 0;
        } else if (c && p->used < sizeof(p->line) - 1) {
            p->line[p->used++] = c;
        } else {
            p->dropped = true;
        }
    }
    return true;
}

struct zw_sse {
    zw_mutex mu;
    zw_cond changed;
    zw_thread thread;
    struct gui_window *win;
    const struct zw_options *options;
    char dir[ZW_PATH];
    platform_socket_t socket;
    unsigned revision;
    bool stop, enabled, connected;
    struct zw_sse_batch pending;
};

static bool active(struct zw_sse *s, unsigned revision)
{
    zw_mutex_lock(&s->mu);
    bool run = !s->stop && s->revision == revision;
    zw_mutex_unlock(&s->mu);
    return run;
}

static bool request_events(platform_socket_t fd, const zw_unix_addr *addr, uint64_t last_id)
{
    if (platform_socket_connect(fd, (const struct sockaddr *)addr, sizeof(*addr))) {
        int error = 0;
        if (!platform_socket_error_in_progress(platform_socket_last_error()) ||
            platform_socket_wait_connected(fd, 50) <= 0 ||
            platform_socket_pending_error(fd, &error) || error) return false;
    }
    char request[128];
    const char head[] = "GET /api/v1/events HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n";
    int n = last_id ? snprintf(request, sizeof(request), "%sLast-Event-ID: %" PRIu64 "\r\n\r\n", head, last_id)
                    : snprintf(request, sizeof(request), "%s\r\n", head);
    /* This request fits one local socket send. Retry the connection on short writes. */
    return n > 0 && (size_t)n < sizeof(request) && platform_socket_send(fd, request, (size_t)n) == n;
}

static void publish(struct zw_sse *s, unsigned revision, const struct zw_sse_batch *b)
{
    zw_mutex_lock(&s->mu);
    bool wake = s->revision == revision && (s->connected != (b != NULL) || (b && b->events));
    if (wake) {
        s->connected = b != NULL;
        if (b) {
            unsigned pending = s->pending.events;
            s->pending = *b;
            s->pending.events |= pending;
        }
    }
    zw_mutex_unlock(&s->mu);
    if (wake && s->win) gui_window_wake(s->win);
}

static bool receive_events(struct zw_sse *s, platform_socket_t fd, unsigned revision, uint64_t *last_id,
                           struct zw_sse_batch *b)
{
    struct zw_sse_parser p = {.last_id = *last_id};
    uint64_t deadline = zw_monotonic_ms() + 5000;
    unsigned warm_wallet = 0;
    while (active(s, revision) && zw_monotonic_ms() < deadline) {
        int ready = platform_socket_wait_readable(fd, 50);
        if (ready < 0) break;
        if (!ready) continue;
        char bytes[2048];
        int n = platform_socket_receive(fd, bytes, sizeof(bytes));
        if (n <= 0 || !zw_sse_feed(&p, b, bytes, (size_t)n)) break;
        if (p.headers_done) {
            if (b->serving) {
                b->events |= warm_wallet;
                warm_wallet = 0;
            } else {
                warm_wallet |= b->events & ZW_SSE_WALLET;
            }
            publish(s, revision, b);
            b->events = 0;
            deadline = zw_monotonic_ms() + 30000;
        }
    }
    *last_id = p.last_id;
    publish(s, revision, NULL);
    return p.headers_done;
}

static bool subscribe(struct zw_sse *s, const char *dir, unsigned revision, uint64_t *last_id,
                      struct zw_sse_batch *b)
{
    zw_unix_addr addr = {.sun_family = AF_UNIX};
    int n = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/api.sock", dir);
    if (n < 0 || (size_t)n >= sizeof(addr.sun_path)) return false;
    platform_socket_t fd = platform_socket_open(AF_UNIX, SOCK_STREAM, 0, true, true);
    if (fd == PLATFORM_SOCKET_INVALID) return false;
    zw_mutex_lock(&s->mu);
    bool run = !s->stop && revision == s->revision;
    if (run) s->socket = fd;
    zw_mutex_unlock(&s->mu);
    bool ok = run && request_events(fd, &addr, *last_id) && receive_events(s, fd, revision, last_id, b);
    zw_mutex_lock(&s->mu);
    s->socket = PLATFORM_SOCKET_INVALID;
    platform_socket_close(fd);
    zw_mutex_unlock(&s->mu);
    return ok;
}

static ZW_THREAD_MAIN sse_thread(void *arg)
{
    struct zw_sse *s = arg;
    static const unsigned delays[] = {500, 2000, 5000};
    unsigned revision = 0, retry = 0;
    uint64_t last_id = 0;
    struct zw_sse_batch b = {0};
    char previous[ZW_PATH] = "";
    zw_mutex_lock(&s->mu);
    while (!s->stop) {
        if (!s->enabled) { zw_cond_wait(&s->changed, &s->mu, UINT32_MAX); continue; }
        if (revision != s->revision) {
            revision = s->revision;
            retry = 0;
            last_id = 0;
            previous[0] = 0;
        }
        char dirs[6][ZW_PATH];
        zw_copy(dirs[0], ZW_PATH, previous[0] ? previous : s->dir);
        zw_mutex_unlock(&s->mu);
        size_t count = dirs[0][0] ? 1 : zw_z23_candidates(s->options, dirs);
        for (size_t i = 0; i < count && active(s, revision); i++) {
            if (!subscribe(s, dirs[i], revision, &last_id, &b)) continue;
            zw_copy(previous, sizeof(previous), dirs[i]);
            retry = 0;
            break;
        }
        zw_mutex_lock(&s->mu);
        if (s->stop || s->revision != revision) continue;
        zw_cond_wait(&s->changed, &s->mu, delays[retry]);
        if (retry < 2) retry++;
    }
    zw_mutex_unlock(&s->mu);
    return 0;
}

struct zw_sse *zw_sse_start(struct gui_window *win, const struct zw_options *o)
{
    if (o && (o->profile == ZW_PROFILE_ZCLASSICD || o->profile == ZW_PROFILE_RELEASE2)) return NULL;
    struct zw_sse *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->win = win;
    s->socket = PLATFORM_SOCKET_INVALID;
    s->options = o;
    if (o) {
        s->enabled = true;
        zw_copy(s->dir, sizeof(s->dir), o->datadir);
    }
    if (zw_mutex_init(&s->mu)) {
        if (zw_cond_init(&s->changed)) {
            if (zw_thread_start(&s->thread, sse_thread, s)) return s;
            zw_cond_destroy(&s->changed);
        }
        zw_mutex_destroy(&s->mu);
    }
    free(s);
    return NULL;
}

bool zw_sse_set_datadir(struct zw_sse *s, const char *dir)
{
    if (!s) return false;
    zw_mutex_lock(&s->mu);
    bool enabled = dir && (*dir || s->options);
    bool changed = enabled != s->enabled || (enabled && strcmp(dir, s->dir));
    if (changed) {
        zw_copy(s->dir, sizeof(s->dir), enabled ? dir : "");
        s->enabled = enabled;
        s->connected = false;
        s->pending.events = 0;
        s->revision++;
        if (s->socket != PLATFORM_SOCKET_INVALID) platform_socket_shutdown_both(s->socket);
        zw_cond_signal(&s->changed);
    }
    zw_mutex_unlock(&s->mu);
    return changed;
}

void zw_sse_take(struct zw_sse *s, struct zw_sse_batch *b)
{
    b->events = 0;
    if (!s) return;
    zw_mutex_lock(&s->mu);
    if (s->pending.events) *b = s->pending;
    s->pending.events = 0;
    zw_mutex_unlock(&s->mu);
}

bool zw_sse_connected(struct zw_sse *s)
{
    if (!s) return false;
    zw_mutex_lock(&s->mu);
    bool connected = s->connected;
    zw_mutex_unlock(&s->mu);
    return connected;
}

void zw_sse_stop(struct zw_sse *s)
{
    if (!s) return;
    zw_mutex_lock(&s->mu);
    s->stop = true;
    if (s->socket != PLATFORM_SOCKET_INVALID) platform_socket_shutdown_both(s->socket);
    zw_cond_signal(&s->changed);
    zw_mutex_unlock(&s->mu);
    /* Only the worker closes the descriptor, so a wait never sees a recycled handle. */
    zw_thread_join(s->thread);
    zw_cond_destroy(&s->changed);
    zw_mutex_destroy(&s->mu);
    free(s);
}
