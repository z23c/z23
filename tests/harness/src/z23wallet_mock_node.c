/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fixture-driven loopback RPC server thread for z23-wallet tests. */
#include "z23wallet_mock_node.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "platform/socket_compat.h"

#define SEEN_CAP 65536 /* a scripted send flow logs every body it saw */

static bool shift_times(char *text, size_t cap, int64_t shift);
static void compact_key(char *key);

struct script_row { char method[48]; int status; int delay_ms; int times; char file[96]; };

struct zw_mock {
    pthread_t thread;
    platform_socket_t listener;
    char dir[512], datadir[512];
    char userpass[2100]; /* when set, Basic auth must match this instead of the cookie */
    _Atomic int64_t clock_shift; /* seconds added to fixture tiptime/mediantime */
    struct script_row rows[16];
    size_t nrows;
    volatile bool stop;
    unsigned count;
    char stop_method[48];
    struct { char name[48]; unsigned n; } calls[32]; /* requests per method, never capped by seen */
    char seen[SEEN_CAP];
    pthread_mutex_t mu;
    pthread_cond_t hold_cv;
};

static bool b64(const unsigned char *in, size_t n, char *out)
{
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < n) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        out[o++] = t[(v >> 18) & 63];
        out[o++] = t[(v >> 12) & 63];
        out[o++] = i + 1 < n ? t[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < n ? t[v & 63] : '=';
    }
    out[o] = 0;
    return true;
}

bool zw_mock_write_cookie(const char *datadir, const char *cookie_body)
{
    mkdir(datadir
#if !defined(_WIN32)
          , 0700
#endif
    );
    char p[600];
    snprintf(p, sizeof(p), "%s/.cookie", datadir);
    FILE *f = fopen(p, "wb");
    if (!f) return false;
    fputs(cookie_body, f);
    return fclose(f) == 0;
}

static size_t read_file(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t n = fread(buf, 1, cap - 1, f);
    fclose(f);
    while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) n--;
    buf[n] = 0;
    return n;
}

static void load_script(struct zw_mock *m)
{
    char p[600], text[2048];
    snprintf(p, sizeof(p), "%s/_script.tsv", m->dir);
    if (!read_file(p, text, sizeof(text))) return;
    for (char *line = strtok(text, "\n"); line && m->nrows < 16; line = strtok(NULL, "\n")) {
        struct script_row *r = &m->rows[m->nrows];
        r->file[0] = 0;
        if (sscanf(line, "%47[^\t]\t%d\t%d\t%d\t%95s", r->method, &r->status, &r->delay_ms,
                   &r->times, r->file) >= 4) m->nrows++;
    }
}

static void send_reply(platform_socket_t c, int status, const char *body)
{
    char head[160];
    int n = snprintf(head, sizeof(head),
                     "HTTP/1.1 %d X\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
                     "Connection: close\r\n\r\n", status, strlen(body));
    platform_socket_send_all(c, head, (size_t)n);
    platform_socket_send_all(c, body, strlen(body));
}

static void sleep_ms(int ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

static bool authorized(struct zw_mock *m, const char *req)
{
    char p[600], ck[2100], want[3000];
    size_t n;
    if (m->userpass[0]) {
        n = strlen(m->userpass);
        memcpy(ck, m->userpass, n + 1);
    } else {
        snprintf(p, sizeof(p), "%s/.cookie", m->datadir);
        n = read_file(p, ck, sizeof(ck));
    }
    if (!n) return false;
    char enc[2900];
    b64((const unsigned char *)ck, n, enc);
    snprintf(want, sizeof(want), "Authorization: Basic %s", enc);
    return strstr(req, want) != NULL;
}

/* Hostile peers: -1 closes without a byte, -2 sends half a header, -3 stays silent
 * until the client gives up or the mock stops. */
static void reply_hostile(struct zw_mock *m, platform_socket_t c, int status)
{
    if (status == -2) {
        static const char half[] = "HTTP/1.1 200 OK\r\nContent-Le";
        platform_socket_send_all(c, half, sizeof(half) - 1);
        return;
    }
    while (status == -3 && !m->stop) {
        char b[64];
        int r = platform_socket_wait_readable(c, 50);
        if (r < 0 || (r > 0 && platform_socket_receive(c, b, sizeof(b)) <= 0)) break;
    }
}

/* The first script row for method (or "*") with uses left; one use is taken. */
static const struct script_row *take_row(struct zw_mock *m, const char *method)
{
    for (size_t i = 0; i < m->nrows; i++) {
        struct script_row *r = &m->rows[i];
        if ((strcmp(r->method, method) && strcmp(r->method, "*")) || r->times == 0) continue;
        if (r->times > 0) r->times--;
        return r;
    }
    return NULL;
}

/* Status 999: accept and never reply, hold delay_ms, then hang up.
 * One wait, not a 10 ms slice: those slices run long on macOS and a 3 s
 * hold then outlasts the next poll. Stop wakes the wait. */
static void hold_silent(struct zw_mock *m, int delay_ms)
{
    struct timespec ts;
    if (delay_ms <= 0) return;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return;
    ts.tv_sec += delay_ms / 1000;
    ts.tv_nsec += (long)(delay_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&m->mu);
    while (!m->stop && pthread_cond_timedwait(&m->hold_cv, &m->mu, &ts) == 0) {
    }
    pthread_mutex_unlock(&m->mu);
}

static void reply_error_text(platform_socket_t c, const char *text)
{
    char out[9000];
    if (text[0] == '"') { /* Native RPC can return a JSON string as the error. */
        snprintf(out, sizeof(out), "{\"result\":null,\"error\":%s,\"id\":1}", text);
        send_reply(c, 500, out);
        return;
    }
    int code = atoi(text);
    const char *tab = strchr(text, '\t');
    snprintf(out, sizeof(out), "{\"result\":null,\"error\":{\"code\":%d,\"message\":\"%s\"},\"id\":1}",
             code, tab ? tab + 1 : "");
    send_reply(c, 500, out);
}

/* A script row naming a file answers with it: <name>.err as an error, any
 * other name as the result (so one method can answer differently in turn). */
static bool reply_row_file(struct zw_mock *m, platform_socket_t c, int status, const struct script_row *row)
{
    char path[700], text[8192], out[9000];
    if (!row || !row->file[0]) return false;
    snprintf(path, sizeof(path), "%s/%s", m->dir, row->file);
    if (!read_file(path, text, sizeof(text))) return false;
    size_t fl = strlen(row->file);
    if (fl > 4 && !strcmp(row->file + fl - 4, ".err")) {
        reply_error_text(c, text);
        return true;
    }
    shift_times(text, sizeof(text), atomic_load(&m->clock_shift));
    snprintf(out, sizeof(out), "{\"result\":%s,\"error\":null,\"id\":1}", text);
    send_reply(c, status, out);
    return true;
}

static void stop_listening(struct zw_mock *m)
{
    m->stop = true;
    platform_socket_close(m->listener);
    m->listener = PLATFORM_SOCKET_INVALID;
}

/* What a request's params say that picks a fixture: the last non-empty string
 * (an address, txid or cursor) keys "<method>@<key>.json", and the last two
 * integers of listtransactions are its count and skip. */
struct req_params { char key[160]; int count, skip; };

/* A file-name safe key: anything but letters, digits and _ - . becomes _. */
static void sanitize_key(char *key)
{
    for (char *k = key; *k; k++) {
        bool ok = (*k >= 'a' && *k <= 'z') || (*k >= 'A' && *k <= 'Z') || (*k >= '0' && *k <= '9');
        if (!ok && *k != '_' && *k != '-' && *k != '.') *k = '_';
    }
}

/* The quoted string that starts at s keys the fixture when it is not empty;
 * returns where it ends, NULL when it never closes. */
static const char *take_string(const char *s, struct req_params *p)
{
    const char *e = strchr(s + 1, '"');
    if (!e) return NULL;
    if (e > s + 1 && (size_t)(e - s - 1) < sizeof(p->key)) {
        snprintf(p->key, sizeof(p->key), "%.*s", (int)(e - s - 1), s + 1);
        sanitize_key(p->key);
    }
    return e;
}

static void parse_params(const char *req, struct req_params *p)
{
    p->key[0] = 0;
    p->count = 10;
    p->skip = 0;
    const char *s = strstr(req, "\"params\":[");
    if (!s) return;
    s += 10;
    int ints[2] = { -1, -1 }, ni = 0;
    for (; *s && *s != ']'; s++) {
        if (*s == '"') {
            s = take_string(s, p);
            if (!s) return;
        } else if ((*s >= '0' && *s <= '9') && ni < 2) {
            ints[ni++] = atoi(s);
            while (s[1] >= '0' && s[1] <= '9') s++;
        }
    }
    compact_key(p->key);
    if (ni == 2) { p->count = ints[0]; p->skip = ints[1]; }
}

/* A key longer than 32 characters names its fixture by the first 20 and the last 12, so
 * fixture file names stay short on every file system. */
static void compact_key(char *key)
{
    size_t n = strlen(key);
    if (n <= 32) return;
    memmove(key + 20, key + n - 12, 13);
}

static bool file_exists(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (f) fclose(f);
    return f != NULL;
}

/* "<method>@<key>" when a fixture for that key exists, else "<method>". */
static void pick_stem(const struct zw_mock *m, const char *method, const struct req_params *rp, char *stem, size_t cap)
{
    char path[900];
    snprintf(stem, cap, "%s", method);
    if (!rp->key[0]) return;
    snprintf(path, sizeof(path), "%s/%s@%s.json", m->dir, method, rp->key);
    bool have = file_exists(path);
    if (!have) {
        snprintf(path, sizeof(path), "%s/%s@%s.err", m->dir, method, rp->key);
        have = file_exists(path);
    }
    if (have) snprintf(stem, cap, "%s@%s", method, rp->key);
}

static size_t generated_row(char *out, size_t cap, long i, const char *comma, long invalid, bool shallow)
{
    bool send = i % 3 == 0;
    return (size_t)snprintf(out, cap,
        "%s{\"category\":\"%s\",\"time\":%ld,\"address\":\"t1fixture%08ld000000000000000000\","
        "\"txid\":\"%057ld%s\",\"amount\":%s,%s\"confirmations\":%ld,\"vout\":0}",
        comma, send ? "send" : "receive", 1699999000L - i * 600L, i % 100000000L, i,
        i == invalid ? "invalid" : "f1c7ec5", send ? "-0.01" : "0.05",
        send ? "\"fee\":-0.0001," : "", i == 0 || shallow ? 0L : i + 10L);
}

/* listtransactions.gen holds the number of synthetic history rows; "invalid=N"
 * gives raw row N a malformed txid. Row i (0 is
 * the newest) is derived from i alone, so a ten thousand row history costs no
 * disk; a page is oldest first inside, newest slice first across pages, the
 * way the node answers ["*", count, skip]. Values are plainly synthetic. */
static bool reply_generated(struct zw_mock *m, platform_socket_t c, const struct req_params *rp)
{
    char path[700], text[64];
    snprintf(path, sizeof(path), "%s/listtransactions.gen", m->dir);
    if (!read_file(path, text, sizeof(text))) return false;
    long total = atol(text);
    long invalid = -1;
    (void)sscanf(text, "%*d invalid=%ld", &invalid);
    bool shallow = strstr(text, " shallow") != NULL;
    int count = rp->count < 0 ? 0 : rp->count > 1000 ? 1000 : rp->count;
    int skip = rp->skip < 0 ? 0 : rp->skip;
    long end = (long)skip + count < total ? (long)skip + count : total;
    size_t cap = 64 + (size_t)(end > skip ? end - skip : 0) * 320;
    char *out = malloc(cap + 64);
    if (!out) { send_reply(c, 500, ""); return true; }
    size_t o = (size_t)snprintf(out, cap, "{\"result\":[");
    for (long i = end - 1; i >= skip; i--)
        o += generated_row(out + o, cap - o, i, i == end - 1 ? "" : ",", invalid, shallow);
    snprintf(out + o, cap + 64 - o, "],\"error\":null,\"id\":1}");
    send_reply(c, 200, out);
    free(out);
    return true;
}

static void reply_fixture(struct zw_mock *m, platform_socket_t c, const char *method,
                          const struct req_params *rp, int status)
{
    char path[900], text[8192], out[9000], stem[300];
    pick_stem(m, method, rp, stem, sizeof(stem));
    snprintf(path, sizeof(path), "%s/%s.err", m->dir, stem);
    size_t n = read_file(path, text, sizeof(text));
    if (!n) {
        snprintf(path, sizeof(path), "%s/_all.err", m->dir);
        n = read_file(path, text, sizeof(text));
    }
    if (n) {
        reply_error_text(c, text);
        return;
    }
    snprintf(path, sizeof(path), "%s/%s.json", m->dir, stem);
    n = read_file(path, text, sizeof(text));
    if (!n) {
        send_reply(c, 404, "{\"result\":null,\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":1}");
        return;
    }
    if (!shift_times(text, sizeof(text), atomic_load(&m->clock_shift))) {
        send_reply(c, 500, "{\"result\":null,\"error\":{\"code\":-1,\"message\":\"mock: reply too long to shift times\"},\"id\":1}");
        return;
    }
    snprintf(out, sizeof(out), "{\"result\":%s,\"error\":null,\"id\":1}", text);
    send_reply(c, status, out);
    if (!strcmp(method, m->stop_method)) stop_listening(m);
}

static void reply_method(struct zw_mock *m, platform_socket_t c, const char *method, const char *req)
{
    int status = 200;
    struct req_params rp;
    parse_params(req, &rp);
    const struct script_row *row = take_row(m, method);
    if (row && row->status == 999) { hold_silent(m, row->delay_ms); return; }
    if (row && row->delay_ms) sleep_ms(row->delay_ms);
    if (row && row->status) status = row->status;
    if (status < 0) { reply_hostile(m, c, status); return; }
    if (status == 503) { send_reply(c, 503, ""); return; }
    if (reply_row_file(m, c, status, row)) return;
    if (!strcmp(method, "listtransactions") && reply_generated(m, c, &rp)) return;
    reply_fixture(m, c, method, &rp, status);
}

static void count_call(struct zw_mock *m, const char *method)
{
    if (!method[0]) return;
    pthread_mutex_lock(&m->mu);
    for (size_t i = 0; i < sizeof(m->calls) / sizeof(m->calls[0]); i++) {
        if (!m->calls[i].name[0]) snprintf(m->calls[i].name, sizeof(m->calls[i].name), "%s", method);
        if (!strcmp(m->calls[i].name, method)) { m->calls[i].n++; break; }
    }
    pthread_mutex_unlock(&m->mu);
}

static bool reply_api_status(struct zw_mock *m, platform_socket_t c, const char *req)
{
    const char get[] = "GET /api/v1/status HTTP/1.1\r\n";
    if (strncmp(req, get, sizeof(get) - 1)) return false;
    count_call(m, "/api/v1/status");
    char path[900], body[8192];
    snprintf(path, sizeof(path), "%s/_api_status.json", m->dir);
    if (strstr(req, "Authorization:")) send_reply(c, 400, "");
    else if (read_file(path, body, sizeof(body))) send_reply(c, 503, body);
    else send_reply(c, 404, "");
    return true;
}

static void serve_one(struct zw_mock *m, platform_socket_t c)
{
    char req[16384]; /* a send with three memos is about 4 KiB */
    size_t have = 0;
    platform_socket_set_receive_timeout(c, 2000);
    while (have < sizeof(req) - 1) {
        int n = platform_socket_receive(c, req + have, sizeof(req) - 1 - have);
        if (n <= 0) break;
        have += (size_t)n;
        req[have] = 0;
        char *he = strstr(req, "\r\n\r\n");
        if (he) {
            const char *cl = strstr(req, "Content-Length:");
            size_t want = cl ? (size_t)atoi(cl + 15) : 0;
            if (have >= (size_t)(he - req) + 4 + want) break;
        }
    }
    req[have] = 0;
    pthread_mutex_lock(&m->mu);
    m->count++;
    char *body = strstr(req, "\r\n\r\n");
    if (body && strlen(m->seen) + strlen(body) < SEEN_CAP) strcat(m->seen, body + 4);
    pthread_mutex_unlock(&m->mu);
    if (reply_api_status(m, c, req)) return;
    if (!authorized(m, req)) { send_reply(c, 401, ""); return; }
    const char *mk = strstr(req, "\"method\":\"");
    char method[64] = "";
    if (mk) sscanf(mk + 10, "%63[^\"]", method);
    count_call(m, method);
    reply_method(m, c, method, req);
}

static void *accept_main(void *arg)
{
    struct zw_mock *m = arg;
    while (!m->stop) {
        int w = platform_socket_wait_readable(m->listener, 50);
        if (w <= 0) continue;
        struct sockaddr_in pa;
        size_t pl = sizeof(pa);
        platform_socket_t c = platform_socket_accept(m->listener, (struct sockaddr *)&pa, &pl);
        if (c == PLATFORM_SOCKET_INVALID) continue;
        serve_one(m, c);
        platform_socket_close(c);
    }
    return NULL;
}

struct zw_mock *zw_mock_start(const char *scenario_dir, const char *datadir, uint16_t *port_out)
{
    struct zw_mock *m = calloc(1, sizeof(*m));
    if (!m) return NULL;
    snprintf(m->dir, sizeof(m->dir), "%s", scenario_dir);
    snprintf(m->datadir, sizeof(m->datadir), "%s", datadir);
    pthread_mutex_init(&m->mu, NULL);
    pthread_cond_init(&m->hold_cv, NULL);
    load_script(m);
    m->listener = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (m->listener == PLATFORM_SOCKET_INVALID ||
        platform_socket_bind(m->listener, (const struct sockaddr *)&a, sizeof(a)) != 0 ||
        platform_socket_listen(m->listener, 8) != 0) {
        pthread_cond_destroy(&m->hold_cv);
        pthread_mutex_destroy(&m->mu);
        free(m);
        return NULL;
    }
    struct sockaddr_in got;
    memset(&got, 0, sizeof(got));
    socklen_t gl = sizeof(got);
    if (getsockname(m->listener, (struct sockaddr *)&got, &gl) != 0) {
        pthread_cond_destroy(&m->hold_cv);
        pthread_mutex_destroy(&m->mu);
        free(m);
        return NULL;
    }
    *port_out = ntohs(got.sin_port);
    pthread_create(&m->thread, NULL, accept_main, m);
    return m;
}

void zw_mock_stop(struct zw_mock *m)
{
    if (!m) return;
    pthread_mutex_lock(&m->mu);
    m->stop = true;
    pthread_cond_signal(&m->hold_cv);
    pthread_mutex_unlock(&m->mu);
    pthread_join(m->thread, NULL);
    if (m->listener != PLATFORM_SOCKET_INVALID) platform_socket_close(m->listener);
    pthread_cond_destroy(&m->hold_cv);
    pthread_mutex_destroy(&m->mu);
    free(m);
}

void zw_mock_stop_after(struct zw_mock *m, const char *method)
{
    if (m) snprintf(m->stop_method, sizeof(m->stop_method), "%s", method);
}

unsigned zw_mock_request_count(const struct zw_mock *m) { return m->count; }

bool zw_mock_saw(const struct zw_mock *m, const char *needle) { return strstr(m->seen, needle) != NULL; }

unsigned zw_mock_calls(struct zw_mock *m, const char *method)
{
    unsigned n = 0;
    pthread_mutex_lock(&m->mu);
    for (size_t i = 0; i < sizeof(m->calls) / sizeof(m->calls[0]); i++)
        if (!strcmp(m->calls[i].name, method)) n = m->calls[i].n;
    pthread_mutex_unlock(&m->mu);
    return n;
}

void zw_mock_set_auth(struct zw_mock *m, const char *userpass)
{
    pthread_mutex_lock(&m->mu);
    snprintf(m->userpass, sizeof(m->userpass), "%s", userpass ? userpass : "");
    pthread_mutex_unlock(&m->mu);
}

void zw_mock_set_clock_shift(struct zw_mock *m, int64_t seconds)
{
    atomic_store(&m->clock_shift, seconds);
}

/* Adds the clock shift to every "tiptime" and "mediantime" integer of a reply, in place
 * (memmove, no copy buffer). False, loudly, when a longer number would not fit cap. */
static bool shift_times(char *text, size_t cap, int64_t shift)
{
    static const char *const keys[] = { "\"tiptime\":", "\"mediantime\":" };
    for (size_t k = 0; k < 2 && shift; k++) {
        char *p = strstr(text, keys[k]);
        if (!p) continue;
        char *num = p + strlen(keys[k]), *end = NULL;
        long long v = strtoll(num, &end, 10);
        if (end == num) continue;
        char digits[24];
        int n = snprintf(digits, sizeof(digits), "%lld", v + (long long)shift);
        size_t rest = strlen(end);
        if (n <= 0 || (size_t)(num - text) + (size_t)n + rest + 1 > cap) {
            fprintf(stderr, "zw_mock: reply too long to shift %s (cap %zu)\n", keys[k], cap);
            return false;
        }
        memmove(num + n, end, rest + 1);
        memcpy(num, digits, (size_t)n);
    }
    return true;
}

/* A connect to this port neither completes nor is refused before the client's
 * connect cap. Linux and Windows fill a listen backlog of 0. macOS completes
 * every connect to a listening socket, so the port is only bound there. */
#define BLACKHOLE_FILL 64
struct zw_blackhole {
    platform_socket_t listener;
    platform_socket_t fill[BLACKHOLE_FILL];
    size_t nfill;
};

/* macOS queues a connect as soon as the socket listens, so the fill cannot
 * stall it. Leaving the socket bound keeps the handshake unfinished. */
static bool blackhole_arm(platform_socket_t listener)
{
#if defined(__APPLE__)
    (void)listener;
    return true;
#else
    return platform_socket_listen(listener, 0) == 0;
#endif
}

static bool blackhole_bind(struct zw_blackhole *b, uint16_t *port_out)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    b->listener = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    if (b->listener == PLATFORM_SOCKET_INVALID ||
        platform_socket_bind(b->listener, (const struct sockaddr *)&a, sizeof(a)) != 0 ||
        !blackhole_arm(b->listener)) return false;
    struct sockaddr_in got;
    memset(&got, 0, sizeof(got));
    socklen_t gl = sizeof(got);
    if (getsockname(b->listener, (struct sockaddr *)&got, &gl) != 0) return false;
    *port_out = ntohs(got.sin_port);
    return true;
}

/* Connect fillers until one no longer completes within 100 ms. */
static bool blackhole_fill(struct zw_blackhole *b, uint16_t port)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    while (b->nfill < BLACKHOLE_FILL) {
        platform_socket_t s = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, true);
        if (s == PLATFORM_SOCKET_INVALID) return false;
        b->fill[b->nfill++] = s;
        int rc = platform_socket_connect(s, (const struct sockaddr *)&a, sizeof(a));
        if (rc != 0 && !platform_socket_error_in_progress(platform_socket_last_error())) return true;
        int err = 0;
        if (rc != 0 && (platform_socket_wait_writable(s, 100) <= 0 ||
                        platform_socket_pending_error(s, &err) != 0 || err != 0)) return true;
    }
    return false;
}

struct zw_blackhole *zw_mock_blackhole_start(uint16_t *port_out)
{
    struct zw_blackhole *b = calloc(1, sizeof(*b));
    if (!b) return NULL;
    b->listener = PLATFORM_SOCKET_INVALID;
    if (blackhole_bind(b, port_out) && blackhole_fill(b, *port_out)) return b;
    zw_mock_blackhole_stop(b);
    return NULL;
}

void zw_mock_blackhole_stop(struct zw_blackhole *b)
{
    if (!b) return;
    for (size_t i = 0; i < b->nfill; i++) platform_socket_close(b->fill[i]);
    if (b->listener != PLATFORM_SOCKET_INVALID) platform_socket_close(b->listener);
    free(b);
}
