/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * dev.land.window: the two-lander LAND-WINDOW mail protocol.
 *
 * WINDOW ROW. The mail body, exactly:
 *   "LAND-WINDOW <host>, candidate <sha10> on base <sha10>, proving now,
 *    expected done HH:MMZ."
 * A window is closed by a LATER row from the same sender (same `from`, larger
 * seq) whose body starts "LANDED" or "RELEASED" and contains the candidate.
 *
 * open Reads every mail jsonl stream, drops closed and expected-done+grace
 *      stale rows, and reports open_windows (negative seconds_left in grace)
 *      plus max_seconds_left (0 when none). Optional base is 7-40 hex.
 *      Expected-done is on the row's UTC date, or next day when earlier than
 *      its ts. Unparseable rows increment skipped; now overrides the clock.
 * announce Posts one kind=note, to=*, ref=astra-board-runs row through
 *      dev.agent.mail. The once key is host+candidate+base (the row has no
 *      seq): an exact prior outbox row returns already_announced=true.
 *      seq is the lander's announcement counter, echoed back.
 *
 * LANDER SIDE. dev.land defers for foreign windows, announces and re-announces
 * measured estimates, and closes once per sidecar (candidate, base).
 */

#include "command/native_command.h"
#include "command/native_dev_land_window.h"

#include "base/safe_alloc.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/state_root.h"
#include "platform/time_compat.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#if defined(ZCL_TESTING)
#include <stdatomic.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LW_REF "astra-board-runs"
#define LW_SHA_SHOW 10u
#define LW_SHA_MIN 7u
#define LW_SHA_MAX 40u
#define LW_HOST_MAX 64u
#define LW_FROM_MAX 128u
#define LW_MAX_WINDOWS 128u
/* 64 maximal rows leave room for the envelope in the 16 KiB open reply. */
#define LW_OPEN_ROWS 64u
#define LW_LINE_CAP 16384
#define LW_BODY_CAP 4200u

struct lw_window {
    char host[LW_HOST_MAX + 1];
    char cand[LW_SHA_SHOW + 1];
    char base[LW_SHA_SHOW + 1];
    char from[LW_FROM_MAX + 1];
    char ts[24];
    long long seq;
    int64_t row_epoch;
    int64_t done_epoch;
    bool dismissed;
};

/* The mail leaf's handler is held as a pointer (as dev.agent.mail.wait does):
 * this leaf posts one fixed row and reads no pull keys of its own. */
static const zcl_command_handler_fn lw_mail_handler =
    zcl_native_handle_dev_agent_mail;

struct lw_row {
    char ts[24];
    char from[LW_FROM_MAX + 1];
    char body[LW_BODY_CAP];
    long long seq;
};

struct lw_scan {
    struct lw_window win[LW_MAX_WINDOWS];
    size_t nwin;
    const char *host;
    const char *base;
    int64_t now;
    int64_t grace;
    int64_t skipped;
    int64_t max_left;
    int64_t dropped;
    struct json_value *open;
    struct zcl_land_window_hit *hit;
    struct zcl_command_reply *reply;
};

static void lw_invalid(struct zcl_command_reply *reply, const char *msg,
                       const char *evidence)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, "INVALID_INPUT",
                           "normalize", false, false, msg, evidence);
}

static bool lw_copy(char *dst, size_t cap, const char *src)
{
    size_t n = src ? strlen(src) : cap;
    if (n >= cap)
        return false;
    memcpy(dst, src, n + 1);
    return true;
}

static bool lw_add(int64_t a, int64_t b, int64_t *out)
{
    if (a < 0 || b < 0 || a > INT64_MAX - b)
        return false;
    *out = a + b;
    return true;
}

static bool lw_printed(int n, size_t cap)
{
    return n >= 0 && (size_t)n < cap;
}

/* ── strict token parsers ─────────────────────────────────────────────── */

static const char *lw_eat(const char *p, const char *lit)
{
    size_t n = strlen(lit);
    return p && strncmp(p, lit, n) == 0 ? p + n : NULL;
}

static bool lw_host_ok(const char *s)
{
    size_t n = s ? strlen(s) : 0;
    if (n == 0 || n > LW_HOST_MAX)
        return false;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)s[i]) && s[i] != '.' && s[i] != '-' &&
            s[i] != '_')
            return false;
    return true;
}

/* sha of LW_SHA_MIN..LW_SHA_MAX hex digits ending at `stop` (or NUL). */
static bool lw_sha_ok(const char *s, size_t n)
{
    if (n < LW_SHA_MIN || n > LW_SHA_MAX)
        return false;
    for (size_t i = 0; i < n; i++)
        if (!isxdigit((unsigned char)s[i]))
            return false;
    return true;
}

/* Copy the run up to `stop` into out (cap bytes, NUL-terminated); returns
 * the pointer at `stop`, or NULL when the run is empty, too long or has no
 * stop byte. */
static const char *lw_run(const char *p, char stop, char *out, size_t cap)
{
    const char *e = p ? strchr(p, stop) : NULL;
    size_t n;
    if (!e || e == p)
        return NULL;
    n = (size_t)(e - p);
    if (n >= cap)
        return NULL;
    memcpy(out, p, n);
    out[n] = '\0';
    return e;
}

/* Strict HH:MMZ -> minutes since midnight, -1 when malformed. */
static int lw_hhmm(const char *p)
{
    if (!p || !isdigit((unsigned char)p[0]) || !isdigit((unsigned char)p[1]) ||
        p[2] != ':' || !isdigit((unsigned char)p[3]) ||
        !isdigit((unsigned char)p[4]) || p[5] != 'Z')
        return -1;
    int h = (p[0] - '0') * 10 + (p[1] - '0');
    int m = (p[3] - '0') * 10 + (p[4] - '0');
    return h > 23 || m > 59 ? -1 : h * 60 + m;
}

static void lw_short(char *dst, const char *sha)
{
    size_t n = strlen(sha);
    if (n > LW_SHA_SHOW)
        n = LW_SHA_SHOW;
    memcpy(dst, sha, n);
    dst[n] = '\0';
}

/* Parse a window body. *minutes is the expected-done minute of the day. */
static bool lw_parse_body(const char *body, struct lw_window *w, int *minutes)
{
    char cand[LW_SHA_MAX + 2], base[LW_SHA_MAX + 2];
    const char *p = lw_eat(body, "LAND-WINDOW ");
    p = p ? lw_run(p, ',', w->host, sizeof(w->host)) : NULL;
    p = p ? lw_eat(p, ", candidate ") : NULL;
    p = p ? lw_run(p, ' ', cand, sizeof(cand)) : NULL;
    p = p ? lw_eat(p, " on base ") : NULL;
    p = p ? lw_run(p, ',', base, sizeof(base)) : NULL;
    p = p ? lw_eat(p, ", proving now, expected done ") : NULL;
    if (!p || !lw_host_ok(w->host) || !lw_sha_ok(cand, strlen(cand)) ||
        !lw_sha_ok(base, strlen(base)))
        return false;
    *minutes = lw_hhmm(p);
    if (*minutes < 0 || p[6] != '.' || p[7] != '\0')
        return false;
    lw_short(w->cand, cand);
    lw_short(w->base, base);
    return true;
}

/* Days since 1970-01-01 of a proleptic Gregorian civil date. */
static int64_t lw_days(int64_t y, unsigned m, unsigned d)
{
    int64_t era, yoe, doy, doe;
    y -= m <= 2;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = y - era * 400;
    doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

static bool lw_digits(const char *p, int n, int *out)
{
    int v = 0;
    for (int i = 0; i < n; i++) {
        if (!isdigit((unsigned char)p[i]))
            return false;
        v = v * 10 + (p[i] - '0');
    }
    *out = v;
    return true;
}

static bool lw_date_ok(int y, int m, int d)
{
    static const unsigned char days[12] =
        {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int last = days[m - 1];
    if (m == 2 && y % 4 == 0 && (y % 100 != 0 || y % 400 == 0))
        last = 29;
    return d <= last;
}

/* "YYYY-MM-DDTHH:MM:SSZ" -> epoch seconds and the day's midnight epoch. */
static bool lw_ts_epoch(const char *ts, int64_t *epoch, int64_t *midnight)
{
    static const int at[6] = {0, 5, 8, 11, 14, 17};
    static const int width[6] = {4, 2, 2, 2, 2, 2};
    static const int lo[6] = {0, 1, 1, 0, 0, 0};
    static const int hi[6] = {9999, 12, 31, 23, 59, 60};
    static const char seps[] = "--T::";
    int f[6];
    if (strlen(ts) != 20 || ts[19] != 'Z')
        return false;
    for (int i = 0; i < 5; i++)
        if (ts[at[i + 1] - 1] != seps[i])
            return false;
    for (int i = 0; i < 6; i++)
        if (!lw_digits(ts + at[i], width[i], &f[i]) || f[i] < lo[i] ||
            f[i] > hi[i])
            return false;
    if (!lw_date_ok(f[0], f[1], f[2]))
        return false;
    *midnight = lw_days(f[0], (unsigned)f[1], (unsigned)f[2]) * 86400;
    *epoch = *midnight + f[3] * 3600 + f[4] * 60 + f[5];
    return true;
}

/* ── mail scan: bounded JSONL rows with top-level typed fields. ── */
static bool lw_row_str(const struct json_value *doc, const char *key,
                       char *out, size_t cap)
{
    const struct json_value *v = json_get(doc, key);
    return v && v->type == JSON_STR && lw_copy(out, cap, json_get_str(v));
}

static bool lw_row_read(const char *line, struct lw_row *r)
{
    struct json_value doc;
    const struct json_value *seq;
    bool ok = json_read(&doc, line, strlen(line)) && doc.type == JSON_OBJ;
    seq = ok ? json_get(&doc, "seq") : NULL;
    ok = ok && seq && seq->type == JSON_INT && json_get_int(seq) >= 0 &&
         lw_row_str(&doc, "ts", r->ts, sizeof(r->ts)) &&
         lw_row_str(&doc, "from", r->from, sizeof(r->from)) &&
         lw_row_str(&doc, "body", r->body, sizeof(r->body));
    r->seq = ok ? json_get_int(seq) : 0;
    json_free(&doc);
    return ok;
}

static bool lw_decode_window(const struct lw_row *r, struct lw_window *w)
{
    int minutes;
    int64_t midnight;
    if (!lw_parse_body(r->body, w, &minutes) ||
        !lw_ts_epoch(r->ts, &w->row_epoch, &midnight) ||
        !lw_copy(w->from, sizeof(w->from), r->from) ||
        !lw_copy(w->ts, sizeof(w->ts), r->ts))
        return false;
    w->seq = r->seq;
    w->done_epoch = midnight + (int64_t)minutes * 60;
    if (w->done_epoch < w->row_epoch)
        w->done_epoch += 86400;
    return true;
}

static bool lw_resolve_page(struct lw_scan *sc);

static bool lw_collect_window(struct lw_scan *sc, const struct lw_window *w)
{
    if (strcmp(w->host, sc->host) == 0 ||
        (sc->base[0] && strcmp(w->base, sc->base) != 0) ||
        (sc->open && w->done_epoch <= sc->now - sc->grace))
        return true;
    sc->win[sc->nwin++] = *w;
    return sc->nwin < LW_MAX_WINDOWS || lw_resolve_page(sc);
}

static void lw_match_row(struct lw_scan *sc, const struct lw_row *r,
                         const struct lw_window *newer)
{
    for (size_t i = 0; i < sc->nwin; i++) {
        struct lw_window *w = &sc->win[i];
        if (w->dismissed || r->seq <= w->seq || strcmp(r->from, w->from))
            continue;
        if (newer)
            w->dismissed = !strcmp(newer->host, w->host) &&
                           !strcmp(newer->cand, w->cand) && !strcmp(newer->base, w->base);
        else
            w->dismissed = strcmp(r->ts, w->ts) >= 0 && strstr(r->body, w->cand) != NULL;
    }
}

static bool lw_line_relevant(const char *line)
{
    return strstr(line, "\"body\":\"LAND-WINDOW ") ||
           strstr(line, "\"body\":\"LANDED") ||
           strstr(line, "\"body\":\"RELEASED");
}

static bool lw_scan_line(struct lw_scan *sc, const char *line, bool matching)
{
    struct lw_row r;
    if (line[0] == '\0' || line[0] == '\n')
        return true;
    if (line[0] != '{')
        goto skipped;
    if (!lw_line_relevant(line))
        return true;
    if (!lw_row_read(line, &r))
        goto skipped;
    if (strncmp(r.body, "LAND-WINDOW ", 12) == 0) {
        struct lw_window w = {0};
        if (!lw_decode_window(&r, &w))
            goto skipped;
        if (!matching)
            return lw_collect_window(sc, &w);
        lw_match_row(sc, &r, &w);
    } else if (matching) {
        lw_match_row(sc, &r, NULL);
    }
    return true;
skipped:
    if (!matching)
        sc->skipped++;
    return true;
}

static bool lw_scan_file(struct lw_scan *sc, const char *path, bool matching)
{
    char line[LW_LINE_CAP];
    bool tail = false, ok = true;
    FILE *f = fopen(path, "r");
    if (!f)
        return false;
    while (ok && fgets(line, sizeof(line), f)) {
        bool full = strchr(line, '\n') != NULL;
        if (tail) {
            tail = !full;
            continue;
        }
        if (!full) {
            if (!matching)
                sc->skipped++;
            tail = true;
            continue;
        }
        ok = lw_scan_line(sc, line, matching);
    }
    ok = ok && !ferror(f);
    return fclose(f) == 0 && ok;
}

static bool lw_is_stream(const char *name)
{
    size_t n = strlen(name);
    return n > 6 && n < 128 && strcmp(name + n - 6, ".jsonl") == 0;
}

static bool lw_scan_mail(struct lw_scan *sc, bool matching)
{
    char state[4096], dir[4200], path[4400];
    struct dirent *ent;
    DIR *d;
    if (!platform_state_root_existing(state, sizeof(state)))
        return true;
    if (!lw_printed(snprintf(dir, sizeof(dir), "%s/mail", state), sizeof(dir))) {
        zcl_command_reply_fail(sc->reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED, "MAIL_READ_FAILED",
                               "scan", true, false, "mail path is too long", "mail");
        return false;
    }
    d = opendir(dir);
    if (!d) {
        if (errno == ENOENT)
            return true;
        zcl_command_reply_fail(sc->reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED, "MAIL_READ_FAILED",
                               "scan", true, false,
                               "cannot read the mail dir", "mail");
        return false;
    }
    bool ok = true;
    while (ok) {
        errno = 0;
        ent = readdir(d);
        if (!ent) {
            ok = errno == 0;
            break;
        }
        if (lw_is_stream(ent->d_name))
            ok = lw_printed(snprintf(path, sizeof(path), "%s/%s", dir,
                                     ent->d_name), sizeof(path)) &&
                 lw_scan_file(sc, path, matching);
    }
    ok = closedir(d) == 0 && ok;
    if (!ok && sc->reply->error.code[0] == '\0')
        zcl_command_reply_fail(sc->reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED, "MAIL_READ_FAILED",
                               "scan", true, false, "cannot scan the mail streams", "mail");
    return ok;
}

static bool lw_push_window(struct json_value *arr, const struct lw_window *w,
                           int64_t left)
{
    struct json_value item;
    json_init(&item);
    json_set_object(&item);
    bool ok = json_push_kv_str(&item, "host", w->host) &&
              json_push_kv_str(&item, "candidate", w->cand) &&
              json_push_kv_str(&item, "base", w->base) &&
              json_push_kv_int(&item, "expected_done_epoch", w->done_epoch) &&
              json_push_kv_int(&item, "seconds_left", left) &&
              json_push_kv_int(&item, "seq", w->seq) && json_push_back(arr, &item);
    json_free(&item);
    return ok;
}

static void lw_hit_take(struct zcl_land_window_hit *hit,
                        const struct lw_window *w, int64_t left, int64_t grace_s);

/* Hold one page of relevant announcements. Match it against every stream
 * so later closes and superseding windows count regardless of file order. */
static bool lw_resolve_page(struct lw_scan *sc)
{
    if (sc->nwin && !lw_scan_mail(sc, true))
        return false;
    for (size_t i = 0; i < sc->nwin; i++) {
        struct lw_window *w = &sc->win[i];
        if (w->dismissed)
            continue;
        int64_t left = w->done_epoch - sc->now;
        if (sc->hit)
            lw_hit_take(sc->hit, w, left, sc->grace);
        else {
            if (json_size(sc->open) >= LW_OPEN_ROWS)
                sc->dropped++;
            else if (!lw_push_window(sc->open, w, left)) {
                lw_invalid(sc->reply, "cannot append the open window", "oom");
                return false;
            }
            if (left > sc->max_left)
                sc->max_left = left;
        }
    }
    sc->nwin = 0;
    return true;
}

static bool lw_query(struct lw_scan *sc, const char *host, const char *base,
                     int64_t now, int64_t grace, struct zcl_command_reply *reply)
{
    sc->host = host;
    sc->base = base;
    sc->now = now;
    sc->grace = grace;
    sc->reply = reply;
    return lw_scan_mail(sc, false) && lw_resolve_page(sc);
}

static const char *lw_input_str(const struct zcl_command_request *req,
                                const char *key)
{
    const struct json_value *v =
        req && req->input ? json_get(req->input, key) : NULL;
    return v && v->type == JSON_STR && json_get_str(v) &&
                   json_get_str(v)[0]
               ? json_get_str(v)
               : NULL;
}

/* Integer input accepted as JSON int or decimal string; false when absent
 * or malformed. */
static bool lw_input_int(const struct zcl_command_request *req,
                         const char *key, int64_t *out)
{
    const struct json_value *v =
        req && req->input ? json_get(req->input, key) : NULL;
    char *end = NULL;
    long long n;
    if (v && v->type == JSON_INT) {
        *out = json_get_int(v);
        return *out >= 0;
    }
    if (!v || v->type != JSON_STR || !json_get_str(v) ||
        !isdigit((unsigned char)json_get_str(v)[0]))
        return false;
    errno = 0;
    n = strtoll(json_get_str(v), &end, 10);
    if (errno == ERANGE || !end || *end != '\0' || n < 0)
        return false;
    *out = n;
    return true;
}

/* `now` (default the wall clock) and `grace_s` (default 0, at most a day). */
static bool lw_open_clock(const struct zcl_command_request *request,
                          int64_t *now, int64_t *grace,
                          struct zcl_command_reply *reply)
{
    const struct json_value *nowv =
        request->input ? json_get(request->input, "now") : NULL;
    const struct json_value *gv =
        request->input ? json_get(request->input, "grace_s") : NULL;
    *now = platform_time_wall_unix();
    *grace = 0;
    if (*now < 0 || (nowv && nowv->type != JSON_NULL &&
                     !lw_input_int(request, "now", now))) {
        lw_invalid(reply, "now is a non-negative epoch in seconds",
                   "input.now");
        return false;
    }
    if (gv && gv->type != JSON_NULL &&
        (!lw_input_int(request, "grace_s", grace) || *grace > 86400)) {
        lw_invalid(reply, "grace_s is 0-86400 seconds", "input.grace_s");
        return false;
    }
    return true;
}

static void lw_open(const struct zcl_command_request *request,
                    struct zcl_command_reply *reply)
{
    const char *host = lw_input_str(request, "host");
    struct lw_scan *sc;
    int64_t now = 0, grace = 0;
    const char *base = lw_input_str(request, "base");
    char base10[LW_SHA_SHOW + 1] = "";
    if (!host || !lw_host_ok(host)) {
        lw_invalid(reply, "host is 1-64 of [A-Za-z0-9._-]", "input.host");
        return;
    }
    if (base && !lw_sha_ok(base, strlen(base))) {
        lw_invalid(reply, "base is 7-40 hex digits", "input.base");
        return;
    }
    if (base)
        lw_short(base10, base);
    if (!lw_open_clock(request, &now, &grace, reply))
        return;
    sc = (struct lw_scan *)zcl_calloc(1, sizeof(*sc), "dev_land_window.scan");
    if (!sc) {
        lw_invalid(reply, "cannot allocate the scan", "oom");
        return;
    }
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    sc->open = &arr;
    if (lw_query(sc, host, base10, now, grace, reply)) {
        bool ok = json_push_kv_str(&reply->data, "leaf", "dev.land.window") &&
                  json_push_kv_str(&reply->data, "action", "open") &&
                  json_push_kv(&reply->data, "open_windows", &arr) &&
                  json_push_kv_int(&reply->data, "max_seconds_left", sc->max_left) &&
                  json_push_kv_int(&reply->data, "skipped", sc->skipped) &&
                  json_push_kv_int(&reply->data, "dropped", sc->dropped);
        if (ok) {
            reply->status = ZCL_COMMAND_STATUS_PASSED;
            reply->exit_code = 0;
        } else {
            lw_invalid(reply, "cannot build the open window reply", "oom");
        }
    }
    json_free(&arr);
    free(sc);
}

/* ── announce ─────────────────────────────────────────────────────────── */

struct lw_announce {
    const char *host;
    char cand[LW_SHA_SHOW + 1];
    char base[LW_SHA_SHOW + 1];
    const char *expected;
    int64_t seq;
};

static bool lw_announce_args(const struct zcl_command_request *req,
                             struct lw_announce *a,
                             struct zcl_command_reply *reply)
{
    const char *cand = lw_input_str(req, "candidate");
    const char *base = lw_input_str(req, "base");
    a->host = lw_input_str(req, "host");
    a->expected = lw_input_str(req, "expected_done");
    if (!a->host || !lw_host_ok(a->host)) {
        lw_invalid(reply, "host is 1-64 of [A-Za-z0-9._-]", "input.host");
    } else if (!lw_input_int(req, "seq", &a->seq) || a->seq < 1) {
        lw_invalid(reply, "seq is a positive integer", "input.seq");
    } else if (!cand || !lw_sha_ok(cand, strlen(cand))) {
        lw_invalid(reply, "candidate is 7-40 hex digits", "input.candidate");
    } else if (!base || !lw_sha_ok(base, strlen(base))) {
        lw_invalid(reply, "base is 7-40 hex digits", "input.base");
    } else if (!a->expected || strlen(a->expected) != 6 ||
               lw_hhmm(a->expected) < 0) {
        lw_invalid(reply, "expected_done is HH:MMZ", "input.expected_done");
    } else {
        lw_short(a->cand, cand);
        lw_short(a->base, base);
        return true;
    }
    return false;
}

static bool lw_outbox_path(char *out, size_t cap)
{
    char state[4096];
    int n;
    if (!platform_state_root_existing(state, sizeof(state)))
        return false;
    n = snprintf(out, cap, "%s/mail/outbox.jsonl", state);
    return n > 0 && (size_t)n < cap;
}

/* True when the private outbox was read; found reports an exact prior row. */
static bool lw_prior_row(const struct lw_announce *a, bool *found)
{
    char path[4200], needle[256], line[LW_LINE_CAP];
    bool cont = false, ok;
    FILE *f;
    *found = false;
    if (!lw_printed(snprintf(needle, sizeof(needle),
                             "LAND-WINDOW %s, candidate %s on base %s,",
                             a->host, a->cand, a->base), sizeof(needle)) ||
        !lw_outbox_path(path, sizeof(path)))
        return false;
    f = fopen(path, "r");
    if (!f)
        return errno == ENOENT;
    while (!*found && fgets(line, sizeof(line), f)) {
        struct json_value doc;
        const struct json_value *body = NULL;
        bool full = strchr(line, '\n') != NULL;
        bool parsed = !cont && full && json_read(&doc, line, strlen(line));
        if (parsed && doc.type == JSON_OBJ)
            body = json_get(&doc, "body");
        *found = body && body->type == JSON_STR &&
                 strncmp(json_get_str(body), needle, strlen(needle)) == 0;
        if (parsed)
            json_free(&doc);
        cont = !full;
    }
    ok = !ferror(f);
    return fclose(f) == 0 && ok;
}

static void lw_announce_fields(struct zcl_command_reply *reply,
                               const struct lw_announce *a, bool already)
{
    bool ok = json_push_kv_str(&reply->data, "leaf", "dev.land.window") &&
              json_push_kv_str(&reply->data, "action", "announce") &&
              json_push_kv_str(&reply->data, "host", a->host) &&
              json_push_kv_int(&reply->data, "seq", a->seq) &&
              json_push_kv_str(&reply->data, "candidate", a->cand) &&
              json_push_kv_str(&reply->data, "base", a->base) &&
              json_push_kv_str(&reply->data, "expected_done", a->expected) &&
              json_push_kv_bool(&reply->data, "already_announced", already);
    if (!ok) {
        lw_invalid(reply, "cannot build the announce reply", "oom");
        return;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

static bool lw_post(const struct zcl_command_request *request,
                    const struct lw_announce *a,
                    struct zcl_command_reply *reply)
{
    struct zcl_command_request sub = *request;
    struct zcl_command_reply post;
    struct json_value pargs;
    char body[LW_BODY_CAP];
    bool ok = lw_printed(snprintf(
        body, sizeof(body),
        "LAND-WINDOW %s, candidate %s on base %s, proving now, "
        "expected done %s.", a->host, a->cand, a->base, a->expected),
        sizeof(body));
    json_init(&pargs);
    json_set_object(&pargs);
    ok = ok && json_push_kv_str(&pargs, "action", "post") &&
         json_push_kv_str(&pargs, "to", "*") &&
         json_push_kv_str(&pargs, "kind", "note") &&
         json_push_kv_str(&pargs, "ref", LW_REF) &&
         json_push_kv_str(&pargs, "body", body);
    sub.input = &pargs;
    zcl_command_reply_init(&post, "zcl.agent_mail.v1");
    if (ok)
        lw_mail_handler(&sub, &post);
    json_free(&pargs);
    if (!ok || post.status != ZCL_COMMAND_STATUS_PASSED) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED, "MAIL_POST_FAILED",
                               "post", true, false, "mail post refused",
                               post.error.code);
        zcl_command_reply_free(&post);
        return false;
    }
    ok = json_push_kv_int(&reply->data, "mail_seq",
                          json_get_int(json_get(&post.data, "seq"))) &&
         json_push_kv_str(&reply->data, "body", body);
    zcl_command_reply_free(&post);
    if (!ok)
        lw_invalid(reply, "cannot build the announce reply", "oom");
    return ok;
}

static void lw_announce(const struct zcl_command_request *request,
                        struct zcl_command_reply *reply)
{
    struct lw_announce a;
    bool prior;
    memset(&a, 0, sizeof(a));
    if (!lw_announce_args(request, &a, reply))
        return;
    if (!lw_prior_row(&a, &prior)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED, "MAIL_READ_FAILED",
                               "scan", true, false, "cannot scan the outbox", "mail");
        return;
    }
    if (prior) {
        lw_announce_fields(reply, &a, true);
        return;
    }
    if (lw_post(request, &a, reply))
        lw_announce_fields(reply, &a, false);
}

void zcl_native_handle_dev_land_window(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const char *action;
    if (!reply)
        return;
    action = lw_input_str(request, "action");
    if (action && strcmp(action, "open") == 0)
        lw_open(request, reply);
    else if (action && strcmp(action, "announce") == 0)
        lw_announce(request, reply);
    else
        lw_invalid(reply, "action is open or announce", "input.action");
}

/* Measured estimate: request line 4 to phases.txt mtime; only step=test rows
 * count, so refusals and superseded starts stay out of the sample. */

#define LW_ATTEMPT_SCAN 400u
#define LW_ATTEMPT_NAME 128u
#define LW_WALL_MAX (24 * 3600)

struct lw_attempt {
    int64_t start;
    char name[LW_ATTEMPT_NAME];
};

static bool lw_attempt_name(const char *n)
{
    size_t len = strlen(n);
    return len > 82 && len < LW_ATTEMPT_NAME && n[40] == '-' && n[81] == '.' &&
           lw_sha_ok(n, 40) && lw_sha_ok(n + 41, 40);
}

static bool lw_attempts_dir(const char *root, char *out, size_t cap)
{
    int n = root ? snprintf(out, cap, "%s/.cache/zcl-dev-proof/attempts", root) : -1;
    return lw_printed(n, cap);
}

#if defined(ZCL_TESTING)
static _Atomic size_t lw_test_request_reads;

void zcl_land_window_test_request_reads_reset(void)
{
    atomic_store(&lw_test_request_reads, 0);
}

size_t zcl_land_window_test_request_reads(void)
{
    return atomic_load(&lw_test_request_reads);
}
#endif

/* Line 4 of <dir>/request as a positive epoch. */
static bool lw_request_start(const char *dir, int64_t *start)
{
    char path[4400], line[128];
    long long v = 0;
    char *end = NULL;
    int at = 0;
    FILE *f;
    if (!lw_printed(snprintf(path, sizeof(path), "%s/request", dir), sizeof(path)))
        return false;
#if defined(ZCL_TESTING)
    atomic_fetch_add(&lw_test_request_reads, 1);
#endif
    if (!(f = fopen(path, "r")))
        return false;
    while (at < 4 && fgets(line, sizeof(line), f))
        at++;
    if (fclose(f) != 0 || at != 4)
        return false;
    errno = 0;
    v = strtoll(line, &end, 10);
    if (errno == ERANGE || !end || end == line ||
        (*end != '\n' && *end != '\0') || v <= 0)
        return false;
    *start = v;
    return true;
}

static int lw_attempt_newer(const void *a, const void *b)
{
    const struct lw_attempt *x = a, *y = b;
    return x->start < y->start ? 1 : x->start > y->start ? -1 : 0;
}

/* Every well-named attempt with a readable start, newest first. `prefix`
 * (may be NULL) keeps only names starting with it. */
static size_t lw_attempts_list(const char *root, const char *prefix,
                               struct lw_attempt *out, size_t cap)
{
    char dir[4200], sub[4400];
    struct dirent *ent;
    size_t n = 0;
    DIR *d;
    if (!lw_attempts_dir(root, dir, sizeof(dir)) || !(d = opendir(dir)))
        return 0;
    for (errno = 0; n < cap && (ent = readdir(d)) != NULL; errno = 0) {
        if (!lw_attempt_name(ent->d_name) ||
            (prefix && strncmp(ent->d_name, prefix, strlen(prefix)) != 0) ||
            !lw_printed(snprintf(sub, sizeof(sub), "%s/%s", dir, ent->d_name),
                        sizeof(sub)) ||
            !lw_request_start(sub, &out[n].start))
            continue;
        memcpy(out[n].name, ent->d_name, strlen(ent->d_name) + 1);
        n++;
    }
    int read_err = errno, close_rc = closedir(d);
    if (read_err != 0 || close_rc != 0)
        return 0;
    qsort(out, n, sizeof(*out), lw_attempt_newer);
    return n;
}

/* Snapshot names before opening requests. Large histories use the advisory
 * fallback rather than reading an unbounded number of historical requests. */
static bool lw_estimate_attempts(const char *root, struct lw_attempt *out,
                                 size_t *count)
{
    char dir[4200], sub[4400];
    struct dirent *ent;
    size_t n = 0, kept = 0;
    DIR *d;
    bool ok = true;
    if (!lw_attempts_dir(root, dir, sizeof(dir)) || !(d = opendir(dir)))
        return false;
    for (;;) {
        errno = 0;
        ent = readdir(d);
        if (!ent) {
            ok = errno == 0;
            break;
        }
        if (!lw_attempt_name(ent->d_name))
            continue;
        if (n == LW_ATTEMPT_SCAN) {
            ok = false;
            break;
        }
        memcpy(out[n++].name, ent->d_name, strlen(ent->d_name) + 1);
    }
    if (closedir(d) != 0 || !ok)
        return false;
    for (size_t i = 0; i < n; i++) {
        int64_t start;
        if (!lw_printed(snprintf(sub, sizeof(sub), "%s/%s", dir, out[i].name),
                        sizeof(sub)) || !lw_request_start(sub, &start))
            continue;
        if (kept != i)
            out[kept] = out[i];
        out[kept++].start = start;
    }
    qsort(out, kept, sizeof(*out), lw_attempt_newer);
    *count = kept;
    return true;
}

static bool lw_attempt_path(const char *root, const struct lw_attempt *a,
                            const char *leaf, char *out, size_t cap)
{
    int n = snprintf(out, cap, "%s/.cache/zcl-dev-proof/attempts/%s%s%s",
                     root, a->name, leaf ? "/" : "", leaf ? leaf : "");
    return lw_printed(n, cap);
}

/* The real proof's wall, or false for an attempt that never ran the suite. */
static bool lw_attempt_wall(const char *root, const struct lw_attempt *a,
                            int64_t *wall)
{
    char path[4600], line[512];
    bool real = false, cont = false;
    struct stat st;
    FILE *f;
    if (!lw_attempt_path(root, a, "phases.txt", path, sizeof(path)) ||
        !(f = fopen(path, "r")))
        return false;
    while (!real && fgets(line, sizeof(line), f)) {
        real = !cont && strncmp(line, "step=test ", 10) == 0 &&
               strstr(line, " elapsed_ms=") != NULL;
        cont = strchr(line, '\n') == NULL;
    }
    if (fclose(f) != 0 || !real || stat(path, &st) != 0)
        return false;
    int64_t mtime = (int64_t)st.st_mtime;
    if ((time_t)mtime != st.st_mtime || mtime < 0 || mtime < a->start ||
        mtime - a->start > LW_WALL_MAX)
        return false;
    *wall = mtime - a->start;
    return *wall > 0;
}

/* "exact" or "universal" from logs/<name>.test-selection.log. */
static bool lw_attempt_selection(const char *root, const struct lw_attempt *a,
                                 char shape[12])
{
    char path[4600], line[256], want[LW_ATTEMPT_NAME + 32];
    size_t pair = strcspn(a->name, ".");
    FILE *f;
    if (!lw_printed(snprintf(want, sizeof(want), "logs/%.*s.test-selection.log",
                             (int)pair, a->name), sizeof(want)) ||
        !lw_attempt_path(root, a, want, path, sizeof(path)) ||
        !(f = fopen(path, "r")))
        return false;
    bool got = fgets(line, sizeof(line), f) != NULL;
    if (fclose(f) != 0 || !got || strncmp(line, "test_selection=", 15) != 0)
        return false;
    size_t n = strcspn(line + 15, " \n");
    if ((n != 5 || strncmp(line + 15, "exact", 5) != 0) &&
        (n != 9 || strncmp(line + 15, "universal", 9) != 0))
        return false;
    memcpy(shape, line + 15, n);
    shape[n] = '\0';
    return true;
}

static int lw_wall_order(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

/* Nearest-rank percentile of a sorted sample. */
static int64_t lw_rank(const int64_t *sorted, int n, int pct)
{
    int idx = (pct * n + 99) / 100 - 1;
    return sorted[idx < 0 ? 0 : idx];
}

static void lw_estimate_fill(int64_t *walls, int n, const char *shape,
                             struct zcl_land_window_estimate *out)
{
    if (!lw_copy(out->shape, sizeof(out->shape), shape))
        return;
    out->samples = n;
    if (n < ZCL_LAND_WINDOW_MIN_SAMPLES)
        return;
    qsort(walls, (size_t)n, sizeof(*walls), lw_wall_order);
    out->measured = true;
    out->p75_s = lw_rank(walls, n, 75);
    out->p90_s = lw_rank(walls, n, 90);
    out->max_s = walls[n - 1];
    out->seconds = out->p75_s < ZCL_LAND_WINDOW_FLOOR_S ? ZCL_LAND_WINDOW_FLOOR_S
                   : out->p75_s > ZCL_LAND_WINDOW_CEIL_S ? ZCL_LAND_WINDOW_CEIL_S
                                                          : out->p75_s;
}

struct lw_sample {
    int64_t any[ZCL_LAND_WINDOW_SAMPLE];
    int64_t same[ZCL_LAND_WINDOW_SAMPLE];
    int nany;
    int nsame;
};

/* Newest real proofs: up to SAMPLE overall and SAMPLE of `shape`. */
static void lw_sample_collect(const char *root, const char *shape,
                              const struct lw_attempt *a, size_t n,
                              struct lw_sample *s)
{
    char got[12];
    int64_t wall;
    for (size_t i = 0; i < n && i < LW_ATTEMPT_SCAN; i++) {
        bool want_any = s->nany < ZCL_LAND_WINDOW_SAMPLE;
        bool want_same = shape && s->nsame < ZCL_LAND_WINDOW_SAMPLE;
        if (!want_any && !want_same)
            break;
        if (!lw_attempt_wall(root, &a[i], &wall))
            continue;
        if (want_any)
            s->any[s->nany++] = wall;
        if (want_same && lw_attempt_selection(root, &a[i], got) &&
            strcmp(got, shape) == 0)
            s->same[s->nsame++] = wall;
    }
}

void zcl_land_window_estimate(const char *proof_root, const char *shape,
                              struct zcl_land_window_estimate *out)
{
    struct lw_attempt *a;
    struct lw_sample s;
    size_t n;
    memset(out, 0, sizeof(*out));
    out->seconds = out->p75_s = out->p90_s = out->max_s =
        ZCL_LAND_WINDOW_FALLBACK_S;
    memcpy(out->shape, "any", 4);
    if (shape && strcmp(shape, "exact") != 0 && strcmp(shape, "universal") != 0)
        shape = NULL;
    a = proof_root ? (struct lw_attempt *)zcl_calloc(
                         LW_ATTEMPT_SCAN, sizeof(*a), "dev_land_window.attempts")
                   : NULL;
    if (!a)
        return;
    memset(&s, 0, sizeof(s));
    if (!lw_estimate_attempts(proof_root, a, &n)) {
        free(a);
        return;
    }
    lw_sample_collect(proof_root, shape, a, n, &s);
    free(a);
    if (shape && s.nsame >= ZCL_LAND_WINDOW_MIN_SAMPLES)
        lw_estimate_fill(s.same, s.nsame, shape, out);
    else
        lw_estimate_fill(s.any, s.nany, "any", out);
}

bool zcl_land_window_attempt_shape(const char *proof_root, const char *local,
                                   const char *base, char shape[12])
{
    char prefix[96];
    struct lw_attempt *a;
    size_t n;
    bool got = false;
    shape[0] = '\0';
    if (!proof_root || !local || !base || strlen(local) != 40 ||
        strlen(base) != 40 ||
        !lw_printed(snprintf(prefix, sizeof(prefix), "%s-%s.", local, base),
                    sizeof(prefix)))
        return false;
    a = (struct lw_attempt *)zcl_calloc(64, sizeof(*a),
                                        "dev_land_window.attempt_shape");
    if (!a)
        return false;
    n = lw_attempts_list(proof_root, prefix, a, 64);
    got = n > 0 && lw_attempt_selection(proof_root, &a[0], shape);
    free(a);
    return got;
}

/* ── lander side: foreign windows ─────────────────────────────────────── */

/* Fold one counting window into the hit: past the grace it is stale, else
 * the latest-ending open window names the hit. */
static void lw_hit_take(struct zcl_land_window_hit *hit,
                        const struct lw_window *w, int64_t left,
                        int64_t grace_s)
{
    if (left <= -grace_s) {
        hit->stale++;
        return;
    }
    if (!hit->open || left > hit->seconds_left) {
        memcpy(hit->host, w->host, sizeof(hit->host));
        memcpy(hit->candidate, w->cand, sizeof(hit->candidate));
        memcpy(hit->base, w->base, sizeof(hit->base));
        hit->seconds_left = left;
    }
    hit->open = true;
    hit->open_count++;
}

bool zcl_land_window_foreign(const char *host, const char *base, int64_t now,
                             int64_t grace_s, struct zcl_land_window_hit *hit)
{
    struct zcl_command_reply scratch;
    struct lw_scan *sc;
    char base10[LW_SHA_SHOW + 1] = "";
    bool ok;
    if (!hit)
        return false;
    memset(hit, 0, sizeof(*hit));
    if (!host || !lw_host_ok(host) || now < 0 || grace_s < 0 || grace_s > 86400 ||
        (base && base[0] && !lw_sha_ok(base, strlen(base))))
        return false;
    if (base)
        lw_short(base10, base);
    sc = (struct lw_scan *)zcl_calloc(1, sizeof(*sc), "dev_land_window.scan");
    if (!sc)
        return false;
    zcl_command_reply_init(&scratch, "zcl.land_window.v1");
    sc->hit = hit;
    ok = lw_query(sc, host, base10, now, grace_s, &scratch);
    zcl_command_reply_free(&scratch);
    hit->skipped = sc->skipped;
    free(sc);
    return ok;
}

/* ── lander side: own window ──────────────────────────────────────────── */
#define LW_SELF_SCHEMA "zcl.land_window_self.v1"
enum { LW_SELF_ERROR = -1, LW_SELF_ABSENT = 0, LW_SELF_VALID = 1 };

struct lw_self_state {
    char cand[LW_SHA_MAX + 1];
    char base[LW_SHA_MAX + 1];
    long long start;
    long long expected;
    long long last;
};

static const char *lw_self_num(const char *p, long long *out)
{
    char *end;
    if (!p || !isdigit((unsigned char)*p))
        return NULL;
    errno = 0;
    *out = strtoll(p, &end, 10);
    return errno != ERANGE && (*end == ' ' || *end == '\n') ? end : NULL;
}

static bool lw_self_parse(char *line, struct lw_self_state *s)
{
    const char *p = lw_eat(line, LW_SELF_SCHEMA " ");
    p = p ? lw_run(p, ' ', s->cand, sizeof(s->cand)) : NULL;
    p = p ? lw_eat(p, " ") : NULL;
    p = p ? lw_run(p, ' ', s->base, sizeof(s->base)) : NULL;
    p = p ? lw_eat(p, " ") : NULL;
    p = p ? lw_self_num(p, &s->start) : NULL;
    p = p ? lw_eat(p, " ") : NULL;
    p = p ? lw_self_num(p, &s->expected) : NULL;
    p = p ? lw_eat(p, " ") : NULL;
    p = p ? lw_self_num(p, &s->last) : NULL;
    return p && strcmp(p, "\n") == 0 && s->expected >= s->start &&
           s->last >= s->start && lw_sha_ok(s->cand, strlen(s->cand)) &&
           lw_sha_ok(s->base, strlen(s->base));
}

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
static int lw_self_read(const char *path, struct lw_self_state *s)
{
    char line[512];
    struct stat st;
    FILE *f;
    int fd;
    memset(s, 0, sizeof(*s));
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC
#ifdef O_NONBLOCK
                    | O_NONBLOCK
#endif
             );
    if (fd < 0)
        return errno == ENOENT ? LW_SELF_ABSENT : LW_SELF_ERROR;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 1 ||
        st.st_size >= (off_t)sizeof(line) || !(f = fdopen(fd, "r"))) {
        (void)close(fd);
        return LW_SELF_ERROR;
    }
    if (fgets(line, sizeof(line), f) && fgetc(f) == EOF && !ferror(f) &&
        lw_self_parse(line, s)) {
        if (fclose(f) != 0)
            return LW_SELF_ERROR;
        return LW_SELF_VALID;
    }
    (void)fclose(f);
    return LW_SELF_ERROR;
}

static bool lw_self_write(const char *path, const struct lw_self_state *s)
{
    char tmp[4200];
    struct stat st;
    FILE *f;
    int fd;
    bool ok;
    if (!lw_printed(snprintf(tmp, sizeof(tmp), "%s.tmp", path), sizeof(tmp)))
        return false;
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        !(f = fdopen(fd, "w"))) {
        (void)close(fd);
        if (remove(tmp) != 0)
            return false;
        return false;
    }
    ok = fprintf(f, LW_SELF_SCHEMA " %s %s %lld %lld %lld\n", s->cand,
                 s->base, s->start, s->expected, s->last) > 0;
    ok = fclose(f) == 0 && ok;
    if (ok && rename(tmp, path) == 0)
        return true;
    if (remove(tmp) != 0)
        return false;
    return false;
}

static bool lw_minute_up(int64_t t, long long *out)
{
    if (!lw_add(t, 59, &t))
        return false;
    *out = t / 60 * 60;
    return true;
}

static int lw_mail_dir_present(void)
{
    char state[4096], dir[4200];
    struct stat st;
    if (!platform_state_root_existing(state, sizeof(state)))
        return 0;
    if (!lw_printed(snprintf(dir, sizeof(dir), "%s/mail", state), sizeof(dir)))
        return -1;
    if (stat(dir, &st) != 0)
        return errno == ENOENT ? 0 : -1;
    return S_ISDIR(st.st_mode) ? 1 : -1;
}

/* Post one row as `from`. No mail dir: nothing to coordinate, true. */
static bool lw_post_as(const char *from, const char *body)
{
    struct zcl_command_request sub;
    struct zcl_command_reply post;
    struct json_value args;
    bool ok;
    int present = lw_mail_dir_present();
    if (present <= 0)
        return present == 0;
    memset(&sub, 0, sizeof(sub));
    sub.spec = zcl_command_registry_find(zcl_command_catalog(),
                                         "dev.agent.mail", NULL);
    if (!sub.spec)
        return false;
    sub.view = "normal";
    json_init(&args);
    json_set_object(&args);
    ok = json_push_kv_str(&args, "action", "post") &&
         json_push_kv_str(&args, "to", "*") &&
         json_push_kv_str(&args, "kind", "note") &&
         json_push_kv_str(&args, "ref", LW_REF) &&
         json_push_kv_str(&args, "body", body) &&
         json_push_kv_str(&args, "from", from);
    sub.input = &args;
    zcl_command_reply_init(&post, "zcl.agent_mail.v1");
    if (ok)
        lw_mail_handler(&sub, &post);
    ok = ok && post.status == ZCL_COMMAND_STATUS_PASSED;
    zcl_command_reply_free(&post);
    json_free(&args);
    return ok;
}

static bool lw_self_post_window(const struct zcl_land_window_self *self,
                                const struct lw_self_state *s)
{
    char body[512];
    int64_t m = s->expected / 60;
    int n = snprintf(body, sizeof(body),
                     "LAND-WINDOW %s, candidate %.10s on base %.10s, proving "
                     "now, expected done %02d:%02dZ.", self->host, s->cand,
                     s->base, (int)((m / 60) % 24), (int)(m % 60));
    return lw_printed(n, sizeof(body)) && lw_post_as(self->from, body);
}

static bool lw_self_post_close(const struct zcl_land_window_self *self,
                               const struct lw_self_state *s, bool landed)
{
    char body[512];
    int n = snprintf(body, sizeof(body), "%s %s, candidate %.10s on base %.10s.",
                     landed ? "LANDED" : "RELEASED", self->host, s->cand, s->base);
    return lw_printed(n, sizeof(body)) && lw_post_as(self->from, body);
}

static bool lw_self_ok(const struct zcl_land_window_self *self)
{
    return self && self->sidecar && self->sidecar[0] && self->from &&
           self->from[0] && lw_host_ok(self->host);
}

static void lw_note(char *note, size_t cap, const char *verb,
                    const struct lw_self_state *s, int64_t expected)
{
    int64_t m = expected / 60;
    int n;
    if (expected > 0)
        n = snprintf(note, cap, "%s %.10s on base %.10s, expected done "
                     "%02d:%02dZ", verb, s->cand, s->base,
                     (int)((m / 60) % 24), (int)(m % 60));
    else
        n = snprintf(note, cap, "%s %.10s on base %.10s", verb, s->cand, s->base);
    if (!lw_printed(n, cap) && cap)
        note[0] = '\0';
}

enum zcl_land_window_act zcl_land_window_close(
    const struct zcl_land_window_self *self, const char *keep_candidate,
    const char *keep_base, const char *landed_candidate, char *note,
    size_t cap)
{
    struct lw_self_state s;
    bool landed;
    int rr;
    note[0] = '\0';
    if (!lw_self_ok(self))
        return ZCL_LAND_WINDOW_FAILED;
    rr = lw_self_read(self->sidecar, &s);
    if (rr != LW_SELF_VALID)
        return rr == LW_SELF_ABSENT ? ZCL_LAND_WINDOW_NONE : ZCL_LAND_WINDOW_FAILED;
    if (keep_candidate && keep_base && strcmp(keep_candidate, s.cand) == 0 &&
        strcmp(keep_base, s.base) == 0)
        return ZCL_LAND_WINDOW_NONE;
    landed = landed_candidate && strcmp(landed_candidate, s.cand) == 0;
    if (!lw_self_post_close(self, &s, landed)) {
        lw_note(note, cap, "close post failed for", &s, 0);
        return ZCL_LAND_WINDOW_FAILED;
    }
    if (remove(self->sidecar) != 0) {
        lw_note(note, cap, "close unlink failed for", &s, 0);
        return ZCL_LAND_WINDOW_FAILED;
    }
    lw_note(note, cap, landed ? "LANDED" : "RELEASED", &s, 0);
    return ZCL_LAND_WINDOW_CLOSED;
}

static bool lw_self_begin_ok(const struct zcl_land_window_self *self,
    const char *candidate, const char *base, int64_t now,
    const struct zcl_land_window_estimate *est)
{
    return lw_self_ok(self) && candidate && base && est && now >= 0 &&
           est->seconds >= 0 && lw_sha_ok(candidate, strlen(candidate)) &&
           lw_sha_ok(base, strlen(base));
}

enum zcl_land_window_act zcl_land_window_begin(
    const struct zcl_land_window_self *self, const char *candidate,
    const char *base, int64_t now, const struct zcl_land_window_estimate *est,
    char *note, size_t cap)
{
    struct lw_self_state s;
    int64_t done;
    long long expected;
    int rr;
    note[0] = '\0';
    if (!lw_self_begin_ok(self, candidate, base, now, est) ||
        !lw_add(now, est->seconds, &done) || !lw_minute_up(done, &expected))
        return ZCL_LAND_WINDOW_FAILED;
    rr = lw_self_read(self->sidecar, &s);
    if (rr == LW_SELF_ERROR)
        return ZCL_LAND_WINDOW_FAILED;
    if (rr == LW_SELF_VALID) {
        if (strcmp(s.cand, candidate) == 0 && strcmp(s.base, base) == 0)
            return ZCL_LAND_WINDOW_NONE;
        if (zcl_land_window_close(self, NULL, NULL, NULL, note, cap) ==
            ZCL_LAND_WINDOW_FAILED)
            return ZCL_LAND_WINDOW_FAILED;
    }
    memset(&s, 0, sizeof(s));
    if (!lw_copy(s.cand, sizeof(s.cand), candidate) ||
        !lw_copy(s.base, sizeof(s.base), base))
        return ZCL_LAND_WINDOW_FAILED;
    s.expected = expected;
    s.start = s.last = now;
    if (!lw_self_post_window(self, &s)) {
        lw_note(note, cap, "announce post failed for", &s, 0);
        return ZCL_LAND_WINDOW_FAILED;
    }
    if (!lw_self_write(self->sidecar, &s)) {
        if (!lw_self_post_close(self, &s, false))
            lw_note(note, cap, "announce save and rollback failed for", &s, 0);
        else
            lw_note(note, cap, "announced, sidecar write failed for", &s, 0);
        return ZCL_LAND_WINDOW_FAILED;
    }
    lw_note(note, cap, "announced", &s, s.expected);
    return ZCL_LAND_WINDOW_ANNOUNCED;
}

/* Proof start + the first of p75, p90, max at least REANNOUNCE_S ahead of
 * now, else now + 2 * REANNOUNCE_S. */
static bool lw_fresh_done(const struct lw_self_state *s,
                          const struct zcl_land_window_estimate *e, int64_t now,
                          int64_t *done)
{
    const int64_t q[3] = {e->p75_s, e->p90_s, e->max_s};
    int64_t threshold, value;
    if (!lw_add(now, ZCL_LAND_WINDOW_REANNOUNCE_S, &threshold))
        return false;
    for (int i = 0; i < 3; i++) {
        if (q[i] < 0 || !lw_add(s->start, q[i], &value))
            return false;
        if (value >= threshold) {
            *done = value;
            return true;
        }
    }
    return lw_add(now, 2 * ZCL_LAND_WINDOW_REANNOUNCE_S, done);
}

enum zcl_land_window_act zcl_land_window_tick(
    const struct zcl_land_window_self *self, const char *proof_root,
    int64_t now, char *note, size_t cap)
{
    struct zcl_land_window_estimate e;
    struct lw_self_state s;
    char shape[12];
    int64_t done;
    int rr;
    note[0] = '\0';
    if (!lw_self_ok(self) || now < 0)
        return ZCL_LAND_WINDOW_FAILED;
    rr = lw_self_read(self->sidecar, &s);
    if (rr != LW_SELF_VALID)
        return rr == LW_SELF_ABSENT ? ZCL_LAND_WINDOW_NONE : ZCL_LAND_WINDOW_FAILED;
    if (now < s.expected || now - s.last < ZCL_LAND_WINDOW_REANNOUNCE_S)
        return ZCL_LAND_WINDOW_NONE;
    zcl_land_window_estimate(
        proof_root,
        zcl_land_window_attempt_shape(proof_root, s.cand, s.base, shape) ? shape : NULL,
        &e);
    if (!lw_fresh_done(&s, &e, now, &done) || !lw_minute_up(done, &s.expected))
        return ZCL_LAND_WINDOW_FAILED;
    s.last = now;
    if (!lw_self_post_window(self, &s)) {
        lw_note(note, cap, "re-announce post failed for", &s, 0);
        return ZCL_LAND_WINDOW_FAILED;
    }
    if (!lw_self_write(self->sidecar, &s)) {
        lw_note(note, cap, lw_self_post_close(self, &s, false)
                           ? "re-announce save failed for"
                           : "re-announce save and rollback failed for", &s, 0);
        return ZCL_LAND_WINDOW_FAILED;
    }
    lw_note(note, cap, "re-announced overrun", &s, s.expected);
    return ZCL_LAND_WINDOW_REANNOUNCED;
}

bool zcl_land_window_host_ok(const char *host)
{
    return lw_host_ok(host);
}
