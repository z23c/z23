/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: strict printable-ASCII JSON for volunteer telemetry records. */
#include "command/native_contrib_telemetry_priv.h"

#include <stdio.h>
#include <string.h>

struct ctel_jb {
    char *p;
    size_t n;
    size_t cap;
    bool bad;
};

int zcl_contrib_telemetry_outcome_kind(const char *s)
{
    static const char *const name[] = {
        "landed", "driver_fail", "net_err", "rejected", "yielded_tie",
        "preflight_caught", "paused", "submitted", "local_fail", "yielded"
    };
    static const int kind[] = { 1, 2, 3, 4, 4, 5, 5, 1, 2, 4 };
    static_assert(sizeof name / sizeof name[0] == sizeof kind / sizeof kind[0],
                  "outcome kinds");
    size_t i;
    if (!s)
        return 0;
    for (i = 0; i < sizeof name / sizeof name[0]; i++)
        if (strcmp(s, name[i]) == 0)
            return kind[i];
    return 0;
}

int ctel_event_ok(const struct zcl_contrib_telemetry_event *ev)
{
    if (!ev || (unsigned)ev->state >= (unsigned)ZCL_CFSM_COUNT)
        return 0;
    if (!zcl_contrib_telemetry_outcome_kind(ev->outcome))
        return 0;
    if (ev->ts_unix < 0 || ev->turnaround_s < 0 || ev->tokens_used < 0)
        return 0;
    return ev->elapsed_s >= 0;
}

static void jb_add(struct ctel_jb *b, const char *s)
{
    size_t n;
    if (!b || b->bad || !s) {
        if (b)
            b->bad = true;
        return;
    }
    n = strlen(s);
    if (b->n > b->cap || n > b->cap - b->n) {
        b->bad = true;
        return;
    }
    memcpy(b->p + b->n, s, n);
    b->n += n;
    if (b->n < b->cap)
        b->p[b->n] = '\0';
}

static void jb_ch(struct ctel_jb *b, char c)
{
    char tmp[2];
    tmp[0] = c;
    tmp[1] = '\0';
    jb_add(b, tmp);
}

static void jb_str(struct ctel_jb *b, const char *s, size_t max)
{
    size_t i;
    jb_ch(b, '"');
    if (!s)
        s = "";
    for (i = 0; i < max && s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e) {
            jb_ch(b, '?');
            continue;
        }
        if (c == '"' || c == '\\')
            jb_ch(b, '\\');
        jb_ch(b, (char)c);
    }
    jb_ch(b, '"');
}

static void jb_i64(struct ctel_jb *b, int64_t v)
{
    char tmp[32];
    snprintf(tmp, sizeof tmp, "%lld", (long long)v);
    jb_add(b, tmp);
}

static void jb_key(struct ctel_jb *b, const char *key, int comma)
{
    if (comma)
        jb_ch(b, ',');
    jb_ch(b, '"');
    jb_add(b, key);
    jb_add(b, "\":");
}

size_t ctel_jf_emit(const struct ctel_jf *rows, size_t n, char *dst, size_t cap)
{
    struct ctel_jb b;
    size_t i;
    if (!rows || !dst || cap < 2)
        return 0;
    dst[0] = '\0';
    b.p = dst;
    b.n = 0;
    b.cap = cap - 1;
    b.bad = false;
    jb_ch(&b, '{');
    for (i = 0; i < n; i++) {
        jb_key(&b, rows[i].key, i != 0);
        if (rows[i].kind == JF_STR)
            jb_str(&b, rows[i].str, 256);
        else if (rows[i].kind == JF_I64)
            jb_i64(&b, rows[i].num);
        else
            jb_add(&b, rows[i].num ? "true" : "false");
    }
    jb_ch(&b, '}');
    if (b.bad || b.n == 0 || b.n >= b.cap)
        return 0;
    dst[b.n] = '\0';
    return b.n;
}

size_t ctel_format_event(const struct zcl_contrib_telemetry_event *ev,
                         char *dst, size_t cap)
{
    struct ctel_jf rows[12];
    if (!ctel_event_ok(ev))
        return 0;
    rows[0] = (struct ctel_jf){"schema", JF_STR, "zcl.contrib_telemetry_event.v1", 0};
    rows[1] = (struct ctel_jf){"ts_unix", JF_I64, NULL, ev->ts_unix};
    rows[2] = (struct ctel_jf){"state", JF_STR, zcl_contrib_fsm_name(ev->state), 0};
    rows[3] = (struct ctel_jf){"outcome", JF_STR, ev->outcome, 0};
    rows[4] = (struct ctel_jf){"card_id", JF_STR, ev->card_id, 0};
    rows[5] = (struct ctel_jf){"area", JF_STR, ev->area, 0};
    rows[6] = (struct ctel_jf){"driver", JF_STR, ev->driver, 0};
    rows[7] = (struct ctel_jf){"turnaround_s", JF_I64, NULL, ev->turnaround_s};
    rows[8] = (struct ctel_jf){"tokens_used", JF_I64, NULL, ev->tokens_used};
    rows[9] = (struct ctel_jf){"elapsed_s", JF_I64, NULL, ev->elapsed_s};
    rows[10] = (struct ctel_jf){"landed_commit", JF_STR, ev->landed_commit, 0};
    rows[11] = (struct ctel_jf){"reason", JF_STR, ev->reason, 0};
    return ctel_jf_emit(rows, 12, dst, cap);
}

size_t ctel_format_status(const struct zcl_contrib_live_status *st,
                          char *dst, size_t cap)
{
    struct ctel_jf rows[24];
    if (!st || (unsigned)st->state >= (unsigned)ZCL_CFSM_COUNT)
        return 0;
    rows[0] = (struct ctel_jf){"schema", JF_STR, "zcl.contrib_live_status.v1", 0};
    rows[1] = (struct ctel_jf){"updated_at_unix", JF_I64, NULL, st->updated_at_unix};
    rows[2] = (struct ctel_jf){"state", JF_STR, zcl_contrib_fsm_name(st->state), 0};
    rows[3] = (struct ctel_jf){"pubkey", JF_STR, st->pubkey, 0};
    rows[4] = (struct ctel_jf){"handle", JF_STR, st->handle, 0};
    rows[5] = (struct ctel_jf){"driver", JF_STR, st->driver, 0};
    rows[6] = (struct ctel_jf){"compute_mode", JF_STR, st->compute_mode, 0};
    rows[7] = (struct ctel_jf){"active_card_id", JF_STR, st->active_card_id, 0};
    rows[8] = (struct ctel_jf){"step_started_unix", JF_I64, NULL, st->step_started_unix};
    rows[9] = (struct ctel_jf){"tier", JF_I64, NULL, st->tier};
    rows[10] = (struct ctel_jf){"rank", JF_I64, NULL, st->rank};
    rows[11] = (struct ctel_jf){"total_ranked", JF_I64, NULL, st->total_ranked};
    rows[12] = (struct ctel_jf){"landed_commits", JF_I64, NULL, st->landed_commits};
    rows[13] = (struct ctel_jf){"current_streak", JF_I64, NULL, st->current_streak};
    rows[14] = (struct ctel_jf){"preflight_caught_total", JF_I64, NULL,
                                st->preflight_caught_total};
    rows[15] = (struct ctel_jf){"lines_added", JF_I64, NULL, st->lines_added};
    rows[16] = (struct ctel_jf){"lines_deleted", JF_I64, NULL, st->lines_deleted};
    rows[17] = (struct ctel_jf){"jobs_24h", JF_I64, NULL, st->jobs_24h};
    rows[18] = (struct ctel_jf){"tokens_24h", JF_I64, NULL, st->tokens_24h};
    rows[19] = (struct ctel_jf){"minutes_24h", JF_I64, NULL, st->minutes_24h};
    rows[20] = (struct ctel_jf){"submissions_1h", JF_I64, NULL, st->submissions_1h};
    rows[21] = (struct ctel_jf){"consecutive_local_fails", JF_I64, NULL,
                                st->consecutive_local_fails};
    rows[22] = (struct ctel_jf){"paused", JF_BOOL, NULL, st->paused ? 1 : 0};
    rows[23] = (struct ctel_jf){"pause_reason", JF_STR, st->pause_reason, 0};
    return ctel_jf_emit(rows, 24, dst, cap);
}
