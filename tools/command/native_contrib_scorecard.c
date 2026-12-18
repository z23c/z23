/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pure-ASCII live volunteer scorecard. No ANSI, no allocation.
 * A short buffer stores a prefix of the full card and stays NUL-terminated. */
#include "command/native_contrib_telemetry.h"

#include <stdio.h>
#include <string.h>

struct sc_w {
    char *p;
    size_t cap;
    size_t n;
};

static void sc_put(struct sc_w *w, char c, int raw)
{
    unsigned char u = (unsigned char)c;
    if (!raw && (u < 0x20 || u > 0x7e))
        c = '?';
    if (w->cap > 0 && w->n + 1 < w->cap)
        w->p[w->n] = c;
    w->n++;
}

static void sc_lit(struct sc_w *w, const char *s)
{
    if (!s)
        return;
    while (*s)
        sc_put(w, *s++, 1);
}

static void sc_txt(struct sc_w *w, const char *s, size_t max)
{
    size_t i;
    if (!s)
        s = "";
    for (i = 0; i < max && s[i]; i++)
        sc_put(w, s[i], 0);
}

static void sc_i64(struct sc_w *w, int64_t v)
{
    char tmp[32];
    int n;
    if (v < 0)
        v = 0;
    n = snprintf(tmp, sizeof tmp, "%lld", (long long)v);
    if (n > 0)
        sc_lit(w, tmp);
}

static int sc_le(int i, int64_t den, int64_t num)
{
    int64_t left;
    if (i <= 0)
        return 1;
    if (den > INT64_MAX / i)
        return 0;
    left = den * (int64_t)i;
    if (num > INT64_MAX / 20)
        return 1;
    return left <= num * 20;
}

static int sc_fill(int64_t num, int64_t den)
{
    int i;
    if (num <= 0 || den <= 0)
        return 0;
    if (num >= den)
        return 20;
    for (i = 20; i >= 1; i--)
        if (sc_le(i, den, num))
            return i;
    return 0;
}

static void sc_bar(struct sc_w *w, int fill)
{
    int i;
    if (fill < 0)
        fill = 0;
    if (fill > 20)
        fill = 20;
    sc_put(w, '[', 1);
    for (i = 0; i < 20; i++)
        sc_put(w, i < fill ? '#' : '.', 1);
    sc_put(w, ']', 1);
}

static void sc_header(struct sc_w *w, const struct zcl_contrib_live_status *st)
{
    sc_lit(w, "Handle: ");
    sc_txt(w, st->handle, sizeof st->handle);
    sc_lit(w, "  Pubkey: ");
    sc_txt(w, st->pubkey, 8);
    sc_lit(w, "...  ");
    sc_lit(w, "TIER ");
    if (st->tier < 0 || st->tier > 2)
        sc_lit(w, "?");
    else
        sc_i64(w, st->tier);
    sc_lit(w, "  Mode: ");
    sc_txt(w, st->compute_mode, sizeof st->compute_mode);
    sc_lit(w, "  Driver: ");
    sc_txt(w, st->driver, sizeof st->driver);
    sc_put(w, '\n', 1);
}

static void sc_fsm(struct sc_w *w, const struct zcl_contrib_live_status *st)
{
    sc_lit(w, "FSM: [CLAIM > EXEC > PREFLIGHT > PUBLISH > LAND]  step=");
    sc_lit(w, zcl_contrib_fsm_name(st->state));
    sc_put(w, '\n', 1);
}

static void sc_budget(struct sc_w *w, const struct zcl_contrib_live_status *st,
                      const struct zcl_contrib_budget_limits *lim)
{
    int64_t jobs = lim ? lim->max_jobs_per_day : 0;
    int64_t tokens = lim ? lim->max_tokens_per_day : 0;
    int64_t minutes = lim ? lim->max_driver_minutes_per_day : 0;
    int64_t subs = lim ? lim->max_submissions_per_hour : 0;
    int64_t used = st->jobs_24h < 0 ? 0 : st->jobs_24h;
    sc_lit(w, "Budget: jobs ");
    sc_i64(w, used);
    sc_put(w, '/', 1);
    sc_i64(w, jobs < 0 ? 0 : jobs);
    sc_put(w, ' ', 1);
    sc_bar(w, sc_fill(used, jobs < 0 ? 0 : jobs));
    sc_lit(w, " tokens ");
    sc_i64(w, st->tokens_24h);
    sc_put(w, '/', 1);
    sc_i64(w, tokens < 0 ? 0 : tokens);
    sc_lit(w, " minutes ");
    sc_i64(w, st->minutes_24h);
    sc_put(w, '/', 1);
    sc_i64(w, minutes < 0 ? 0 : minutes);
    sc_lit(w, " sub/h ");
    sc_i64(w, st->submissions_1h);
    sc_put(w, '/', 1);
    sc_i64(w, subs < 0 ? 0 : subs);
    sc_put(w, '\n', 1);
}

static void sc_impact(struct sc_w *w, const struct zcl_contrib_live_status *st)
{
    int64_t rank = st->rank < 0 ? 0 : st->rank;
    int64_t total = st->total_ranked < 0 ? 0 : st->total_ranked;
    sc_lit(w, "Impact: landed ");
    sc_i64(w, st->landed_commits);
    sc_lit(w, "  lines +");
    sc_i64(w, st->lines_added);
    sc_lit(w, " / -");
    sc_i64(w, st->lines_deleted);
    sc_lit(w, "  streak ");
    sc_i64(w, st->current_streak);
    sc_lit(w, "  rank #");
    sc_i64(w, rank);
    sc_lit(w, " / ");
    sc_i64(w, total);
    sc_put(w, '\n', 1);
}

static int64_t sc_first_pct(const struct zcl_contrib_telemetry_event *ev, size_t n)
{
    size_t i, attempts = 0, landed = 0;
    if (!ev)
        return 100;
    for (i = 0; i < n; i++) {
        if (ev[i].outcome[0] == '\0')
            continue;
        if (strcmp(ev[i].outcome, "paused") == 0)
            continue;
        attempts++;
        if (strcmp(ev[i].outcome, "landed") == 0)
            landed++;
    }
    if (attempts == 0)
        return 100;
    return (int64_t)((landed * 100u) / attempts);
}

static int sc_min_fill(int64_t a, int64_t b, int64_t c, int64_t d)
{
    int fa = sc_fill(a, b);
    int fb = sc_fill(c, d);
    return fa < fb ? fa : fb;
}

static void sc_next_body(struct sc_w *w, const struct zcl_contrib_live_status *st,
                         const struct zcl_contrib_telemetry_event *recent, size_t n)
{
    int64_t landed = st->landed_commits < 0 ? 0 : st->landed_commits;
    int64_t pct;
    if (st->tier == 0) {
        sc_lit(w, "T0->T1 ");
        sc_bar(w, sc_fill(landed, 3));
        sc_lit(w, " landed ");
        sc_i64(w, landed);
        sc_lit(w, "/3");
        return;
    }
    if (st->tier == 1) {
        pct = sc_first_pct(recent, n);
        sc_lit(w, "T1->T2 ");
        sc_bar(w, sc_min_fill(landed, 15, pct, 80));
        sc_lit(w, " first-try ");
        sc_i64(w, pct);
        sc_lit(w, "% need 80%");
        return;
    }
    if (st->tier == 2) {
        sc_lit(w, "T2 ");
        sc_bar(w, 20);
        sc_lit(w, " complete");
        return;
    }
    sc_lit(w, "? ");
    sc_bar(w, 0);
    sc_lit(w, " held");
}

static void sc_event(struct sc_w *w, const struct zcl_contrib_telemetry_event *ev)
{
    sc_lit(w, "card=");
    sc_txt(w, ev->card_id, 16);
    sc_lit(w, " area=");
    sc_txt(w, ev->area, 12);
    sc_lit(w, " turnaround_s=");
    sc_i64(w, ev->turnaround_s);
    sc_lit(w, " tokens=");
    sc_i64(w, ev->tokens_used);
    sc_lit(w, " outcome=");
    sc_txt(w, ev->outcome, 24);
    sc_put(w, '\n', 1);
}

static void sc_events(struct sc_w *w, const struct zcl_contrib_telemetry_event *recent,
                      size_t n)
{
    size_t i, start = 0;
    sc_lit(w, "Events:\n");
    if (!recent || n == 0) {
        sc_lit(w, "(none)\n");
        return;
    }
    if (n > 5)
        start = n - 5;
    for (i = start; i < n; i++)
        sc_event(w, &recent[i]);
}

static void sc_finish(struct sc_w *w)
{
    if (w->n >= w->cap) {
        w->p[w->cap - 1] = '\0';
        w->n = w->cap - 1;
        return;
    }
    w->p[w->n] = '\0';
}

size_t zcl_contrib_scorecard_render(const struct zcl_contrib_live_status *st,
                                    const struct zcl_contrib_budget_limits *lim,
                                    const struct zcl_contrib_telemetry_event *recent,
                                    size_t n_recent, char *out, size_t cap)
{
    struct sc_w w;
    if (!out || cap == 0)
        return 0;
    out[0] = '\0';
    if (!st)
        return 0;
    w.p = out;
    w.cap = cap;
    w.n = 0;
    sc_header(&w, st);
    sc_fsm(&w, st);
    sc_budget(&w, st, lim);
    sc_lit(&w, "Preflight Shield: ");
    sc_i64(&w, st->preflight_caught_total);
    sc_put(&w, '\n', 1);
    sc_impact(&w, st);
    sc_lit(&w, "Next: ");
    sc_next_body(&w, st, recent, n_recent);
    sc_put(&w, '\n', 1);
    sc_events(&w, recent, n_recent);
    sc_finish(&w);
    return w.n;
}
