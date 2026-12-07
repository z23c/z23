/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pure trailing-window budget, backoff, and driver circuit breaker. */
#include "command/native_contrib_telemetry_priv.h"

#include <string.h>

struct ctel_tally {
    int64_t jobs, tokens, elapsed, subs;
    int local_run, net_run, local_tail, net_tail, last, bad;
};

static int64_t ctel_sat_add(int64_t a, int64_t b)
{
    if (a < 0)
        a = 0;
    if (b < 0)
        b = 0;
    if (a > INT64_MAX - b)
        return INT64_MAX;
    return a + b;
}

static int64_t ctel_sat_mul(int64_t a, int64_t b)
{
    if (a <= 0 || b <= 0)
        return 0;
    if (a > INT64_MAX / b)
        return INT64_MAX;
    return a * b;
}

static bool ts_in(int64_t ts, int64_t now, int64_t window)
{
    if (ts < 0 || now < 0 || ts > now)
        return false;
    if (now < window)
        return true;
    return ts > now - window;
}

static void tally_one(struct ctel_tally *t, const struct zcl_contrib_telemetry_event *ev,
                      int64_t now)
{
    int kind = zcl_contrib_telemetry_outcome_kind(ev->outcome);
    if (!kind || ev->ts_unix < 0 || ev->tokens_used < 0 || ev->elapsed_s < 0) {
        t->bad = 1;
        return;
    }
    if (kind == 2) {
        if (t->local_run < 64)
            t->local_run++;
        t->net_run = 0;
    } else if (kind == 3) {
        if (t->net_run < 64)
            t->net_run++;
        t->local_run = 0;
    } else {
        t->local_run = 0;
        t->net_run = 0;
    }
    t->local_tail = t->local_run;
    t->net_tail = t->net_run;
    t->last = kind;
    if (!ts_in(ev->ts_unix, now, 86400))
        return;
    t->jobs = ctel_sat_add(t->jobs, 1);
    t->tokens = ctel_sat_add(t->tokens, ev->tokens_used);
    t->elapsed = ctel_sat_add(t->elapsed, ev->elapsed_s);
    if (ts_in(ev->ts_unix, now, 3600) && (kind == 1 || kind == 4))
        t->subs = ctel_sat_add(t->subs, 1);
}

/* cooldown = base * 2^count, capped. count 1 => base*2. */
static int64_t backoff_pow(int64_t base, int count, int64_t cap)
{
    int64_t v;
    int i;
    if (count < 1)
        count = 1;
    if (base <= 0 || base >= cap)
        return base <= 0 ? 0 : cap;
    v = base;
    for (i = 0; i < count; i++) {
        if (v > cap / 2)
            return cap;
        v *= 2;
        if (v >= cap)
            return cap;
    }
    return v;
}

static int64_t cooldown_for(const struct ctel_tally *t, int64_t now)
{
    int64_t jitter = now > 0 ? now % 30 : 0;
    if (t->local_tail > 0)
        return backoff_pow(60, t->local_tail, 1800);
    if (t->net_tail > 0)
        return backoff_pow(15, t->net_tail, 600);
    if (t->last == 1)
        return 5;
    return 30 + jitter;
}

static bool limits_ok(const struct zcl_contrib_budget_limits *lim)
{
    if (!lim)
        return false;
    if (lim->max_jobs_per_day < 0 || lim->max_tokens_per_day < 0)
        return false;
    if (lim->max_driver_minutes_per_day < 0 || lim->max_submissions_per_hour < 0)
        return false;
    return true;
}

static void verdict_deny(struct zcl_contrib_budget_verdict *out, const char *why,
                         int breaker)
{
    out->allowed = false;
    out->engage_circuit_breaker = breaker ? true : false;
    ctel_copy(out->reason, sizeof out->reason, why);
}

static bool verdict_from(const struct ctel_tally *t,
                         const struct zcl_contrib_budget_limits *lim,
                         int64_t now, struct zcl_contrib_budget_verdict *out)
{
    int need = lim->circuit_breaker_fails > 0 ? lim->circuit_breaker_fails : 5;
    int64_t minute_cap = ctel_sat_mul(lim->max_driver_minutes_per_day, 60);
    out->cooldown_s = cooldown_for(t, now);
    if (t->bad)
        verdict_deny(out, "bad_event", 0);
    else if (t->local_tail >= need)
        verdict_deny(out, "driver_circuit_breaker", 1);
    else if (t->jobs > lim->max_jobs_per_day)
        verdict_deny(out, "jobs_per_day", 0);
    else if (t->tokens > lim->max_tokens_per_day)
        verdict_deny(out, "tokens_per_day", 0);
    else if (t->elapsed > minute_cap)
        verdict_deny(out, "driver_minutes_per_day", 0);
    else if (t->subs > lim->max_submissions_per_hour)
        verdict_deny(out, "submissions_per_hour", 0);
    else {
        out->allowed = true;
        ctel_copy(out->reason, sizeof out->reason, "ok");
    }
    return true;
}

bool zcl_contrib_telemetry_eval_budget(
    const struct zcl_contrib_telemetry_event *events, size_t n_events,
    int64_t now_unix, const struct zcl_contrib_budget_limits *lim,
    struct zcl_contrib_budget_verdict *out)
{
    struct ctel_tally t;
    size_t i;
    if (!out)
        return ctel_fail("budget missing out");
    memset(out, 0, sizeof *out);
    if (!limits_ok(lim) || (n_events > 0 && !events)) {
        verdict_deny(out, "bad_args", 0);
        return ctel_fail("budget bad args");
    }
    memset(&t, 0, sizeof t);
    for (i = 0; i < n_events; i++)
        tally_one(&t, &events[i], now_unix);
    return verdict_from(&t, lim, now_unix, out);
}
