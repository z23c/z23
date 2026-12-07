/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: quota backoff, per-card failure block, and S/M/L driver fit.
 *          The tick probes a driver before it selects a job, so the live
 *          path stays ap_pick_driver_from_probe. Callers that already know
 *          the card use zcl_contrib_autopilot_pick_driver_for_card. */
#include "command/native_contrib_autopilot_priv.h"
#include <stdint.h>
#include <string.h>

static char ap_fold(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return (char)(c - 'A' + 'a');
    return (char)c;
}
static int ap_has_ci(const char *hay, size_t n, const char *needle)
{
    size_t i;
    size_t j;
    size_t m = 0;
    if (!hay || !needle) return 0;
    while (needle[m]) m++;
    if (m == 0 || m > n) return 0;
    for (i = 0; i + m <= n; i++) {
        if (hay[i] == '\0') return 0;
        for (j = 0; j < m; j++) {
            unsigned char h = (unsigned char)hay[i + j];
            if (h == 0 || ap_fold(h) != ap_fold((unsigned char)needle[j]))
                break;
        }
        if (j == m) return 1;
    }
    return 0;
}
static int ap_is_fail(const char *outcome)
{
    if (!outcome) return 0;
    if (strcmp(outcome, "local_fail") == 0) return 1;
    return strcmp(outcome, "driver_fail") == 0;
}
static int ap_quota_reason(const char *reason)
{
    if (ap_has_ci(reason, 64, "quota")) return 1;
    if (ap_has_ci(reason, 64, "rate_limit")) return 1;
    return ap_has_ci(reason, 64, "429");
}
static int ap_later(const struct zcl_contrib_telemetry_event *ev, size_t i,
                    size_t j)
{
    if (ev[i].ts_unix != ev[j].ts_unix) return ev[i].ts_unix > ev[j].ts_unix;
    return i > j;
}
static int ap_before(const struct zcl_contrib_telemetry_event *ev, size_t i,
                     size_t j)
{
    if (ev[i].ts_unix != ev[j].ts_unix) return ev[i].ts_unix < ev[j].ts_unix;
    return i < j;
}
static int ap_latest_idx(const struct zcl_contrib_telemetry_event *ev, size_t n,
                         const char *id, size_t *out)
{
    size_t i;
    size_t best = 0;
    int have = 0;
    if (!ev || !id || !id[0] || !out) return 0;
    for (i = 0; i < n; i++) {
        if (strcmp(ev[i].driver, id) != 0) continue;
        if (!have || ap_later(ev, i, best)) {
            best = i;
            have = 1;
        }
    }
    if (have) *out = best;
    return have;
}
static int ap_prev_idx(const struct zcl_contrib_telemetry_event *ev, size_t n,
                       const char *id, size_t cur, size_t *out)
{
    size_t i;
    size_t best = 0;
    int have = 0;
    for (i = 0; i < n; i++) {
        if (i == cur || strcmp(ev[i].driver, id) != 0) continue;
        if (!ap_before(ev, i, cur)) continue;
        if (!have || ap_before(ev, best, i)) {
            best = i;
            have = 1;
        }
    }
    if (have) *out = best;
    return have;
}
static int ap_quota_at(const struct zcl_contrib_telemetry_event *ev, size_t i)
{
    return ap_is_fail(ev[i].outcome) && ap_quota_reason(ev[i].reason);
}
static int ap_quota_streak(const struct zcl_contrib_telemetry_event *ev,
                           size_t n, const char *id, size_t idx)
{
    int streak = 0;
    for (;;) {
        size_t prev;
        if (!ap_quota_at(ev, idx)) break;
        if (streak < 3) streak++;
        if (streak >= 3) return 3;
        if (!ap_prev_idx(ev, n, id, idx, &prev)) break;
        idx = prev;
    }
    return streak;
}

int64_t ap_driver_cooldown_s(const struct zcl_contrib_telemetry_event *ev,
                             size_t n, const char *id)
{
    size_t idx;
    int streak;
    if (!ap_latest_idx(ev, n, id, &idx)) return 0;
    if (!ap_is_fail(ev[idx].outcome)) return 0;
    if (!ap_quota_reason(ev[idx].reason))
        return (int64_t)AP_DRIVER_FAILOVER_COOLDOWN_S;
    streak = ap_quota_streak(ev, n, id, idx);
    if (streak >= 3) return 21600;
    if (streak == 2) return 7200;
    return (int64_t)AP_DRIVER_FAILOVER_COOLDOWN_S;
}

int ap_driver_cooling_adaptive(const struct zcl_contrib_telemetry_event *ev,
                               size_t n, const char *id, int64_t now)
{
    return ap_driver_cooling(ev, n, id, now);
}

int ap_driver_card_blocked(const struct zcl_contrib_telemetry_event *ev,
                           size_t n, const char *card_id, const char *id,
                           int64_t now_unix)
{
    size_t i;
    if (!ev || !card_id || !card_id[0] || !id || !id[0]) return 0;
    for (i = 0; i < n; i++) {
        uint64_t age;
        if (strcmp(ev[i].driver, id) != 0) continue;
        if (strcmp(ev[i].card_id, card_id) != 0) continue;
        if (!ap_is_fail(ev[i].outcome)) continue;
        if (ev[i].ts_unix > now_unix) continue;
        age = (uint64_t)now_unix - (uint64_t)ev[i].ts_unix;
        if (age < 86400u) return 1;
    }
    return 0;
}
static int ap_ok_outcome(const char *o)
{
    if (!o) return 0;
    if (strcmp(o, "landed") == 0) return 1;
    if (strcmp(o, "submitted") == 0) return 1;
    return strcmp(o, "accepted") == 0;
}
static void ap_add_tok(int64_t *sum, int64_t tok)
{
    if (tok <= 0 || !sum) return;
    if (*sum > INT64_MAX - tok) {
        *sum = INT64_MAX;
        return;
    }
    *sum += tok;
}
static void ap_bump(int64_t *n)
{
    if (n && *n < INT64_MAX) *n += 1;
}
static void ap_tally(const struct zcl_contrib_telemetry_event *ev, size_t n,
                     const char *id, int64_t *ok, int64_t *fails, int64_t *sum)
{
    size_t i;
    *ok = 0;
    *fails = 0;
    *sum = 0;
    if (!ev || !id || !id[0]) return;
    for (i = 0; i < n; i++) {
        if (strcmp(ev[i].driver, id) != 0) continue;
        if (ap_ok_outcome(ev[i].outcome)) ap_bump(ok);
        else if (ap_is_fail(ev[i].outcome)) ap_bump(fails);
        ap_add_tok(sum, ev[i].tokens_used);
    }
}
static int64_t ap_avg_tok_k(int64_t ok, int64_t sum)
{
    int64_t per;
    int64_t k;
    if (ok <= 0) return 10;
    if (sum < 0) sum = 0;
    per = sum / ok;
    k = per / 1000;
    if (k < 1) return 1;
    return k;
}
static int64_t ap_eff(int64_t ok, int64_t fails, int64_t sum)
{
    int64_t avg;
    int64_t pen;
    int64_t num;
    if (ok < 0) ok = 0;
    if (fails < 0) fails = 0;
    if (ok > (INT64_MAX / 10000) - 1) ok = (INT64_MAX / 10000) - 1;
    if (fails > (INT64_MAX - 1) / 2) fails = (INT64_MAX - 1) / 2;
    avg = ap_avg_tok_k(ok, sum);
    pen = 1 + 2 * fails;
    if (pen > INT64_MAX / avg) return 0;
    num = (ok + 1) * 10000;
    return num / (avg * pen);
}
static int ap_named(const char *id, const char *a, const char *b)
{
    if (!id) return 0;
    if (strcmp(id, a) == 0) return 1;
    return b && strcmp(id, b) == 0;
}
static int ap_tier_of(const char *id)
{
    if (ap_named(id, "ollama", "opencode") || ap_named(id, "grok", NULL))
        return 1;
    if (ap_named(id, "codex", "agy")) return 2;
    if (ap_named(id, "claude", "custom")) return 3;
    return 0;
}
static int64_t ap_fit_s(int tier)
{
    if (tier == 1) return 3000;
    if (tier == 2) return 1500;
    return 0;
}
static int64_t ap_fit_m(int tier)
{
    if (tier == 2) return 2500;
    if (tier == 1) return 1000;
    if (tier == 3) return 1500;
    return 0;
}
static int64_t ap_fit_l(int tier)
{
    if (tier == 3) return 3000;
    if (tier == 2) return 1500;
    return 0;
}
static int64_t ap_tier_fit(int tier, const char *diff)
{
    if (!diff || diff[0] == '\0' || diff[1] != '\0') return 0;
    if (diff[0] == 'S') return ap_fit_s(tier);
    if (diff[0] == 'M') return ap_fit_m(tier);
    if (diff[0] == 'L') return ap_fit_l(tier);
    return 0;
}

int64_t ap_driver_score_for_card(const struct zcl_contrib_telemetry_event *ev,
                                 size_t n, const char *id,
                                 const char *difficulty)
{
    int64_t ok;
    int64_t fails;
    int64_t sum;
    int64_t eff;
    int64_t fit;
    ap_tally(ev, n, id, &ok, &fails, &sum);
    eff = ap_eff(ok, fails, sum);
    fit = ap_tier_fit(ap_tier_of(id), difficulty);
    if (fit > 0 && eff > INT64_MAX - fit) return INT64_MAX;
    return fit + eff;
}
static int ap_open(const struct zcl_contrib_driver_probe *d,
                   const struct zcl_contrib_telemetry_event *ev, size_t n,
                   const char *card, int64_t now)
{
    if (!ap_driver_ready(d)) return 0;
    if (ap_driver_cooling_adaptive(ev, n, d->id, now)) return 0;
    if (ap_driver_card_blocked(ev, n, card, d->id, now)) return 0;
    return 1;
}
static const struct zcl_contrib_driver_probe *
ap_best_scored(const struct zcl_contrib_probe_result *pr,
               const struct zcl_contrib_telemetry_event *ev, size_t n,
               const char *card, const char *diff, int64_t now)
{
    const struct zcl_contrib_driver_probe *best = NULL;
    int64_t best_sc = 0;
    int i;
    if (!pr) return NULL;
    for (i = 0; i < pr->driver_count && i < 7; i++) {
        const struct zcl_contrib_driver_probe *d = &pr->drivers[i];
        int64_t sc;
        if (!ap_open(d, ev, n, card, now)) continue;
        sc = ap_driver_score_for_card(ev, n, d->id, diff);
        if (!best || sc > best_sc) {
            best = d;
            best_sc = sc;
        }
    }
    return best;
}
static const struct zcl_contrib_driver_probe *
ap_first_open(const struct zcl_contrib_probe_result *pr,
              const struct zcl_contrib_telemetry_event *ev, size_t n,
              const char *card, int64_t now)
{
    int i;
    if (!pr) return NULL;
    for (i = 0; i < pr->driver_count && i < 7; i++) {
        if (ap_open(&pr->drivers[i], ev, n, card, now))
            return &pr->drivers[i];
    }
    return NULL;
}
static const struct zcl_contrib_driver_probe *
ap_best_unscored(const struct zcl_contrib_probe_result *pr,
                 const struct zcl_contrib_telemetry_event *ev, size_t n,
                 const char *card, int64_t now)
{
    const struct zcl_contrib_driver_probe *pref;
    if (!pr) return NULL;
    pref = ap_driver_row(pr, pr->preferred_driver);
    if (pref && ap_open(pref, ev, n, card, now)) return pref;
    return ap_first_open(pr, ev, n, card, now);
}

int ap_pick_driver_for_card(const struct zcl_contrib_probe_result *pr,
                            const char *driver_override, const char *card_id,
                            const char *difficulty,
                            const struct zcl_contrib_telemetry_event *events,
                            size_t nev, int64_t now_unix, char *out_id,
                            size_t id_cap, char *out_bin, size_t bin_cap)
{
    const struct zcl_contrib_driver_probe *d;
    if (driver_override && driver_override[0])
        return ap_pick_driver_from_probe(pr, driver_override, events, nev,
                                        now_unix, out_id, id_cap, out_bin,
                                        bin_cap);
    if (!card_id) card_id = "";
    if (!difficulty) difficulty = "";
    if (!card_id[0] && !difficulty[0])
        return ap_pick_driver_from_probe(pr, "", events, nev, now_unix, out_id,
                                        id_cap, out_bin, bin_cap);
    if (!pr) return 0;
    if (difficulty[0])
        d = ap_best_scored(pr, events, nev, card_id, difficulty, now_unix);
    else
        d = ap_best_unscored(pr, events, nev, card_id, now_unix);
    if (!d) return 0;
    return ap_copy_driver(d, out_id, id_cap, out_bin, bin_cap);
}

int zcl_contrib_autopilot_pick_driver_for_card(
    const struct zcl_contrib_probe_result *pr, const char *driver_override,
    const char *card_id, const char *difficulty,
    const struct zcl_contrib_telemetry_event *events, size_t nev,
    int64_t now_unix, char *out_id, size_t id_cap, char *out_bin, size_t bin_cap)
{
    return ap_pick_driver_for_card(pr, driver_override, card_id, difficulty,
                                  events, nev, now_unix, out_id, id_cap,
                                  out_bin, bin_cap);
}
