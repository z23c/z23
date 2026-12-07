/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pick a ready driver, cool a recent failure, and rank one job. */
#include "command/native_contrib_autopilot_priv.h"

#include "command/native_contrib_driver.h"
#include "command/native_contrib_probe.h"

#include <string.h>

static int ap_known_driver(const char *id)
{
    size_t i;
    size_t n;
    if (!id || !id[0]) return 0;
    n = zcl_contrib_driver_count();
    for (i = 0; i < n; i++) {
        const char *known = zcl_contrib_driver_id_at(i);
        if (known && strcmp(known, id) == 0) return 1;
    }
    return 0;
}

static int ap_probe_pin(struct ap_ctx *c)
{
    char resolved[AP_PATH];
    int rc;
    if (!ap_known_driver(c->cfg->driver_override)) return -1;
    rc = zcl_contrib_probe_resolve(c->cfg->driver_override,
                                   c->cfg->driver_bin_override, NULL,
                                   resolved, sizeof resolved);
    if (rc != ZCL_CONTRIB_RESOLVE_OK) return 0;
    ap_put(c->driver_id, sizeof c->driver_id, c->cfg->driver_override);
    ap_put(c->driver_bin, sizeof c->driver_bin, resolved);
    if (!c->driver_id[0] || !c->driver_bin[0]) return 0;
    return 1;
}

int ap_driver_ready(const struct zcl_contrib_driver_probe *d)
{
    if (!d) return 0;
    return d->installed && d->auth_ready && d->resolved_path[0];
}

static const struct zcl_contrib_telemetry_event *
ap_latest_driver_event(const struct zcl_contrib_telemetry_event *ev, size_t n,
                       const char *id)
{
    const struct zcl_contrib_telemetry_event *best = NULL;
    size_t i;
    if (!ev || !id || !id[0]) return NULL;
    for (i = 0; i < n; i++) {
        if (strcmp(ev[i].driver, id) != 0) continue;
        if (!best || ev[i].ts_unix >= best->ts_unix) best = &ev[i];
    }
    return best;
}

int ap_driver_cooling(const struct zcl_contrib_telemetry_event *ev, size_t n,
                      const char *id, int64_t now)
{
    int64_t cool;
    const struct zcl_contrib_telemetry_event *latest;
    uint64_t age;
    cool = ap_driver_cooldown_s(ev, n, id);
    if (cool <= 0) return 0;
    latest = ap_latest_driver_event(ev, n, id);
    if (!latest || latest->ts_unix > now) return 0;
    age = (uint64_t)now - (uint64_t)latest->ts_unix;
    return age < (uint64_t)cool;
}

const struct zcl_contrib_driver_probe *
ap_driver_row(const struct zcl_contrib_probe_result *pr, const char *id)
{
    int i;
    if (!pr || !id || !id[0]) return NULL;
    for (i = 0; i < pr->driver_count && i < 7; i++) {
        if (strcmp(pr->drivers[i].id, id) == 0) return &pr->drivers[i];
    }
    return NULL;
}

int ap_copy_driver(const struct zcl_contrib_driver_probe *d,
                          char *out_id, size_t id_cap, char *out_bin,
                          size_t bin_cap)
{
    if (!d || !out_id || id_cap < 2 || !out_bin || bin_cap < 2) return 0;
    if (!d->id[0] || !d->resolved_path[0]) return 0;
    ap_put(out_id, id_cap, d->id);
    ap_put(out_bin, bin_cap, d->resolved_path);
    return 1;
}

static int ap_pick_override(const struct zcl_contrib_probe_result *pr,
                            const char *over, char *out_id, size_t id_cap,
                            char *out_bin, size_t bin_cap)
{
    const struct zcl_contrib_driver_probe *d;
    if (!ap_known_driver(over)) return -1;
    d = ap_driver_row(pr, over);
    if (!d || !ap_driver_ready(d)) return 0;
    return ap_copy_driver(d, out_id, id_cap, out_bin, bin_cap);
}

static const struct zcl_contrib_driver_probe *
ap_first_healthy(const struct zcl_contrib_probe_result *pr,
                 const struct zcl_contrib_telemetry_event *ev, size_t n,
                 int64_t now)
{
    int i;
    if (!pr) return NULL;
    for (i = 0; i < pr->driver_count && i < 7; i++) {
        const struct zcl_contrib_driver_probe *d = &pr->drivers[i];
        if (!ap_driver_ready(d)) continue;
        if (ap_driver_cooling(ev, n, d->id, now))
            continue;
        return d;
    }
    return NULL;
}

static const struct zcl_contrib_driver_probe *
ap_prefer_healthy(const struct zcl_contrib_probe_result *pr,
                  const struct zcl_contrib_telemetry_event *ev, size_t n,
                  int64_t now)
{
    const struct zcl_contrib_driver_probe *pref;
    if (!pr) return NULL;
    pref = ap_driver_row(pr, pr->preferred_driver);
    if (pref && ap_driver_ready(pref) &&
        !ap_driver_cooling(ev, n, pref->id, now))
        return pref;
    return ap_first_healthy(pr, ev, n, now);
}

static int ap_fail_beats(const struct zcl_contrib_probe_result *pr,
                         const struct zcl_contrib_driver_probe *cand,
                         int64_t ts, const struct zcl_contrib_driver_probe *best,
                         int64_t best_ts)
{
    if (!best) return 1;
    if (ts < best_ts) return 1;
    if (ts > best_ts) return 0;
    if (strcmp(cand->id, pr->preferred_driver) != 0) return 0;
    return strcmp(best->id, pr->preferred_driver) != 0;
}

static const struct zcl_contrib_driver_probe *
ap_oldest_cooled(const struct zcl_contrib_probe_result *pr,
                 const struct zcl_contrib_telemetry_event *ev, size_t n,
                 int64_t now)
{
    const struct zcl_contrib_driver_probe *best = NULL;
    int64_t best_ts = 0;
    int i;
    if (!pr) return NULL;
    for (i = 0; i < pr->driver_count && i < 7; i++) {
        const struct zcl_contrib_driver_probe *d = &pr->drivers[i];
        const struct zcl_contrib_telemetry_event *latest;
        if (!ap_driver_ready(d)) continue;
        latest = ap_latest_driver_event(ev, n, d->id);
        if (!latest || !ap_driver_cooling(ev, n, d->id, now)) continue;
        if (!ap_fail_beats(pr, d, latest->ts_unix, best, best_ts)) continue;
        best = d;
        best_ts = latest->ts_unix;
    }
    return best;
}

static int ap_pick_auto(const struct zcl_contrib_probe_result *pr,
                        const struct zcl_contrib_telemetry_event *ev, size_t n,
                        int64_t now, char *out_id, size_t id_cap, char *out_bin,
                        size_t bin_cap)
{
    const struct zcl_contrib_driver_probe *d;
    if (!pr) return 0;
    d = ap_prefer_healthy(pr, ev, n, now);
    if (!d) d = ap_oldest_cooled(pr, ev, n, now);
    if (!d) return 0;
    return ap_copy_driver(d, out_id, id_cap, out_bin, bin_cap);
}

int ap_pick_driver_from_probe(const struct zcl_contrib_probe_result *pr,
                              const char *driver_override,
                              const struct zcl_contrib_telemetry_event *events,
                              size_t nev, int64_t now_unix, char *out_id,
                              size_t id_cap, char *out_bin, size_t bin_cap)
{
    if (driver_override && driver_override[0])
        return ap_pick_override(pr, driver_override, out_id, id_cap, out_bin,
                                bin_cap);
    return ap_pick_auto(pr, events, nev, now_unix, out_id, id_cap, out_bin,
                        bin_cap);
}

static int ap_probe_host(struct ap_ctx *c)
{
    struct zcl_contrib_probe_result pr;
    /* Same bounded stack load as ap_budget. A missing spool is zero events. */
    struct zcl_contrib_telemetry_event ev[AP_EV_MAX];
    size_t nev = 0;
    const char *mode;
    int rc;
    memset(&pr, 0, sizeof pr);
    zcl_contrib_probe_host(&pr);
    if (!c->force_offload) {
        mode = pr.recommended_mode == ZCL_COMPUTE_LOCAL_VERIFY
                   ? "full-local"
                   : "patch-only-offload";
        ap_put(c->compute_mode, sizeof c->compute_mode, mode);
    }
    if (!ap_load_events(c, ev, AP_EV_MAX, &nev)) return -2;
    rc = ap_pick_driver_from_probe(&pr, c->cfg->driver_override, ev, nev,
                                   c->cfg->now_unix, c->driver_id,
                                   sizeof c->driver_id, c->driver_bin,
                                   sizeof c->driver_bin);
    if (rc == 1) {
        c->probe = pr;
        c->have_probe = 1;
    }
    return rc;
}

int ap_probe(struct ap_ctx *c)
{
    int rc;
    int pinned;
    ap_status_fill(c, ZCL_CFSM_PROBING);
    if (!ap_status_write(c)) return ap_fail(c, "status_write");
    pinned = c->cfg->driver_bin_override && c->cfg->driver_bin_override[0];
    rc = pinned ? ap_probe_pin(c) : ap_probe_host(c);
    if (rc == -2) return ap_fail(c, "telemetry_read");
    if (rc < 0) return ap_fail(c, "driver_id");
    if (rc == 0)
        return ap_finish_idle(c, "no_driver", ZCL_AP_TICK_NO_DRIVER);
    ap_put(c->out->driver_used, sizeof c->out->driver_used, c->driver_id);
    return AP_CONT;
}

static int ap_reserved(const struct ap_ctx *c,
                       const struct zcl_contrib_autopilot_candidate *cand)
{
    if (!cand->job.reserved_for[0]) return 0;
    return strcmp(cand->job.reserved_for, c->cfg->claimant_pubkey) == 0;
}

static int ap_better(const struct zcl_contrib_autopilot_candidate *a, int a_res,
                     const struct zcl_contrib_autopilot_candidate *b, int b_res)
{
    if (a_res != b_res) return a_res > b_res;
    if (a->job.difficulty != b->job.difficulty)
        return a->job.difficulty < b->job.difficulty;
    if (a->job.est_tokens != b->job.est_tokens)
        return a->job.est_tokens < b->job.est_tokens;
    return strcmp(a->job.card_id, b->job.card_id) < 0;
}

static int ap_consider(struct ap_ctx *c,
                       const struct zcl_contrib_autopilot_candidate *cand,
                       const struct zcl_contrib_autopilot_candidate **best,
                       int *best_res, int *have)
{
    char why[64];
    int res;
    if (cand->claim_count > 0 && !cand->claims) return -1;
    if (!zcl_contrib_policy_matches_job(c->cfg->policy, cand->maintainer_pubkey,
                                       &cand->job, why, sizeof why))
        return 0;
    res = ap_reserved(c, cand);
    if (!*have || ap_better(cand, res, *best, *best_res)) {
        *best = cand;
        *best_res = res;
        *have = 1;
    }
    return 0;
}

static const char *ap_diff_letter(enum zcl_contrib_difficulty d)
{
    if (d == ZCL_CONTRIB_DIFF_S) return "S";
    if (d == ZCL_CONTRIB_DIFF_M) return "M";
    if (d == ZCL_CONTRIB_DIFF_L) return "L";
    return "";
}

int ap_refine(struct ap_ctx *c)
{
    struct zcl_contrib_telemetry_event ev[AP_EV_MAX];
    size_t nev = 0;
    const char *over;
    int rc;
    if (!c->have_probe || !c->chosen) return AP_CONT;
    over = c->cfg->driver_override;
    if (over && over[0]) return AP_CONT;
    if (!ap_load_events(c, ev, AP_EV_MAX, &nev))
        return ap_fail(c, "telemetry_read");
    rc = zcl_contrib_autopilot_pick_driver_for_card(
        &c->probe, "", c->chosen->job.card_id,
        ap_diff_letter(c->chosen->job.difficulty), ev, nev, c->cfg->now_unix,
        c->driver_id, sizeof c->driver_id, c->driver_bin, sizeof c->driver_bin);
    if (rc < 0) return ap_fail(c, "driver_id");
    if (rc == 0) return ap_finish_idle(c, "no_driver", ZCL_AP_TICK_NO_DRIVER);
    ap_put(c->out->driver_used, sizeof c->out->driver_used, c->driver_id);
    return AP_CONT;
}

int ap_select(struct ap_ctx *c)
{
    size_t i;
    int have = 0;
    int best_res = 0;
    const struct zcl_contrib_autopilot_candidate *best = NULL;
    ap_status_fill(c, ZCL_CFSM_SELECTING);
    if (!ap_status_write(c)) return ap_fail(c, "status_write");
    for (i = 0; i < c->ncand; i++) {
        if (ap_consider(c, &c->cands[i], &best, &best_res, &have) < 0)
            return ap_fail(c, "bad_claims");
    }
    if (!have) return ap_finish_idle(c, "no_job", ZCL_AP_TICK_IDLE_NO_JOB);
    c->chosen = best;
    ap_put(c->out->card_id, sizeof c->out->card_id, best->job.card_id);
    return AP_CONT;
}

static int ap_we_won(const struct ap_ctx *c,
                     const struct zcl_contrib_autopilot_candidate *s, int w)
{
    if (w < 0 || (size_t)w >= s->claim_count) return 0;
    return strcmp(s->claims[w].claimant_pubkey_hex, c->cfg->claimant_pubkey) == 0;
}

int ap_claim(struct ap_ctx *c)
{
    const struct zcl_contrib_autopilot_candidate *s = c->chosen;
    int w;
    if (!s) return ap_fail(c, "no_selection");
    if (s->claim_count == 0) return AP_CONT;
    if (!s->claims) return ap_fail(c, "bad_claims");
    ap_status_fill(c, ZCL_CFSM_CLAIMING);
    if (!ap_status_write(c)) return ap_fail(c, "status_write");
    w = zcl_contrib_select_winner(&s->job, s->need_post_id, s->need_created_at,
                                  c->cfg->now_unix, s->claims, s->claim_count);
    if (ap_we_won(c, s, w)) return AP_CONT;
    if (!ap_event(c, ZCL_CFSM_IDLE, "yielded", "tie_break", 0))
        return ap_fail(c, "telemetry_append");
    w = ap_finish_idle(c, "tie_break", ZCL_AP_TICK_YIELDED_TIEBREAK);
    if (w == ZCL_AP_TICK_ERROR) return w;
    c->out->cooldown_s = 0;
    return w;
}
