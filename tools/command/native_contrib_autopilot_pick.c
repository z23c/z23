/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pick a ready driver and the deterministic pinned job for one tick. */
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

static int ap_take_ready(struct ap_ctx *c,
                         const struct zcl_contrib_probe_result *pr,
                         const char *id)
{
    int i;
    if (!id || !id[0]) return 0;
    for (i = 0; i < pr->driver_count && i < 7; i++) {
        const struct zcl_contrib_driver_probe *d = &pr->drivers[i];
        if (strcmp(d->id, id) != 0) continue;
        if (!d->installed || !d->auth_ready || !d->resolved_path[0]) return 0;
        ap_put(c->driver_id, sizeof c->driver_id, d->id);
        ap_put(c->driver_bin, sizeof c->driver_bin, d->resolved_path);
        return c->driver_bin[0] ? 1 : 0;
    }
    return 0;
}

static int ap_probe_host(struct ap_ctx *c)
{
    struct zcl_contrib_probe_result pr;
    const char *want = c->cfg->driver_override;
    const char *mode;
    memset(&pr, 0, sizeof pr);
    zcl_contrib_probe_host(&pr);
    mode = pr.recommended_mode == ZCL_COMPUTE_LOCAL_VERIFY
               ? "full-local"
               : "patch-only-offload";
    ap_put(c->compute_mode, sizeof c->compute_mode, mode);
    if (want && want[0]) {
        if (!ap_known_driver(want)) return -1;
        return ap_take_ready(c, &pr, want);
    }
    return ap_take_ready(c, &pr, pr.preferred_driver);
}

int ap_probe(struct ap_ctx *c)
{
    int rc;
    int pinned;
    ap_status_fill(c, ZCL_CFSM_PROBING);
    if (!ap_status_write(c)) return ap_fail(c, "status_write");
    pinned = c->cfg->driver_bin_override && c->cfg->driver_bin_override[0];
    rc = pinned ? ap_probe_pin(c) : ap_probe_host(c);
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
