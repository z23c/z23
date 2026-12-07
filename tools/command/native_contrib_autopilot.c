/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: validate one autopilot tick, then honor pause and the budget gate. */
#include "command/native_contrib_autopilot_priv.h"

#include "base/hex.h"
#include "command/native_contrib_host_guard.h"
#include "util/log_macros.h"

#include <string.h>

int ap_fail(struct ap_ctx *c, const char *why)
{
    LOG_WARN("contrib.autopilot", "%s", why ? why : "refused");
    if (c && c->out)
        ap_put(c->out->reason, sizeof c->out->reason, why ? why : "error");
    return ZCL_AP_TICK_ERROR;
}

static int ap_hex64(const char *s)
{
    uint8_t raw[32];
    return s && zcl_hex_decode_lower(s, raw, 32);
}

static int ap_clock_ok(const struct zcl_contrib_autopilot_cfg *cfg)
{
    return cfg->now_unix >= 0 && cfg->timeout_ms >= 0;
}

static int ap_roots_ok(const struct zcl_contrib_autopilot_cfg *cfg)
{
    if (!cfg->repo_root || !cfg->repo_root[0]) return 0;
    if (!cfg->state_dir || !ap_path_safe(cfg->state_dir)) return 0;
    if (cfg->scratch_parent && cfg->scratch_parent[0] &&
        !ap_path_safe(cfg->scratch_parent))
        return 0;
    return 1;
}

static const char *ap_cfg_why(const struct zcl_contrib_autopilot_cfg *cfg,
                              const struct zcl_contrib_autopilot_candidate *cands,
                              size_t ncand)
{
    if (!cfg || !cfg->policy || !cfg->limits) return "bad_args";
    if (!ap_roots_ok(cfg)) return "bad_paths";
    if (!ap_clock_ok(cfg)) return "bad_clock";
    if (!ap_hex64(cfg->claimant_pubkey)) return "bad_pubkey";
    if (ncand > 0 && !cands) return "bad_candidates";
    return NULL;
}

static int ap_bind(struct ap_ctx *c)
{
    const char *mode;
    if (ap_join(c->pause_path, sizeof c->pause_path, c->cfg->state_dir,
                "pause.sentinel") != 0)
        return 0;
    if (ap_join(c->tel_path, sizeof c->tel_path, c->cfg->state_dir,
                "telemetry.jsonl") != 0)
        return 0;
    if (ap_join(c->status_path, sizeof c->status_path, c->cfg->state_dir,
                "status.json") != 0)
        return 0;
    if (ap_ensure_dir(c->cfg->state_dir) != 0) return 0;
    ap_load_counts(c);
    mode = c->cfg->policy->execution_mode == ZCL_CONTRIB_EXEC_OFFLOAD
               ? "patch-only-offload"
               : "full-local";
    ap_put(c->compute_mode, sizeof c->compute_mode, mode);
    return 1;
}

int ap_prepare(const struct zcl_contrib_autopilot_cfg *cfg,
               const struct zcl_contrib_autopilot_candidate *cands,
               size_t ncand, struct zcl_contrib_autopilot_result *out,
               struct ap_ctx *c)
{
    const char *why;
    if (!out) {
        LOG_WARN("contrib.autopilot", "missing result");
        return 0;
    }
    memset(c, 0, sizeof *c);
    c->out = out;
    c->cfg = cfg;
    c->cands = cands;
    c->ncand = ncand;
    why = ap_cfg_why(cfg, cands, ncand);
    if (why) {
        (void)ap_fail(c, why);
        return 0;
    }
    if (!ap_bind(c)) {
        (void)ap_fail(c, "state_dir");
        return 0;
    }
    return 1;
}

int ap_pause(struct ap_ctx *c)
{
    bool immediate = false;
    char why[64];
    why[0] = '\0';
    if (!zcl_contrib_pause_check(c->pause_path, &immediate, why, sizeof why)) {
        if (ap_exists(c->pause_path)) return ap_fail(c, "pause_check");
        return AP_CONT;
    }
    (void)immediate;
    ap_status_fill(c, ZCL_CFSM_PAUSED);
    c->status.paused = true;
    ap_put(c->status.pause_reason, sizeof c->status.pause_reason,
           why[0] ? why : "paused");
    if (!ap_status_write(c)) return ap_fail(c, "status_write");
    ap_put(c->out->reason, sizeof c->out->reason, c->status.pause_reason);
    return ZCL_AP_TICK_PAUSED;
}

static int ap_break(struct ap_ctx *c, const struct zcl_contrib_budget_verdict *v)
{
    int need = c->cfg->limits->circuit_breaker_fails;
    const char *why = v->reason[0] ? v->reason : "circuit_breaker";
    if (need <= 0) need = 5;
    if (c->fails < need) c->fails = need;
    if (!zcl_contrib_pause_set(c->pause_path, false, "circuit_breaker"))
        return ap_fail(c, "pause_set");
    ap_status_fill(c, ZCL_CFSM_PAUSED);
    c->status.paused = true;
    ap_put(c->status.pause_reason, sizeof c->status.pause_reason,
           "circuit_breaker");
    if (!ap_status_write(c)) return ap_fail(c, "status_write");
    if (!ap_event(c, ZCL_CFSM_PAUSED, "paused", "circuit_breaker", 0))
        return ap_fail(c, "telemetry_append");
    ap_put(c->out->reason, sizeof c->out->reason, why);
    return ZCL_AP_TICK_CIRCUIT_BREAKER;
}

static int ap_cool(struct ap_ctx *c, const struct zcl_contrib_budget_verdict *v)
{
    ap_status_fill(c, ZCL_CFSM_COOLDOWN);
    if (!ap_status_write(c)) return ap_fail(c, "status_write");
    c->out->cooldown_s = v->cooldown_s;
    ap_put(c->out->reason, sizeof c->out->reason, v->reason);
    return ZCL_AP_TICK_BUDGET_COOLDOWN;
}

static int ap_guard_on(const struct zcl_contrib_autopilot_cfg *cfg)
{
    return cfg->use_host_guard || cfg->host_snapshot != NULL;
}

static void ap_guard_cfg(const struct zcl_contrib_worker_policy *p,
                         struct zcl_contrib_host_guard_cfg *g)
{
    memset(g, 0, sizeof *g);
    ap_put(g->quiet_hours_local, sizeof g->quiet_hours_local,
           p->quiet_hours_local);
    g->allow_on_battery = p->allow_on_battery;
    g->max_host_load_pct = p->max_host_load_pct;
    g->want_local_verify = p->execution_mode == ZCL_CONTRIB_EXEC_FULL_LOCAL;
}

static int ap_guard_snap(const struct zcl_contrib_autopilot_cfg *cfg,
                         struct zcl_contrib_host_snapshot *snap)
{
    if (cfg->host_snapshot) {
        *snap = *cfg->host_snapshot;
        return 1;
    }
    if (!cfg->use_host_guard) return 0;
    zcl_contrib_host_guard_sample(cfg->repo_root, snap);
    return 1;
}

static int ap_host_yield(struct ap_ctx *c, const char *why)
{
    if (!ap_event(c, ZCL_CFSM_IDLE, "yielded", why, 0))
        return ap_fail(c, "telemetry_append");
    return ap_finish_idle(c, why, ZCL_AP_TICK_YIELDED);
}

static int ap_host(struct ap_ctx *c)
{
    struct zcl_contrib_host_guard_cfg g;
    struct zcl_contrib_host_snapshot snap;
    struct zcl_contrib_host_guard_verdict v;
    if (!ap_guard_on(c->cfg)) return AP_CONT;
    if (!ap_guard_snap(c->cfg, &snap)) return AP_CONT;
    ap_guard_cfg(c->cfg->policy, &g);
    zcl_contrib_host_guard_eval(&g, &snap, &v);
    if (!v.allow) return ap_host_yield(c, v.reason);
    if (v.downgrade_to_offload) {
        c->force_offload = 1;
        ap_put(c->compute_mode, sizeof c->compute_mode, "PATCH_ONLY_OFFLOAD");
    }
    return AP_CONT;
}

int ap_budget(struct ap_ctx *c)
{
    struct zcl_contrib_telemetry_event ev[AP_EV_MAX];
    struct zcl_contrib_budget_verdict v;
    size_t n = 0;
    if (!ap_load_events(c, ev, AP_EV_MAX, &n))
        return ap_fail(c, "telemetry_read");
    if (!zcl_contrib_telemetry_eval_budget(ev, n, c->cfg->now_unix,
                                          c->cfg->limits, &v))
        return ap_fail(c, "budget");
    if (v.engage_circuit_breaker) return ap_break(c, &v);
    if (!v.allowed) return ap_cool(c, &v);
    return AP_CONT;
}

enum zcl_contrib_tick_outcome zcl_contrib_autopilot_tick(
    const struct zcl_contrib_autopilot_cfg *cfg,
    const struct zcl_contrib_autopilot_candidate *candidates,
    size_t candidate_count, struct zcl_contrib_autopilot_result *out)
{
    struct ap_ctx ctx;
    int oc;
    if (out) memset(out, 0, sizeof *out);
    if (!ap_prepare(cfg, candidates, candidate_count, out, &ctx)) {
        if (out) out->outcome = ZCL_AP_TICK_ERROR;
        return ZCL_AP_TICK_ERROR;
    }
    oc = ap_pause(&ctx);
    if (oc == AP_CONT) oc = ap_budget(&ctx);
    if (oc == AP_CONT) oc = ap_host(&ctx);
    if (oc == AP_CONT) oc = ap_probe(&ctx);
    if (oc == AP_CONT) oc = ap_select(&ctx);
    if (oc == AP_CONT) oc = ap_refine(&ctx);
    if (oc == AP_CONT) oc = ap_claim(&ctx);
    if (oc == AP_CONT) oc = ap_execute(&ctx);
    ctx.out->outcome = (enum zcl_contrib_tick_outcome)oc;
    ctx.out->final_state = ctx.status.state;
    return ctx.out->outcome;
}
