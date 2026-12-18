/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmun_internal.h"

#include <math.h>
#include <string.h>

double zmun_clamp(double v, double lo, double hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

enum zcontract_err zmun_blade_spec(zmun_blade_type type, zmun_blade_profile *out)
{
    if (!out) return ZCONTRACT_INVALID_ARG;
    switch (type) {
    case ZMUN_BLADE_STRAIGHT:
        *out = (zmun_blade_profile){3.35, 0.88, 1.00, 0.45};
        return ZCONTRACT_OK;
    case ZMUN_BLADE_V_PLOW:
        *out = (zmun_blade_profile){3.10, 0.96, 1.15, 0.65};
        return ZCONTRACT_OK;
    case ZMUN_BLADE_WING:
        *out = (zmun_blade_profile){4.60, 0.92, 1.25, 0.85};
        return ZCONTRACT_OK;
    case ZMUN_BLADE_UNDERBODY:
        *out = (zmun_blade_profile){3.00, 0.82, 1.40, 0.72};
        return ZCONTRACT_OK;
    default:
        return ZCONTRACT_OUT_OF_RANGE;
    }
}

static bool all_finite(const double *v, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (!isfinite(v[i])) return false;
    return true;
}

static bool in_range(double v, double lo, double hi)
{
    return isfinite(v) && v >= lo && v <= hi;
}

enum zcontract_err zmun_validate_loadout(const zmun_loadout *l)
{
    if (!l) return ZCONTRACT_INVALID_ARG;
    const double vals[] = {l->salt_rate_kg_km, l->hopper_capacity_kg, l->hopper_kg};
    if (!all_finite(vals, 3u)) return ZCONTRACT_INVALID_ARG;
    bool ok = (unsigned)l->blade_type <= (unsigned)ZMUN_BLADE_UNDERBODY;
    ok = ok && in_range(l->salt_rate_kg_km, 0.0, 400.0);
    ok = ok && l->hopper_capacity_kg > 0.0 && l->hopper_capacity_kg <= 25000.0;
    ok = ok && in_range(l->hopper_kg, 0.0, l->hopper_capacity_kg);
    return ok ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
}

enum zcontract_err zmun_validate_segment(const zmun_segment *s)
{
    if (!s) return ZCONTRACT_INVALID_ARG;
    const double vals[] = {
        s->x0, s->z0, s->x1, s->z1, s->length_m, s->width_m,
        s->snow_depth_m, s->cleared_frac, s->salted_frac, s->target_clear_frac
    };
    if (!all_finite(vals, 10u)) return ZCONTRACT_INVALID_ARG;
    bool ok = (unsigned)s->priority <= (unsigned)ZMUN_PRI_RESIDENTIAL;
    ok = ok && s->length_m > 1.0 && in_range(s->width_m, 1.0, 40.0);
    ok = ok && in_range(s->snow_depth_m, 0.0, 3.0);
    ok = ok && in_range(s->cleared_frac, 0.0, 1.0);
    ok = ok && in_range(s->salted_frac, 0.0, 1.0);
    ok = ok && s->target_clear_frac > 0.0 && s->target_clear_frac <= 1.0;
    return ok ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
}

enum zcontract_err zmun_validate_mission(const zmun_mission *m, uint32_t seg_count)
{
    uint32_t valid_mask;
    if (!m) return ZCONTRACT_INVALID_ARG;
    const double vals[] = {
        m->target_clear_pct, m->time_limit_s, m->elapsed_s, m->payout_credits
    };
    if (!all_finite(vals, 4u)) return ZCONTRACT_INVALID_ARG;
    valid_mask = (seg_count >= 32u) ? UINT32_MAX : ((UINT32_C(1) << seg_count) - 1u);
    bool ok = (unsigned)m->kind <= (unsigned)ZMUN_MISSION_SALT_RUN;
    ok = ok && (unsigned)m->state <= (unsigned)ZMUN_MSTATE_FAILED;
    ok = ok && m->target_clear_pct > 0.0 && m->target_clear_pct <= 100.0;
    ok = ok && m->time_limit_s > 0.0 && m->elapsed_s >= 0.0 && m->payout_credits >= 0.0;
    ok = ok && m->segment_mask != 0u && (m->segment_mask & ~valid_mask) == 0u;
    return ok ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
}

static zmun_loadout default_loadout(void)
{
    return (zmun_loadout){
        .blade_type = ZMUN_BLADE_STRAIGHT,
        .salt_rate_kg_km = 140.0,
        .hopper_capacity_kg = 4500.0,
        .hopper_kg = 4500.0,
        .brine_prewet = true,
        .spreader_active = true
    };
}

enum zcontract_err zmun_ops_init(zmun_ops *ops, const zmun_loadout *loadout)
{
    zmun_loadout chosen;
    enum zcontract_err err;
    if (!ops) return ZCONTRACT_INVALID_ARG;
    if (loadout) {
        err = zmun_validate_loadout(loadout);
        if (err != ZCONTRACT_OK) return err;
        chosen = *loadout;
    } else {
        chosen = default_loadout();
    }
    memset(ops, 0, sizeof *ops);
    ops->magic = ZMUN_OPS_MAGIC;
    ops->loadout = chosen;
    return ZCONTRACT_OK;
}

enum zcontract_err zmun_set_loadout(zmun_ops *ops, const zmun_loadout *loadout)
{
    enum zcontract_err err;
    if (!ops || !loadout) return ZCONTRACT_INVALID_ARG;
    if (ops->magic != ZMUN_OPS_MAGIC) return ZCONTRACT_STALE_HANDLE;
    err = zmun_validate_loadout(loadout);
    if (err != ZCONTRACT_OK) return err;
    ops->loadout = *loadout;
    return ZCONTRACT_OK;
}

enum zcontract_err zmun_refill_hopper(zmun_ops *ops, double add_kg)
{
    if (!ops || !isfinite(add_kg)) return ZCONTRACT_INVALID_ARG;
    if (ops->magic != ZMUN_OPS_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if (add_kg < 0.0) return ZCONTRACT_OUT_OF_RANGE;
    ops->loadout.hopper_kg = zmun_clamp(ops->loadout.hopper_kg + add_kg,
                                        0.0, ops->loadout.hopper_capacity_kg);
    return ZCONTRACT_OK;
}

enum zcontract_err zmun_add_segment(zmun_ops *ops, const zmun_segment *seg, uint32_t *out_id)
{
    enum zcontract_err err;
    uint32_t id;
    if (!ops || !seg) return ZCONTRACT_INVALID_ARG;
    if (ops->magic != ZMUN_OPS_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if (ops->segment_count >= ZMUN_MAX_SEGMENTS) return ZCONTRACT_CAPACITY;
    err = zmun_validate_segment(seg);
    if (err != ZCONTRACT_OK) return err;
    id = ops->segment_count++;
    ops->segments[id] = *seg;
    ops->segments[id].id = id;
    if (out_id) *out_id = id;
    return ZCONTRACT_OK;
}

enum zcontract_err zmun_add_mission(zmun_ops *ops, const zmun_mission *mission, uint32_t *out_id)
{
    enum zcontract_err err;
    uint32_t id;
    if (!ops || !mission) return ZCONTRACT_INVALID_ARG;
    if (ops->magic != ZMUN_OPS_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if (ops->mission_count >= ZMUN_MAX_MISSIONS) return ZCONTRACT_CAPACITY;
    err = zmun_validate_mission(mission, ops->segment_count);
    if (err != ZCONTRACT_OK) return err;
    id = ops->mission_count++;
    ops->missions[id] = *mission;
    ops->missions[id].id = id;
    if (out_id) *out_id = id;
    return ZCONTRACT_OK;
}

enum zcontract_err zmun_accept_mission(zmun_ops *ops, uint32_t mission_id)
{
    if (!ops) return ZCONTRACT_INVALID_ARG;
    if (ops->magic != ZMUN_OPS_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if (mission_id >= ops->mission_count) return ZCONTRACT_NOT_FOUND;
    if (ops->missions[mission_id].state != ZMUN_MSTATE_PENDING)
        return ZCONTRACT_DENIED;
    ops->missions[mission_id].state = ZMUN_MSTATE_ACTIVE;
    return ZCONTRACT_OK;
}

static double mask_clear_pct(const zmun_ops *ops, uint32_t mask, bool salt_mode)
{
    double area = 0.0, done = 0.0;
    for (uint32_t i = 0; i < ops->segment_count; ++i) {
        if ((mask & (UINT32_C(1) << i)) == 0u) continue;
        const zmun_segment *s = &ops->segments[i];
        double a = s->length_m * s->width_m;
        double metric = salt_mode ? (0.5 * s->cleared_frac + 0.5 * s->salted_frac)
                                  : s->cleared_frac;
        area += a;
        done += a * metric;
    }
    return (area > 0.0) ? (100.0 * done / area) : 0.0;
}

void zmun_eval_missions(zmun_ops *ops)
{
    for (uint32_t i = 0; i < ops->mission_count; ++i) {
        zmun_mission *m = &ops->missions[i];
        if (m->state != ZMUN_MSTATE_ACTIVE) continue;
        bool salt_mode = (m->kind == ZMUN_MISSION_SALT_RUN);
        double pct = mask_clear_pct(ops, m->segment_mask, salt_mode);
        if (pct >= m->target_clear_pct) {
            m->state = ZMUN_MSTATE_COMPLETE;
            ops->budget_credits += m->payout_credits;
        } else if (m->elapsed_s >= m->time_limit_s) {
            m->state = ZMUN_MSTATE_FAILED;
        }
    }
}

static void apply_salt_pass(zmun_ops *ops, zmun_segment *s, double dist_m,
                            double coverage_frac)
{
    double req_kg = (dist_m / 1000.0) * ops->loadout.salt_rate_kg_km;
    double used_kg = (req_kg < ops->loadout.hopper_kg) ? req_kg : ops->loadout.hopper_kg;
    double ratio = (req_kg > 1e-9) ? (used_kg / req_kg) : 0.0;
    double boost = ops->loadout.brine_prewet ? 1.15 : 1.0;
    ops->loadout.hopper_kg -= used_kg;
    ops->total_salt_kg += used_kg;
    s->salted_frac = zmun_clamp(s->salted_frac + coverage_frac * ratio * boost, 0.0, 1.0);
}

enum zcontract_err zmun_record_pass(zmun_ops *ops, uint32_t segment_id,
                                    double coverage_frac, bool blade_down, bool spread_salt)
{
    zmun_blade_profile prof;
    zmun_segment *s;
    enum zcontract_err err;
    if (!ops || !isfinite(coverage_frac)) return ZCONTRACT_INVALID_ARG;
    if (ops->magic != ZMUN_OPS_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if (segment_id >= ops->segment_count) return ZCONTRACT_NOT_FOUND;
    if (coverage_frac <= 0.0 || coverage_frac > 1.0) return ZCONTRACT_OUT_OF_RANGE;

    err = zmun_blade_spec(ops->loadout.blade_type, &prof);
    if (err != ZCONTRACT_OK) return err;
    s = &ops->segments[segment_id];
    double dist_m = s->length_m * coverage_frac;
    if (blade_down) {
        double width_ratio = zmun_clamp(prof.swath_width_m / s->width_m, 0.15, 1.0);
        double delta = coverage_frac * width_ratio * prof.clear_efficiency;
        s->cleared_frac = zmun_clamp(s->cleared_frac + delta, 0.0, 1.0);
        s->snow_depth_m = zmun_clamp(s->snow_depth_m * (1.0 - 0.85 * delta), 0.0, 3.0);
        ops->total_plowed_m += dist_m;
    }
    if (spread_salt && ops->loadout.spreader_active && ops->loadout.salt_rate_kg_km > 0.0)
        apply_salt_pass(ops, s, dist_m, coverage_frac);
    s->passes++;
    zmun_eval_missions(ops);
    return ZCONTRACT_OK;
}

enum zcontract_err zmun_tick_ops(zmun_ops *ops, double dt_s, double snowfall_mps)
{
    if (!ops || !isfinite(dt_s) || !isfinite(snowfall_mps)) return ZCONTRACT_INVALID_ARG;
    if (ops->magic != ZMUN_OPS_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if (!zcontract_si_finite_dt(dt_s) || dt_s > 60.0) return ZCONTRACT_OUT_OF_RANGE;
    if (snowfall_mps < 0.0 || snowfall_mps > 0.01) return ZCONTRACT_OUT_OF_RANGE;

    ops->storm_accum_mps = snowfall_mps;
    for (uint32_t i = 0; i < ops->segment_count; ++i) {
        zmun_segment *s = &ops->segments[i];
        double salt_damp = 1.0 - 0.65 * s->salted_frac;
        double added = snowfall_mps * dt_s * salt_damp;
        s->snow_depth_m = zmun_clamp(s->snow_depth_m + added, 0.0, 3.0);
        if (added > 0.0) {
            double degrade = zmun_clamp(added / 0.12, 0.0, 1.0);
            s->cleared_frac = zmun_clamp(s->cleared_frac - degrade, 0.0, 1.0);
        }
        s->salted_frac = zmun_clamp(s->salted_frac - dt_s * 0.00015, 0.0, 1.0);
    }
    for (uint32_t i = 0; i < ops->mission_count; ++i) {
        if (ops->missions[i].state == ZMUN_MSTATE_ACTIVE)
            ops->missions[i].elapsed_s += dt_s;
    }
    ops->tick_count++;
    zmun_eval_missions(ops);
    return ZCONTRACT_OK;
}

enum zcontract_err zmun_get_progress(const zmun_ops *ops, zmun_progress *out)
{
    zmun_progress p;
    double tot_area = 0.0, clr_area = 0.0, slt_area = 0.0;
    double pri_area = 0.0, pri_clr = 0.0;
    if (!ops || !out) return ZCONTRACT_INVALID_ARG;
    if (ops->magic != ZMUN_OPS_MAGIC) return ZCONTRACT_STALE_HANDLE;
    memset(&p, 0, sizeof p);
    p.segments_total = ops->segment_count;
    for (uint32_t i = 0; i < ops->segment_count; ++i) {
        const zmun_segment *s = &ops->segments[i];
        double a = s->length_m * s->width_m;
        tot_area += a;
        clr_area += a * s->cleared_frac;
        slt_area += a * s->salted_frac;
        if (s->priority == ZMUN_PRI_HOSPITAL || s->priority == ZMUN_PRI_ARTERIAL) {
            pri_area += a;
            pri_clr += a * s->cleared_frac;
        }
        if (s->cleared_frac >= s->target_clear_frac) p.segments_cleared++;
    }
    p.overall_clear_pct = (tot_area > 0.0) ? (100.0 * clr_area / tot_area) : 0.0;
    p.priority_clear_pct = (pri_area > 0.0) ? (100.0 * pri_clr / pri_area) : 0.0;
    p.salt_coverage_pct = (tot_area > 0.0) ? (100.0 * slt_area / tot_area) : 0.0;
    p.total_plowed_m = ops->total_plowed_m;
    p.total_salt_kg = ops->total_salt_kg;
    p.budget_credits = ops->budget_credits;
    for (uint32_t i = 0; i < ops->mission_count; ++i) {
        if (ops->missions[i].state == ZMUN_MSTATE_ACTIVE) p.missions_active++;
        else if (ops->missions[i].state == ZMUN_MSTATE_COMPLETE) p.missions_complete++;
        else if (ops->missions[i].state == ZMUN_MSTATE_FAILED) p.missions_failed++;
    }
    *out = p;
    return ZCONTRACT_OK;
}

static void dig_u64(struct zcontract_digest *d, uint64_t v)
{
    uint8_t b[8];
    for (int i = 0; i < 8; ++i) b[i] = (uint8_t)((v >> (i * 8)) & 0xffu);
    (void)zcontract_digest_update(d, b, sizeof b);
}

static void dig_f64(struct zcontract_digest *d, double v)
{
    uint64_t bits = 0;
    double norm = (v == 0.0) ? 0.0 : v;
    memcpy(&bits, &norm, sizeof bits);
    dig_u64(d, bits);
}

enum zcontract_err zmun_ops_digest(const zmun_ops *ops, uint64_t *out)
{
    struct zcontract_digest d;
    if (!ops || !out) return ZCONTRACT_INVALID_ARG;
    if (ops->magic != ZMUN_OPS_MAGIC) return ZCONTRACT_STALE_HANDLE;
    zcontract_digest_init(&d);
    dig_u64(&d, ops->segment_count);
    dig_u64(&d, ops->mission_count);
    dig_u64(&d, ops->tick_count);
    dig_f64(&d, ops->total_plowed_m);
    dig_f64(&d, ops->total_salt_kg);
    dig_f64(&d, ops->budget_credits);
    dig_u64(&d, (uint64_t)ops->loadout.blade_type);
    dig_f64(&d, ops->loadout.hopper_kg);
    for (uint32_t i = 0; i < ops->segment_count; ++i) {
        dig_f64(&d, ops->segments[i].snow_depth_m);
        dig_f64(&d, ops->segments[i].cleared_frac);
        dig_f64(&d, ops->segments[i].salted_frac);
        dig_u64(&d, ops->segments[i].passes);
    }
    for (uint32_t i = 0; i < ops->mission_count; ++i) {
        dig_u64(&d, (uint64_t)ops->missions[i].state);
        dig_f64(&d, ops->missions[i].elapsed_s);
    }
    *out = zcontract_digest_finish(&d);
    return ZCONTRACT_OK;
}
