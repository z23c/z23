/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmun_internal.h"

#include <math.h>
#include <string.h>

static double dist2d(double ax, double az, double bx, double bz)
{
    return hypot(bx - ax, bz - az);
}

static bool seg_eligible(const zmun_ops *ops, uint32_t idx, uint32_t mask,
                         const bool visited[ZMUN_MAX_SEGMENTS])
{
    if (visited[idx]) return false;
    if (mask != 0u && (mask & (UINT32_C(1) << idx)) == 0u) return false;
    return ops->segments[idx].cleared_frac < ops->segments[idx].target_clear_frac;
}

static int pick_next_segment(const zmun_ops *ops, double cx, double cz,
                             uint32_t mask, const bool visited[ZMUN_MAX_SEGMENTS],
                             double *out_transit_m)
{
    int best = -1;
    uint32_t best_pri = 0u;
    double best_dist = 0.0;

    for (uint32_t i = 0; i < ops->segment_count; ++i) {
        if (!seg_eligible(ops, i, mask, visited)) continue;
        const zmun_segment *s = &ops->segments[i];
        double d0 = dist2d(cx, cz, s->x0, s->z0);
        double d1 = dist2d(cx, cz, s->x1, s->z1);
        double d = (d0 < d1) ? d0 : d1;
        if (best < 0 || (uint32_t)s->priority < best_pri ||
            ((uint32_t)s->priority == best_pri && d < best_dist)) {
            best = (int)i;
            best_pri = (uint32_t)s->priority;
            best_dist = d;
        }
    }
    if (best >= 0 && out_transit_m) *out_transit_m = best_dist;
    return best;
}

enum zcontract_err zmun_plan_route(const zmun_ops *ops, double start_x, double start_z,
                                   uint32_t segment_mask, zmun_route_plan *out)
{
    zmun_route_plan plan;
    bool visited[ZMUN_MAX_SEGMENTS];
    zmun_blade_profile prof;
    double cx = start_x, cz = start_z;

    if (!ops || !out || !isfinite(start_x) || !isfinite(start_z))
        return ZCONTRACT_INVALID_ARG;
    if (ops->magic != ZMUN_OPS_MAGIC) return ZCONTRACT_STALE_HANDLE;

    memset(&plan, 0, sizeof plan);
    memset(visited, 0, sizeof visited);
    enum zcontract_err err = zmun_blade_spec(ops->loadout.blade_type, &prof);
    if (err != ZCONTRACT_OK) return err;

    while (plan.count < ZMUN_MAX_SEGMENTS) {
        double transit = 0.0;
        int next = pick_next_segment(ops, cx, cz, segment_mask, visited, &transit);
        if (next < 0) break;
        const zmun_segment *s = &ops->segments[next];
        double d0 = dist2d(cx, cz, s->x0, s->z0);
        double d1 = dist2d(cx, cz, s->x1, s->z1);
        int passes_needed = (int)ceil(s->width_m / prof.swath_width_m);
        if (passes_needed < 1) passes_needed = 1;
        double work_m = s->length_m * (double)passes_needed;

        visited[next] = true;
        plan.segment_ids[plan.count++] = s->id;
        plan.total_distance_m += transit + work_m;
        plan.est_salt_kg += (work_m / 1000.0) * ops->loadout.salt_rate_kg_km;
        plan.est_time_s += transit / 13.0 + work_m / 8.5;

        if (d0 <= d1) {
            cx = s->x1;
            cz = s->z1;
        } else {
            cx = s->x0;
            cz = s->z0;
        }
    }
    *out = plan;
    return ZCONTRACT_OK;
}
