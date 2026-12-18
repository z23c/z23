/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool overlap(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < na : x - y < nb;
}

static bool positive(double x) { return isfinite(x) && x > 0; }

static bool finger_valid(const struct zhandik_finger *f)
{
    if (!finite_vec(f->base) || !positive(f->bone_radius_m) || !positive(f->tip_radius_m))
        return false;
    double span = length(f->base);
    for (unsigned j = 0; j < ZHANDIK_JOINTS; ++j) {
        if (!positive(f->length_m[j])) return false;
        span += f->length_m[j];
    }
    return isfinite(span * 8);
}

static bool request_valid(const struct zhandik_request *r)
{
    if (r->side != ZHANDIK_RIGHT && r->side != ZHANDIK_LEFT) return false;
    if ((unsigned)r->grasp > ZHANDIK_FLAT_PALM || !(r->weight >= 0 && r->weight <= 1))
        return false;
    if (!positive(r->upper_m) || !positive(r->lower_m) || !finite_vec(r->wrist_goal) ||
        !finite_vec((vec){r->shoulder.x, r->shoulder.y, r->shoulder.z}) ||
        !finite_vec((vec){r->pole.x, r->pole.y, r->pole.z})) return false;
    for (unsigned i = 0; i < ZHANDIK_DIGITS; ++i)
        if (!finger_valid(&r->fingers[i])) return false;
    return true;
}

static bool world_chain(const struct zhandik_result *out, struct hand_chain *chain,
                        const zdq_matrix *inverse, vec goal, vec *tip)
{
    for (unsigned j = 0; j <= ZHANDIK_JOINTS; ++j) {
        vec world;
        if (!zdq_point(out->palm, chain->point[j], &world)) return false;
        chain->point[j] = direction(inverse, sub(world, goal));
        *tip = world;
    }
    return true;
}

static enum zcontract_err store_digits(const struct zhandik_request *r,
                                       const struct hand_surface *surface,
                                       const struct hand_path paths[ZHANDIK_DIGITS],
                                       const double *stop, const zdq_matrix *world_to_palm,
                                       struct zhandik_result *out)
{
    out->min_clearance_m = INFINITY;
    for (unsigned i = 0; i < ZHANDIK_DIGITS; ++i) {
        struct hand_chain chain;
        hand_fk(&paths[i], stop[i], &chain);
        if (!world_chain(out, &chain, world_to_palm, r->wrist_goal, &out->tip_world[i]))
            return ZCONTRACT_INVALID_ARG;
        double certified = hand_surface_gap(surface, &paths[i], &chain, (vec){0});
        if (!(certified >= -1e-8)) return ZCONTRACT_DENIED;
        double gap = hand_clearance(surface, chain.point[ZHANDIK_JOINTS]) -
                     r->fingers[i].tip_radius_m;
        out->tip_clearance_m[i] = gap;
        out->max_gap_m = fmax(out->max_gap_m, gap);
        out->min_clearance_m = fmin(out->min_clearance_m, gap);
        out->abduction_rad[i] = paths[i].open_yaw + paths[i].yaw_delta * stop[i];
        for (unsigned j = 0; j < ZHANDIK_JOINTS; ++j) {
            out->local[i][j] = chain.local[j];
            out->flexion_rad[i][j] = paths[i].flex[j] * stop[i];
        }
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zhandik_solve(const struct zhandik_request *r, struct zhandik_result *out)
{
    if (!r || !out || overlap(r, sizeof(*r), out, sizeof(*out)) || !request_valid(r))
        return ZCONTRACT_INVALID_ARG;
    struct hand_surface surface;
    struct zhandik_result result = {0};
    zdq_matrix world_to_palm;
    vec shift;
    if (!hand_surface_init(&r->target, &surface) ||
        !hand_place(r, &result, &shift, &world_to_palm)) return ZCONTRACT_INVALID_ARG;
    struct hand_path paths[ZHANDIK_DIGITS];
    double stop[ZHANDIK_DIGITS];
    hand_paths(r, paths);
    if (!hand_sweep(&surface, paths, shift, r->weight, stop)) return ZCONTRACT_DENIED;
    enum zcontract_err err = store_digits(r, &surface, paths, stop, &world_to_palm, &result);
    if (err != ZCONTRACT_OK) return err;
    *out = result;
    return ZCONTRACT_OK;
}
