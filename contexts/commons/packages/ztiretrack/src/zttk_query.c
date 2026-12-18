/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zttk_internal.h"

static bool zttk_point_in_quad(const struct zttk_track_quad *q, double x, double z,
                               double *out_weight)
{
    double dx = x - (double)q->cx;
    double dz = z - (double)q->cz;
    double s = sin((double)q->heading_rad);
    double c = cos((double)q->heading_rad);
    /* Local forward = (sin, -cos), local right = (cos, sin). */
    double local_fwd = dx * s - dz * c;
    double local_lat = dx * c + dz * s;
    double half_len = 0.5 * (double)q->length_m;
    double half_w = 0.5 * (double)q->width_m;
    if (fabs(local_fwd) > half_len || fabs(local_lat) > half_w) return false;
    double edge_u = 1.0 - (fabs(local_lat) / half_w);
    double profile = 0.45 + 0.55 * sqrt(edge_u > 0.0 ? edge_u : 0.0);
    *out_weight = profile;
    return true;
}

static void zttk_accumulate_cell(const struct zttk_cell *cell, double x, double z,
                                 struct zttk_query_result *acc,
                                 double *best_ts,
                                 uint32_t tread_votes[ZTTK_TREAD_COUNT])
{
    uint32_t limit = (cell->count <= ZTTK_CELL_QUADS) ? cell->count : ZTTK_CELL_QUADS;
    for (uint32_t i = 0; i < limit; ++i) {
        const struct zttk_track_quad *q = &cell->quads[i];
        double weight = 0.0;
        if (!zttk_point_in_quad(q, x, z, &weight)) continue;
        double eff_depth = (double)q->depth_m * weight;
        if (eff_depth > acc->rut_depth_m) {
            acc->rut_depth_m = eff_depth;
        }
        double comp = (double)q->compaction;
        acc->compaction = 1.0 - (1.0 - acc->compaction) * (1.0 - comp * 0.75);
        if ((double)q->timestamp_s >= *best_ts) {
            *best_ts = (double)q->timestamp_s;
            acc->heading_rad = (double)q->heading_rad;
            acc->last_timestamp_s = (double)q->timestamp_s;
        }
        if (q->tread < ZTTK_TREAD_COUNT) tread_votes[q->tread]++;
        acc->overlapping_quads++;
    }
}

static enum zttk_tread_pattern zttk_majority_tread(const uint32_t votes[ZTTK_TREAD_COUNT])
{
    enum zttk_tread_pattern best = ZTTK_TREAD_RIB;
    uint32_t max_v = 0;
    for (uint32_t i = 0; i < ZTTK_TREAD_COUNT; ++i) {
        if (votes[i] > max_v) {
            max_v = votes[i];
            best = (enum zttk_tread_pattern)i;
        }
    }
    return best;
}

static int32_t zttk_find_cell_offset(const struct zttk_world *world,
                                     int32_t base_cx, int32_t base_cz,
                                     int64_t dx, int64_t dz)
{
    int64_t nx = (int64_t)base_cx + dx;
    int64_t nz = (int64_t)base_cz + dz;
    if (nx < INT32_MIN || nx > INT32_MAX || nz < INT32_MIN || nz > INT32_MAX) {
        return -1;
    }
    return zttk_find_cell(world, (int32_t)nx, (int32_t)nz);
}

enum zcontract_err zttk_query(const struct zttk_world *world,
                              double x, double z,
                              struct zttk_query_result *out)
{
    if (!zttk_world_valid(world) || !out || !zttk_coord_valid(x) || !zttk_coord_valid(z)) {
        return ZCONTRACT_INVALID_ARG;
    }
    struct zttk_query_result res;
    memset(&res, 0, sizeof(res));
    uint32_t tread_votes[ZTTK_TREAD_COUNT] = { 0 };
    double best_ts = -1.0;

    int32_t base_cx = zttk_coord_to_cell(x, world->cfg.cell_size_m);
    int32_t base_cz = zttk_coord_to_cell(z, world->cfg.cell_size_m);
    for (int64_t dz = -1; dz <= 1; ++dz) {
        for (int64_t dx = -1; dx <= 1; ++dx) {
            int32_t idx = zttk_find_cell_offset(world, base_cx, base_cz, dx, dz);
            if (idx >= 0) {
                zttk_accumulate_cell(&world->cells[idx], x, z, &res, &best_ts, tread_votes);
            }
        }
    }

    if (res.overlapping_quads > 0) {
        res.in_rut = true;
        res.dominant_tread = zttk_majority_tread(tread_votes);
        /* Compacted rut reduces soft-snow sinkage drag slightly, while deep rut walls add drag. */
        double compaction_relief = 1.0 - 0.30 * res.compaction;
        double wall_drag = res.rut_depth_m * world->cfg.rut_crr_per_m;
        res.rolling_resistance_coeff = world->cfg.base_snow_crr * compaction_relief + wall_drag;
    } else {
        res.in_rut = false;
        res.dominant_tread = ZTTK_TREAD_RIB;
        res.rolling_resistance_coeff = world->cfg.base_snow_crr;
    }
    *out = res;
    return ZCONTRACT_OK;
}
