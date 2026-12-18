/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zsnowpush_internal.h"

#include <math.h>

static const double k_deg_rad = 0.017453292519943295;

static double cell_max_step_dh(const struct zsnp_config *cfg,
                               double cell_size_m,
                               const struct zsnf_cell *c)
{
    double cohesion = zsnp_clamp(0.65 * c->compaction + 0.35 * c->liquid_water, 0.0, 1.0);
    double repose_deg = cfg->min_repose_deg
                      + cohesion * (cfg->max_repose_deg - cfg->min_repose_deg);
    return cell_size_m * tan(repose_deg * k_deg_rad);
}

static double transfer_cell_mass(struct zsnf_field *field,
                                 uint32_t sx, uint32_t sy,
                                 uint32_t dx, uint32_t dy,
                                 double want_kg,
                                 const struct zsnf_cell *snap)
{
    if (!isfinite(want_kg) || want_kg <= 0.0) return 0.0;
    double d_kg = zsnp_clamp(snap->density_kg_m3, 80.0, 750.0);
    double t_c = zsnp_clamp(snap->temp_c, -80.0, 0.0);
    double liq = zsnp_clamp(snap->liquid_water, 0.0, 1.0);
    double cmp = zsnp_clamp(snap->compaction, 0.0, 1.0);
    double removed = 0.0;
    if (zsnf_extract_mass(field, sx, sy, want_kg, &removed) != ZCONTRACT_OK
        || removed <= 0.0)
        return 0.0;
    if (zsnf_deposit_mass(field, dx, dy, removed, d_kg, t_c, liq, cmp) == ZCONTRACT_OK)
        return removed;
    if (zsnf_deposit_mass(field, sx, sy, removed, d_kg, t_c, liq, cmp) != ZCONTRACT_OK)
        (void)zsnf_record_export(field, removed);
    return 0.0;
}

static double relax_cell_neighbors(const struct zsnp_config *cfg,
                                   struct zsnf_field *field,
                                   uint32_t gx, uint32_t gy)
{
    const struct zsnf_cell *cur = zsnf_cell_const(field, gx, gy);
    if (!cur || cur->depth_m <= 1.0e-5) return 0.0;

    static const int dx[4] = { 1, -1, 0, 0 };
    static const int dy[4] = { 0, 0, 1, -1 };
    double cs = field->cfg.cell_size_m;
    double area = cs * cs;
    double max_dh = cell_max_step_dh(cfg, cs, cur);
    double moved_total = 0.0;

    for (int d = 0; d < 4; ++d) {
        int64_t nx = (int64_t)gx + dx[d];
        int64_t ny = (int64_t)gy + dy[d];
        if (nx < 0 || ny < 0 || nx >= (int64_t)field->cfg.width
            || ny >= (int64_t)field->cfg.height)
            continue;
        cur = zsnf_cell_const(field, gx, gy);
        const struct zsnf_cell *nb = zsnf_cell_const(field, (uint32_t)nx, (uint32_t)ny);
        if (!cur || !nb) continue;
        double dh = cur->depth_m - nb->depth_m;
        if (dh <= max_dh) continue;

        double want_kg = 0.22 * (dh - max_dh) * cur->density_kg_m3 * area;
        struct zsnf_cell snap = *cur;
        moved_total += transfer_cell_mass(field, gx, gy, (uint32_t)nx, (uint32_t)ny,
                                          want_kg, &snap);
    }
    return moved_total;
}

enum zcontract_err zsnp_relax_region(const struct zsnp_config *cfg,
                                     struct zsnf_field *field,
                                     uint32_t x0, uint32_t y0,
                                     uint32_t x1, uint32_t y1,
                                     double *out_moved_kg)
{
    if (!cfg || !zsnp_field_valid(field)) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = zsnp_validate_config(cfg);
    if (err != ZCONTRACT_OK) return err;
    if (x0 >= x1 || y0 >= y1 || x1 > field->cfg.width || y1 > field->cfg.height)
        return ZCONTRACT_OUT_OF_RANGE;

    double total_moved = 0.0;
    for (uint32_t it = 0; it < cfg->repose_iterations; ++it) {
        double pass_moved = 0.0;
        for (uint32_t y = y0; y < y1; ++y) {
            for (uint32_t x = x0; x < x1; ++x)
                pass_moved += relax_cell_neighbors(cfg, field, x, y);
        }
        total_moved += pass_moved;
        if (pass_moved <= 1.0e-9) break;
    }

    if (out_moved_kg) *out_moved_kg = total_moved;
    return ZCONTRACT_OK;
}

enum zcontract_err zsnp_flush_carry(const struct zsnp_config *cfg,
                                    const struct zplw_state *plow,
                                    struct zsnf_field *field,
                                    struct zsnp_solver *solver)
{
    if (!cfg || !plow || !zsnp_field_valid(field) || !solver)
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = zsnp_validate_config(cfg);
    if (err != ZCONTRACT_OK) return err;
    if (!zsnp_plow_valid(plow)) return ZCONTRACT_OUT_OF_RANGE;
    if (solver->carry_mass_kg <= 0.0) return ZCONTRACT_OK;

    const struct zplw_footprint *fp = &plow->footprint;
    struct zplw_vec2 wing = (plow->angle_rad >= 0.0) ? fp->curr_right : fp->curr_left;
    double wx = wing.x + fp->cast_dir.x * cfg->cast_offset_m;
    double wy = wing.y + fp->cast_dir.y * cfg->cast_offset_m;

    double mass = solver->carry_mass_kg;
    double comp = zsnp_clamp(solver->carry_compaction + cfg->compaction_gain, 0.0, 1.0);
    double dens = zsnp_clamp(solver->carry_density_kg_m3
                             * (1.0 + 0.45 * cfg->compaction_gain), 120.0, 650.0);

    zsnp_deposit_world_or_export(field, wx, wy, mass, dens,
                                 solver->carry_temp_c, solver->carry_liquid, comp);
    solver->carry_mass_kg = 0.0;
    solver->total_cast_mass_kg += mass;
    return zsnf_recompute_mass(field);
}
