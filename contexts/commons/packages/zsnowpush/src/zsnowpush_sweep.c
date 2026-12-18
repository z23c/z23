/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zsnowpush_internal.h"

#include <math.h>

static double cross2(struct zplw_vec2 a, struct zplw_vec2 b, struct zplw_vec2 c)
{
    return (b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x);
}

static double dist_to_segment(struct zplw_vec2 p, struct zplw_vec2 a, struct zplw_vec2 b)
{
    double dx = b.x - a.x;
    double dy = b.y - a.y;
    double len2 = dx * dx + dy * dy;
    if (len2 <= 1.0e-12) return hypot(p.x - a.x, p.y - a.y);
    double t = zsnp_clamp(((p.x - a.x) * dx + (p.y - a.y) * dy) / len2, 0.0, 1.0);
    return hypot(p.x - (a.x + t * dx), p.y - (a.y + t * dy));
}

static bool point_in_footprint(const struct zplw_footprint *fp,
                               struct zplw_vec2 p,
                               double edge_pad_m)
{
    if (dist_to_segment(p, fp->curr_left, fp->curr_right) <= edge_pad_m)
        return true;
    int pos = 0, neg = 0;
    for (int i = 0; i < 4; ++i) {
        double c = cross2(fp->quad[i], fp->quad[(i + 1) & 3], p);
        if (c >= -1.0e-9) pos++;
        if (c <= 1.0e-9) neg++;
    }
    return pos == 4 || neg == 4;
}

static void mix_into_carry(struct zsnp_solver *s,
                           double dm,
                           const struct zsnf_cell *src)
{
    if (dm <= 0.0) return;
    double old_m = s->carry_mass_kg;
    double tot = old_m + dm;
    double w_new = dm / tot;
    double w_old = old_m / tot;
    double src_t = zsnp_clamp(src->temp_c, -80.0, 0.0);
    double src_l = zsnp_clamp(src->liquid_water, 0.0, 1.0);
    double src_c = zsnp_clamp(src->compaction, 0.0, 1.0);
    if (old_m <= 1.0e-12) {
        s->carry_density_kg_m3 = zsnp_clamp(src->density_kg_m3, 80.0, 750.0);
        s->carry_temp_c = src_t;
        s->carry_liquid = src_l;
        s->carry_compaction = src_c;
    } else {
        double vol = old_m / s->carry_density_kg_m3 + dm / fmax(80.0, src->density_kg_m3);
        s->carry_density_kg_m3 = zsnp_clamp(tot / vol, 80.0, 750.0);
        s->carry_temp_c = zsnp_clamp(w_old * s->carry_temp_c + w_new * src_t, -80.0, 0.0);
        s->carry_liquid = zsnp_clamp(w_old * s->carry_liquid + w_new * src_l, 0.0, 1.0);
        s->carry_compaction = zsnp_clamp(w_old * s->carry_compaction + w_new * src_c, 0.0, 1.0);
    }
    s->carry_mass_kg = tot;
}

void zsnp_deposit_world_or_export(struct zsnf_field *field,
                                  double wx, double wy,
                                  double mass_kg,
                                  double density_kg_m3,
                                  double temp_c,
                                  double liquid,
                                  double compaction)
{
    if (mass_kg <= 0.0) return;
    double d = zsnp_clamp(density_kg_m3, 80.0, 750.0);
    double t = zsnp_clamp(temp_c, -80.0, 0.0);
    double l = zsnp_clamp(liquid, 0.0, 1.0);
    double c = zsnp_clamp(compaction, 0.0, 1.0);
    uint32_t gx = 0, gy = 0;
    if (!zsnf_world_to_cell(field, wx, wy, &gx, &gy)
        || zsnf_deposit_mass(field, gx, gy, mass_kg, d, t, l, c) != ZCONTRACT_OK) {
        (void)zsnf_record_export(field, mass_kg);
    }
}

static void compute_grid_box(const struct zsnf_field *field,
                             const struct zplw_footprint *fp,
                             double pad_m,
                             uint32_t out_box[4])
{
    double cs = field->cfg.cell_size_m;
    double ox = field->cfg.origin_x_m;
    double oy = field->cfg.origin_y_m;
    int64_t x0 = (int64_t)floor((fp->aabb_min_x - pad_m - ox) / cs);
    int64_t y0 = (int64_t)floor((fp->aabb_min_y - pad_m - oy) / cs);
    int64_t x1 = (int64_t)ceil((fp->aabb_max_x + pad_m - ox) / cs) + 1;
    int64_t y1 = (int64_t)ceil((fp->aabb_max_y + pad_m - oy) / cs) + 1;

    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > (int64_t)field->cfg.width) x1 = (int64_t)field->cfg.width;
    if (y1 > (int64_t)field->cfg.height) y1 = (int64_t)field->cfg.height;
    if (x1 < x0) x1 = x0;
    if (y1 < y0) y1 = y0;

    out_box[0] = (uint32_t)x0;
    out_box[1] = (uint32_t)y0;
    out_box[2] = (uint32_t)x1;
    out_box[3] = (uint32_t)y1;
}

static void cast_windrow_plume(const struct zsnp_config *cfg,
                               const struct zplw_state *plow,
                               double cast_mass,
                               struct zsnf_field *field,
                               struct zsnp_solver *solver)
{
    if (cast_mass <= 0.0) return;
    const struct zplw_footprint *fp = &plow->footprint;
    double comp = zsnp_clamp(solver->carry_compaction + cfg->compaction_gain
                             + solver->mpm_compaction_boost, 0.0, 1.0);
    double cast_dens = zsnp_clamp(solver->carry_density_kg_m3
                                  * (1.0 + 0.45 * cfg->compaction_gain
                                     + 0.65 * solver->mpm_compaction_boost),
                                  120.0, 650.0);
    double lead = 0.35 * field->cfg.cell_size_m;

    if (fabs(plow->angle_rad) < 0.05) {
        /* Straight bulldozing: split excess symmetrically off both wing tips
         * along body-left (-forward.y, +forward.x) and body-right. */
        double half = 0.5 * cast_mass;
        double lat_x = -fp->forward_dir.y;
        double lat_y = fp->forward_dir.x;
        double lx = fp->curr_left.x + lat_x * cfg->cast_offset_m
                  + fp->forward_dir.x * lead;
        double ly = fp->curr_left.y + lat_y * cfg->cast_offset_m
                  + fp->forward_dir.y * lead;
        double rx = fp->curr_right.x - lat_x * cfg->cast_offset_m
                  + fp->forward_dir.x * lead;
        double ry = fp->curr_right.y - lat_y * cfg->cast_offset_m
                  + fp->forward_dir.y * lead;
        zsnp_deposit_world_or_export(field, lx, ly, half, cast_dens,
                                     solver->carry_temp_c, solver->carry_liquid, comp);
        zsnp_deposit_world_or_export(field, rx, ry, cast_mass - half, cast_dens,
                                     solver->carry_temp_c, solver->carry_liquid, comp);
        return;
    }

    /* Angled plowing: cast into 2-band curb windrow beyond trailing wing tip. */
    struct zplw_vec2 wing = (plow->angle_rad > 0.0) ? fp->curr_right : fp->curr_left;
    double off1 = cfg->cast_offset_m;
    double off2 = cfg->cast_offset_m + 0.6 * cfg->cast_spread_m;
    double m1 = 0.65 * cast_mass;
    double m2 = cast_mass - m1;

    double x1 = wing.x + fp->cast_dir.x * off1 + fp->forward_dir.x * lead;
    double y1 = wing.y + fp->cast_dir.y * off1 + fp->forward_dir.y * lead;
    double x2 = wing.x + fp->cast_dir.x * off2 + fp->forward_dir.x * lead;
    double y2 = wing.y + fp->cast_dir.y * off2 + fp->forward_dir.y * lead;

    zsnp_deposit_world_or_export(field, x1, y1, m1, cast_dens,
                                 solver->carry_temp_c, solver->carry_liquid, comp);
    zsnp_deposit_world_or_export(field, x2, y2, m2, cast_dens,
                                 solver->carry_temp_c, solver->carry_liquid, comp);
}

static void compute_resistance(const struct zsnp_config *cfg,
                               const struct zplw_state *plow,
                               const struct zsnp_solver *solver,
                               double speed_m_s,
                               double dt_s,
                               double swept_mass,
                               double mean_cut_depth,
                               struct zsnp_reaction *rx)
{
    double v = fabs(speed_m_s);
    double ca = cos(plow->angle_rad);
    double sa = sin(plow->angle_rad);
    double dm_dt = swept_mass / dt_s;

    double f_mom = dm_dt * v * (0.45 + 0.55 * ca * ca);
    double cut_area = plow->footprint.effective_width_m * mean_cut_depth;
    double dens_scale = zsnp_clamp(solver->carry_density_kg_m3 / 220.0, 0.5, 2.8);
    double f_cut = cfg->shear_strength_pa * dens_scale * solver->mpm_hardening
                 * cut_area * (v > 0.05 ? 1.0 : v / 0.05);
    double f_fric = cfg->snow_friction_mu * solver->carry_mass_kg * 9.81
                  * (v > 0.05 ? 1.0 : v / 0.05);

    double drag = f_mom + f_cut + f_fric;
    /* Casting snow right (+angle) reacts leftward (+Y) on blade. */
    double side = (f_mom + 0.5 * f_cut) * sa * ca;
    double lift = 0.12 * (f_mom + f_cut);
    double cop = 0.22 * plow->footprint.effective_width_m * sa;

    rx->drag_n = drag;
    rx->side_n = side;
    rx->lift_n = lift;
    rx->cop_offset_m = cop;
    rx->yaw_nm = side * 1.15 + cop * drag;
    rx->mpm_hardening = solver->mpm_hardening;
}

struct sweep_totals {
    double swept_mass;
    double depth_sum;
    uint32_t cut_cells;
    uint32_t newly_exposed;
};

static void sweep_one_cell(struct zsnf_field *field,
                           struct zsnp_solver *solver,
                           uint32_t gx, uint32_t gy,
                           double cut_h,
                           double cell_area,
                           struct sweep_totals *tot)
{
    const struct zsnf_cell *c = zsnf_cell_const(field, gx, gy);
    if (!c || c->depth_m <= cut_h) return;

    struct zsnf_cell snap = *c;
    bool was_exposed = (snap.flags & ZSNF_CELL_EXPOSED_ROAD) != 0;
    double excess_h = snap.depth_m - cut_h;
    double want_kg = (cut_h == 0.0)
                   ? zsnf_cell_mass_kg(field, &snap)
                   : excess_h * snap.density_kg_m3 * cell_area;
    double removed = 0.0;
    if (zsnf_extract_mass(field, gx, gy, want_kg, &removed) != ZCONTRACT_OK || removed <= 0.0)
        return;

    mix_into_carry(solver, removed, &snap);
    tot->swept_mass += removed;
    tot->depth_sum += excess_h;
    tot->cut_cells++;
    const struct zsnf_cell *after = zsnf_cell_const(field, gx, gy);
    if (!was_exposed && after && (after->flags & ZSNF_CELL_EXPOSED_ROAD))
        tot->newly_exposed++;
}

static void sweep_footprint_cells(const struct zplw_footprint *fp,
                                  struct zsnf_field *field,
                                  struct zsnp_solver *solver,
                                  const uint32_t box[4],
                                  double cut_h,
                                  struct sweep_totals *tot)
{
    double cs = field->cfg.cell_size_m;
    double cell_area = cs * cs;
    for (uint32_t gy = box[1]; gy < box[3]; ++gy) {
        double wy = field->cfg.origin_y_m + ((double)gy + 0.5) * cs;
        for (uint32_t gx = box[0]; gx < box[2]; ++gx) {
            double wx = field->cfg.origin_x_m + ((double)gx + 0.5) * cs;
            if (!point_in_footprint(fp, (struct zplw_vec2){ wx, wy }, 0.52 * cs))
                continue;
            sweep_one_cell(field, solver, gx, gy, cut_h, cell_area, tot);
        }
    }
}

void zsnp_sweep_and_cast(const struct zsnp_config *cfg,
                         const struct zplw_state *plow,
                         double forward_speed_m_s,
                         double dt_s,
                         struct zsnf_field *field,
                         struct zsnp_solver *solver,
                         uint32_t out_dirty[4],
                         struct zsnp_reaction *out_reaction)
{
    const struct zplw_footprint *fp = &plow->footprint;
    if (!fp->active_cut) return;

    double cs = field->cfg.cell_size_m;
    uint32_t box[4] = { 0, 0, 0, 0 };
    compute_grid_box(field, fp, cs, box);

    double cut_h = fmax(0.0, fp->cut_height_m);
    if (cut_h <= 0.002) cut_h = 0.0;

    struct sweep_totals tot = {0};
    sweep_footprint_cells(fp, field, solver, box, cut_h, &tot);
    zsnp_mpm_step_shear(cfg, solver, forward_speed_m_s, plow->angle_rad,
                        tot.swept_mass, dt_s);

    double ang_factor = zsnp_clamp(fabs(sin(plow->angle_rad)) * 1.4, 0.0, 1.0);
    double speed_factor = zsnp_clamp(fabs(forward_speed_m_s) * dt_s / 0.6, 0.0, 1.0);
    double cast_frac = zsnp_clamp(0.15 + 0.85 * ang_factor * speed_factor, 0.0, 0.96);
    double cast_mass = solver->carry_mass_kg * cast_frac;
    if (solver->carry_mass_kg - cast_mass > cfg->max_carry_kg)
        cast_mass = solver->carry_mass_kg - cfg->max_carry_kg;
    if (solver->carry_mass_kg - cast_mass < 1.0e-9)
        cast_mass = solver->carry_mass_kg;

    if (cast_mass > 0.0) {
        cast_windrow_plume(cfg, plow, cast_mass, field, solver);
        solver->carry_mass_kg = fmax(0.0, solver->carry_mass_kg - cast_mass);
    }

    double cell_area = cs * cs;
    solver->total_swept_mass_kg += tot.swept_mass;
    solver->total_cast_mass_kg += cast_mass;
    solver->total_cleared_area_m2 += (double)tot.newly_exposed * cell_area;

    double mean_cut = tot.cut_cells > 0 ? (tot.depth_sum / (double)tot.cut_cells) : 0.0;
    compute_resistance(cfg, plow, solver, forward_speed_m_s, dt_s,
                       tot.swept_mass, mean_cut, out_reaction);
    out_reaction->swept_mass_kg = tot.swept_mass;
    out_reaction->cast_mass_kg = cast_mass;
    out_reaction->cleared_area_m2 = (double)tot.newly_exposed * cell_area;

    double pad = cs * (double)(cfg->repose_margin_cells + 1u)
               + cfg->cast_offset_m + cfg->cast_spread_m;
    compute_grid_box(field, fp, pad, out_dirty);
}
