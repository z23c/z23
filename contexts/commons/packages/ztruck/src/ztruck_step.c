/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "ztruck_internal.h"

#include <math.h>

static bool plow_load_valid(const struct ztrk_plow_load *p)
{
    return ztrk_finite_in(p->fx_n, -5.0e6, 5.0e6)
        && ztrk_finite_in(p->fy_n, -5.0e6, 5.0e6)
        && ztrk_finite_in(p->fz_n, -5.0e6, 5.0e6)
        && ztrk_finite_in(p->roll_nm, -5.0e6, 5.0e6)
        && ztrk_finite_in(p->pitch_nm, -5.0e6, 5.0e6)
        && ztrk_finite_in(p->yaw_nm, -5.0e6, 5.0e6);
}

static bool wheel_surface_valid(const struct ztrk_wheel_surface *w)
{
    if ((unsigned)w->surface >= ZSG_SURFACE_COUNT) return false;
    if (!ztrk_finite_in(w->road_height_m, -1.0e5, 1.0e5)) return false;
    if (!ztrk_finite_in(w->water_depth_mm, 0.0, 1000.0)) return false;
    if (!ztrk_finite_in(w->weather.wetness, 0.0, 1.0)) return false;
    if (!ztrk_finite_in(w->weather.snow_cover, 0.0, 1.0)) return false;
    return ztrk_finite_in(w->weather.ambient_c, -80.0, 70.0);
}

static bool wheel_surfaces_valid(const struct ztrk_config *cfg,
                                 const struct ztrk_input *in)
{
    uint32_t nw = cfg->axle_count * ZTRK_WHEELS_PER_AXLE;
    for (uint32_t i = 0; i < nw; ++i) {
        if (!wheel_surface_valid(&in->wheels[i])) return false;
    }
    return true;
}

static bool controls_valid(const struct ztrk_config *cfg,
                           const struct ztrk_input *in)
{
    if (!ztrk_finite_in(in->throttle, 0.0, 1.0)) return false;
    if (!ztrk_finite_in(in->service_brake, 0.0, 1.0)) return false;
    if (!ztrk_finite_in(in->engine_brake, 0.0, 1.0)) return false;
    if (!ztrk_finite_in(in->steer, -1.0, 1.0)) return false;
    if (in->gear < -1 || in->gear > (int)cfg->drivetrain.count) return false;
    return (unsigned)in->drive_mode <= ZTRK_DRIVE_6X6
        && (unsigned)in->diff_mode <= ZD_LSD;
}

static enum zcontract_err validate_input(const struct ztrk_config *cfg,
                                         const struct ztrk_input *in)
{
    if (!in) return ZCONTRACT_INVALID_ARG;
    if (!controls_valid(cfg, in)) return ZCONTRACT_OUT_OF_RANGE;
    if (!ztrk_finite_in(in->grade_rad, -0.55, 0.55)) return ZCONTRACT_OUT_OF_RANGE;
    if (!ztrk_finite_in(in->bank_rad, -0.45, 0.45)) return ZCONTRACT_OUT_OF_RANGE;
    if (!plow_load_valid(&in->plow)) return ZCONTRACT_OUT_OF_RANGE;
    if (!wheel_surfaces_valid(cfg, in)) return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

static bool state_inertia_valid(const struct ztrk_inertia *in)
{
    return ztrk_finite_in(in->total_mass_kg, 100.0, 2.0e5)
        && ztrk_finite_in(in->cg_x_m, -20.0, 20.0)
        && ztrk_finite_in(in->cg_z_m, 0.05, 10.0)
        && ztrk_finite_in(in->ixx_kg_m2, 10.0, 1.0e8)
        && ztrk_finite_in(in->iyy_kg_m2, 10.0, 1.0e8)
        && ztrk_finite_in(in->izz_kg_m2, 10.0, 1.0e8);
}

static bool step_substep(const struct ztrk_config *cfg,
                         const struct ztrk_input *in,
                         double dt_s,
                         double left_steer,
                         double right_steer,
                         struct ztrk_state *st,
                         struct ztrk_step_diag *diag)
{
    double normal_loads[ZTRK_MAX_WHEELS] = {0};
    zs_state susp_next = st->suspension;
    double pitch = 0.0, roll = 0.0, heave = 0.0;
    if (!ztrk_compute_axle_loads(cfg, in, st, dt_s, &susp_next,
                                 normal_loads, &pitch, &roll, &heave))
        return false;
    st->suspension = susp_next;
    st->pitch_rad = pitch;
    st->roll_rad = roll;
    st->heave_m = heave;

    double fx_tires = 0.0, fy_tires = 0.0, mz_tires = 0.0;
    ztrk_step_wheels(cfg, in, dt_s, normal_loads, left_steer, right_steer,
                     st, &fx_tires, &fy_tires, &mz_tires, diag);

    double mass = st->inertia.total_mass_kg;
    double g = cfg->gravity_m_s2;
    double fx_grade = -mass * g * sin(in->grade_rad);
    double fy_bank = -mass * g * sin(in->bank_rad);
    double v_abs = fabs(st->vx_m_s);
    double fx_aero = -0.5 * cfg->air_density_kg_m3 * cfg->drag_area_m2
                   * st->vx_m_s * v_abs;

    double hitch_arm = cfg->hitch_x_m - st->inertia.cg_x_m;
    double plow_yaw_total = in->plow.yaw_nm + hitch_arm * in->plow.fy_n;

    double fx_total = fx_tires + fx_grade + fx_aero + in->plow.fx_n;
    double fy_total = fy_tires + fy_bank + in->plow.fy_n;
    double mz_total = mz_tires + plow_yaw_total;

    double ax = fx_total / mass + st->yaw_rate_rad_s * st->vy_m_s;
    double ay = fy_total / mass - st->yaw_rate_rad_s * st->vx_m_s;
    double yaw_acc = mz_total / st->inertia.izz_kg_m2;

    double vx_next = st->vx_m_s + ax * dt_s;
    double vy_next = st->vy_m_s + ay * dt_s;
    double yaw_next = st->yaw_rate_rad_s + yaw_acc * dt_s;

    /* Low-speed service brake hold prevents numerical creep when stopped. */
    if (in->service_brake > 0.25 && in->throttle < 0.05 && fabs(st->vx_m_s) < 0.15) {
        double hold_cap = diag->total_brake_n;
        double demand = fabs(fx_grade + in->plow.fx_n);
        if (hold_cap > demand) {
            vx_next = 0.0;
            yaw_next *= 0.2;
            ax = 0.0;
            double lat_cap = diag->total_normal_n * st->wheels[0].mu_lat;
            if (lat_cap > fabs(fy_bank + in->plow.fy_n)) {
                vy_next = 0.0;
                ay = 0.0;
            }
        }
    }

    st->vx_m_s = ztrk_clamp(vx_next, -25.0, 45.0);
    st->vy_m_s = ztrk_clamp(vy_next, -15.0, 15.0);
    st->yaw_rate_rad_s = ztrk_clamp(yaw_next, -3.5, 3.5);
    st->ax_m_s2 = ax;
    st->ay_m_s2 = ay;

    double ch = cos(st->heading_rad);
    double sh = sin(st->heading_rad);
    double vx_world = st->vx_m_s * ch - st->vy_m_s * sh;
    double vy_world = st->vx_m_s * sh + st->vy_m_s * ch;
    double ds = hypot(vx_world, vy_world) * dt_s;

    st->x_m += vx_world * dt_s;
    st->y_m += vy_world * dt_s;
    st->z_m += st->vx_m_s * sin(in->grade_rad) * dt_s;
    st->heading_rad += st->yaw_rate_rad_s * dt_s;
    st->distance_m += ds;
    st->sim_time_s += dt_s;

    diag->grade_force_n = fx_grade;
    diag->plow_drag_n = in->plow.fx_n;
    diag->plow_yaw_nm = plow_yaw_total;
    return true;
}

enum zcontract_err ztrk_step(const struct ztrk_config *cfg,
                             const struct ztrk_input *in,
                             double dt_s,
                             struct ztrk_state *state,
                             struct ztrk_step_diag *diag)
{
    if (!cfg || !in || !state) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = ztrk_validate_config(cfg);
    if (err != ZCONTRACT_OK) return err;
    err = validate_input(cfg, in);
    if (err != ZCONTRACT_OK) return err;
    if (!state_inertia_valid(&state->inertia)) return ZCONTRACT_OUT_OF_RANGE;
    if (!ztrk_finite_in(dt_s, 1.0e-5, 0.25)) return ZCONTRACT_OUT_OF_RANGE;

    double left_steer = 0.0, right_steer = 0.0;
    err = ztrk_ackermann_angles(cfg, in->steer, &left_steer, &right_steer);
    if (err != ZCONTRACT_OK) return err;

    struct ztrk_state next = *state;
    struct ztrk_step_diag local_diag = {0};
    uint32_t substeps = (uint32_t)ceil(dt_s / 0.005);
    if (substeps < 1) substeps = 1;
    if (substeps > 50) substeps = 50;
    double h = dt_s / (double)substeps;
    for (uint32_t i = 0; i < substeps; ++i) {
        if (!step_substep(cfg, in, h, left_steer, right_steer, &next, &local_diag))
            return ZCONTRACT_OUT_OF_RANGE;
    }

    *state = next;
    if (diag) *diag = local_diag;
    return ZCONTRACT_OK;
}
