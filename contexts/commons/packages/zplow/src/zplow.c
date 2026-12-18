/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zplow_internal.h"

#include <math.h>
#include <string.h>

static const double k_deg_to_rad = 0.017453292519943295;

double zplw_clamp(double v, double lo, double hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

bool zplw_finite_in(double v, double lo, double hi)
{
    return isfinite(v) && v >= lo && v <= hi;
}

struct zplw_config zplw_default_config(void)
{
    return (struct zplw_config){
        .width_m = 3.35,
        .height_m = 1.05,
        .hitch_x_m = 3.95,
        .hitch_z_m = 0.62,
        .blade_offset_x_m = 1.15,
        .mass_kg = 680.0,
        .max_lift_m = 0.72,
        .lift_speed_m_s = 0.42,
        .max_angle_rad = 35.0 * k_deg_to_rad,
        .angle_speed_rad_s = 0.65,
        .max_downforce_n = 12000.0,
        .cyl_base_len_m = 0.78,
        .cyl_arm_m = 0.46,
        .cyl_bore_area_m2 = 0.0045,
        .relief_pressure_pa = 1.75e7,
        .scrape_mu = 0.24,
        .contact_stiffness = 1.8e5,
        .trip_threshold_n = 18000.0,
        .trip_spring_nm_rad = 9500.0,
        .trip_damper_nms_rad = 680.0,
        .trip_inertia_kg_m2 = 28.0,
        .trip_edge_height_m = 0.22,
        .max_trip_rad = 38.0 * k_deg_to_rad,
        .gravity_m_s2 = 9.81
    };
}

static bool geom_valid(const struct zplw_config *c)
{
    if (!zplw_finite_in(c->width_m, 1.0, 6.5)) return false;
    if (!zplw_finite_in(c->height_m, 0.35, 2.5)) return false;
    if (!zplw_finite_in(c->hitch_x_m, 0.5, 10.0)) return false;
    if (!zplw_finite_in(c->hitch_z_m, 0.15, 2.5)) return false;
    if (!zplw_finite_in(c->blade_offset_x_m, 0.2, 3.5)) return false;
    if (!zplw_finite_in(c->mass_kg, 50.0, 4000.0)) return false;
    if (!zplw_finite_in(c->max_lift_m, 0.1, 2.0)) return false;
    return zplw_finite_in(c->lift_speed_m_s, 0.05, 5.0);
}

static bool hydro_valid(const struct zplw_config *c)
{
    if (!zplw_finite_in(c->max_angle_rad, 0.05, 1.05)) return false;
    if (!zplw_finite_in(c->angle_speed_rad_s, 0.05, 5.0)) return false;
    if (!zplw_finite_in(c->max_downforce_n, 0.0, 5.0e4)) return false;
    if (!zplw_finite_in(c->cyl_base_len_m, 0.2, 2.5)) return false;
    if (!zplw_finite_in(c->cyl_arm_m, 0.1, 1.5)) return false;
    if (!zplw_finite_in(c->cyl_bore_area_m2, 5.0e-4, 0.05)) return false;
    if (!zplw_finite_in(c->relief_pressure_pa, 1.0e6, 5.0e7)) return false;
    return zplw_finite_in(c->scrape_mu, 0.01, 1.5);
}

static bool trip_valid(const struct zplw_config *c)
{
    if (!zplw_finite_in(c->contact_stiffness, 1.0e3, 1.0e7)) return false;
    if (!zplw_finite_in(c->trip_threshold_n, 500.0, 2.0e5)) return false;
    if (!zplw_finite_in(c->trip_spring_nm_rad, 100.0, 5.0e5)) return false;
    if (!zplw_finite_in(c->trip_damper_nms_rad, 1.0, 5.0e4)) return false;
    if (!zplw_finite_in(c->trip_inertia_kg_m2, 1.0, 1000.0)) return false;
    if (!zplw_finite_in(c->trip_edge_height_m, 0.05, 0.8)) return false;
    if (!zplw_finite_in(c->max_trip_rad, 0.1, 1.2)) return false;
    return zplw_finite_in(c->gravity_m_s2, 1.0, 25.0);
}

enum zcontract_err zplw_validate_config(const struct zplw_config *cfg)
{
    if (!cfg) return ZCONTRACT_INVALID_ARG;
    if (!geom_valid(cfg) || !hydro_valid(cfg) || !trip_valid(cfg))
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

enum zcontract_err zplw_cylinder_lengths(const struct zplw_config *cfg,
                                         double angle_rad,
                                         double *out_left_m,
                                         double *out_right_m)
{
    if (!cfg || !out_left_m || !out_right_m) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = zplw_validate_config(cfg);
    if (err != ZCONTRACT_OK) return err;
    if (!zplw_finite_in(angle_rad, -cfg->max_angle_rad, cfg->max_angle_rad))
        return ZCONTRACT_OUT_OF_RANGE;

    /* Positive angle_rad swings right wing back and left wing forward ->
     * Hydraulic_L extends, Hydraulic_R retracts. */
    double stroke = cfg->cyl_arm_m * sin(angle_rad);
    *out_left_m = cfg->cyl_base_len_m + stroke;
    *out_right_m = cfg->cyl_base_len_m - stroke;
    return ZCONTRACT_OK;
}

enum zcontract_err zplw_init(const struct zplw_config *cfg, struct zplw_state *state)
{
    if (!cfg || !state) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = zplw_validate_config(cfg);
    if (err != ZCONTRACT_OK) return err;

    struct zplw_state next = {0};
    next.mode = ZPLW_MODE_STOWED;
    next.lift_m = cfg->max_lift_m;
    next.hydraulic_l_m = cfg->cyl_base_len_m;
    next.hydraulic_r_m = cfg->cyl_base_len_m;
    next.pressure_lift_pa = (cfg->mass_kg * cfg->gravity_m_s2) / cfg->cyl_bore_area_m2;
    *state = next;
    return ZCONTRACT_OK;
}

static bool pose_valid(const struct zplw_pose *p)
{
    return zplw_finite_in(p->vehicle_x_m, -1.0e7, 1.0e7)
        && zplw_finite_in(p->vehicle_y_m, -1.0e7, 1.0e7)
        && zplw_finite_in(p->vehicle_z_m, -1.0e5, 1.0e5)
        && zplw_finite_in(p->heading_rad, -1.0e4, 1.0e4)
        && zplw_finite_in(p->forward_speed_m_s, -60.0, 60.0)
        && zplw_finite_in(p->lateral_speed_m_s, -40.0, 40.0)
        && zplw_finite_in(p->road_height_l_m, -1.0e5, 1.0e5)
        && zplw_finite_in(p->road_height_c_m, -1.0e5, 1.0e5)
        && zplw_finite_in(p->road_height_r_m, -1.0e5, 1.0e5);
}

static bool command_valid(const struct zplw_config *cfg, const struct zplw_command *cmd)
{
    if ((unsigned)cmd->mode > ZPLW_MODE_DOWN_PRESSURE) return false;
    if (!zplw_finite_in(cmd->target_lift_m, 0.0, cfg->max_lift_m)) return false;
    if (!zplw_finite_in(cmd->target_angle_rad, -cfg->max_angle_rad, cfg->max_angle_rad))
        return false;
    if (!zplw_finite_in(cmd->downforce_frac, 0.0, 1.0)) return false;
    if (!zplw_finite_in(cmd->obstacle_force_n, 0.0, 5.0e6)) return false;
    if (!zplw_finite_in(cmd->snow.drag_n, 0.0, 2.0e6)) return false;
    if (!zplw_finite_in(cmd->snow.side_n, -2.0e6, 2.0e6)) return false;
    if (!zplw_finite_in(cmd->snow.lift_n, -2.0e6, 2.0e6)) return false;
    return zplw_finite_in(cmd->snow.cop_offset_m, -cfg->width_m, cfg->width_m);
}

enum zcontract_err zplw_step(const struct zplw_config *cfg,
                             const struct zplw_pose *pose,
                             const struct zplw_command *cmd,
                             double dt_s,
                             struct zplw_state *state)
{
    if (!cfg || !pose || !cmd || !state) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = zplw_validate_config(cfg);
    if (err != ZCONTRACT_OK) return err;
    if (!pose_valid(pose) || !command_valid(cfg, cmd)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zplw_finite_in(dt_s, 1.0e-5, 0.25)) return ZCONTRACT_OUT_OF_RANGE;

    struct zplw_state next = *state;
    zplw_step_hydraulics(cfg, cmd, dt_s, &next);
    zplw_step_trip_edge(cfg, cmd->obstacle_force_n, dt_s, &next);
    zplw_solve_contact_and_wrench(cfg, pose, cmd, &next);
    *state = next;
    return ZCONTRACT_OK;
}

uint64_t zplw_digest(const struct zplw_state *state)
{
    if (!state) return 0;
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    (void)zcontract_digest_update(&d, state, sizeof(*state));
    return zcontract_digest_finish(&d);
}
