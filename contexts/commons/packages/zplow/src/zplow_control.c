/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zplow_internal.h"

#include <math.h>

static double move_toward(double cur, double target, double max_delta)
{
    double diff = target - cur;
    if (diff > max_delta) return cur + max_delta;
    if (diff < -max_delta) return cur - max_delta;
    return target;
}

void zplw_step_hydraulics(const struct zplw_config *cfg,
                          const struct zplw_command *cmd,
                          double dt_s,
                          struct zplw_state *st)
{
    st->mode = cmd->mode;
    double target_lift = cmd->target_lift_m;
    if (cmd->mode == ZPLW_MODE_FLOAT || cmd->mode == ZPLW_MODE_DOWN_PRESSURE)
        target_lift = 0.0;

    double prev_lift = st->lift_m;
    st->lift_m = move_toward(st->lift_m, target_lift, cfg->lift_speed_m_s * dt_s);
    st->lift_m = zplw_clamp(st->lift_m, 0.0, cfg->max_lift_m);
    st->lift_vel_m_s = (st->lift_m - prev_lift) / dt_s;

    double prev_angle = st->angle_rad;
    st->angle_rad = move_toward(st->angle_rad, cmd->target_angle_rad,
                                cfg->angle_speed_rad_s * dt_s);
    st->angle_rad = zplw_clamp(st->angle_rad, -cfg->max_angle_rad, cfg->max_angle_rad);
    st->angle_vel_rad_s = (st->angle_rad - prev_angle) / dt_s;

    double hl = cfg->cyl_base_len_m;
    double hr = cfg->cyl_base_len_m;
    (void)zplw_cylinder_lengths(cfg, st->angle_rad, &hl, &hr);
    st->hydraulic_l_m = hl;
    st->hydraulic_r_m = hr;

    /* Active down-pressure engages only when blade is at road level. */
    if (cmd->mode == ZPLW_MODE_DOWN_PRESSURE && st->lift_m < 0.03) {
        st->downforce_n = cmd->downforce_frac * cfg->max_downforce_n;
    } else {
        st->downforce_n = 0.0;
    }

    /* Compute realistic cylinder pressures bounded by hydraulic relief valve. */
    double blade_weight = cfg->mass_kg * cfg->gravity_m_s2;
    double lift_load = (cmd->mode == ZPLW_MODE_STOWED) ? blade_weight
                     : (cmd->mode == ZPLW_MODE_DOWN_PRESSURE ? st->downforce_n : 0.0);
    st->pressure_lift_pa = zplw_clamp(lift_load / cfg->cyl_bore_area_m2,
                                      0.0, cfg->relief_pressure_pa);

    double angle_torque = cmd->snow.drag_n * (0.25 * cfg->width_m * sin(st->angle_rad))
                        + cmd->snow.side_n * (0.30 * cfg->width_m * cos(st->angle_rad))
                        + cmd->snow.drag_n * cmd->snow.cop_offset_m;
    double cyl_force = angle_torque / fmax(0.1, cfg->cyl_arm_m);
    double base_p = 1.2e6; /* 1.2 MPa crossover cushion pressure */
    double pl = base_p + fmax(0.0, cyl_force) / cfg->cyl_bore_area_m2;
    double pr = base_p + fmax(0.0, -cyl_force) / cfg->cyl_bore_area_m2;
    st->pressure_l_pa = zplw_clamp(pl, 0.0, cfg->relief_pressure_pa);
    st->pressure_r_pa = zplw_clamp(pr, 0.0, cfg->relief_pressure_pa);
}

void zplw_step_trip_edge(const struct zplw_config *cfg,
                         double obstacle_force_n,
                         double dt_s,
                         struct zplw_state *st)
{
    double arm = cfg->trip_edge_height_m;
    double preload_nm = cfg->trip_threshold_n * arm;
    double ext_nm = obstacle_force_n * arm;
    bool hit_triggers = (obstacle_force_n > cfg->trip_threshold_n);

    if (hit_triggers) st->tripped = true;

    if (!st->tripped && st->trip_angle_rad <= 1.0e-5) {
        st->trip_angle_rad = 0.0;
        st->trip_vel_rad_s = 0.0;
        st->transmitted_shock_n = obstacle_force_n;
        return;
    }

    /* Torsional spring-damper sub-stepping for stiff trip-edge impact safety. */
    uint32_t subs = (uint32_t)ceil(dt_s / 0.002);
    if (subs < 1) subs = 1;
    if (subs > 40) subs = 40;
    double h = dt_s / (double)subs;
    double th = st->trip_angle_rad;
    double w = st->trip_vel_rad_s;

    for (uint32_t i = 0; i < subs; ++i) {
        double spring_nm = preload_nm + cfg->trip_spring_nm_rad * th;
        double damp_nm = cfg->trip_damper_nms_rad * w;
        double acc = (ext_nm - spring_nm - damp_nm) / cfg->trip_inertia_kg_m2;
        w += acc * h;
        th += w * h;
        if (th < 0.0) {
            th = 0.0;
            w = 0.0;
            st->tripped = false;
            break;
        }
        if (th > cfg->max_trip_rad) {
            th = cfg->max_trip_rad;
            if (w > 0.0) w = 0.0;
        }
    }

    st->trip_angle_rad = th;
    st->trip_vel_rad_s = w;
    /* While deflecting smoothly before stop, spring limits transmitted frame shock. */
    double spring_force = (preload_nm + cfg->trip_spring_nm_rad * th) / arm;
    double cap = (th >= cfg->max_trip_rad - 1.0e-4) ? obstacle_force_n : spring_force;
    st->transmitted_shock_n = fmin(obstacle_force_n, cap);
}
