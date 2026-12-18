/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "ztruck_internal.h"

#include <math.h>

static bool axle_is_driven(const struct ztrk_config *cfg,
                           const struct ztrk_input *in,
                           uint32_t axle)
{
    if (cfg->axles[axle].driven) return true;
    return (in->drive_mode == ZTRK_DRIVE_6X6) && (axle == 0);
}

static void eval_wheel_grip(const struct ztrk_config *cfg,
                            const struct ztrk_wheel_surface *surf,
                            double normal_n,
                            double speed_m_s,
                            double tire_temp_c,
                            struct zsg_grip *out_grip)
{
    struct zsg_request req = {
        .surface = surf->surface,
        .tire_compound = cfg->tire_compound,
        .tread_depth = cfg->tread_depth,
        .tire_temp_c = ztrk_clamp(tire_temp_c, -40.0, 140.0),
        .weather_state = surf->weather,
        .water_depth_mm = ztrk_clamp(surf->water_depth_mm, 0.0, 40.0),
        .speed_mps = fabs(speed_m_s),
        .normal_load_n = fmax(50.0, normal_n)
    };
    if (zsg_evaluate(&req, out_grip) != ZCONTRACT_OK) {
        *out_grip = (struct zsg_grip){
            .mu_long = 0.65, .mu_lat = 0.65, .rolling_drag_n = 0.012 * normal_n,
            .hydroplane_ratio = 0.0, .effective_slip_peak = 0.12,
            .new_tire_temp_c = tire_temp_c
        };
    }
}

static double step_drivetrain_torque(const struct ztrk_config *cfg,
                                     const struct ztrk_input *in,
                                     double dt_s,
                                     double avg_left_omega,
                                     double avg_right_omega,
                                     double left_grip_nm,
                                     double right_grip_nm,
                                     double road_l_nm,
                                     double road_r_nm,
                                     struct zd_state *dt_state,
                                     struct ztrk_step_diag *diag)
{
    struct zd_config dcfg = cfg->drivetrain;
    dcfg.mode = in->diff_mode;
    /* Sync drivetrain shafts to actual driven wheel speeds; heavy diesel automatic
     * transmission torque converter modulates lockup with RPM into peak torque. */
    dt_state->left = avg_left_omega;
    dt_state->right = avg_right_omega;
    if (dt_state->rpm < dcfg.idle) dt_state->rpm = dcfg.idle;
    double ratio = (in->gear < 0) ? fabs(dcfg.reverse)
                 : (in->gear > 0 ? dcfg.forward[in->gear - 1] : 0.0);
    double shaft_rpm = fabs(0.5 * (avg_left_omega + avg_right_omega)) * ratio * 9.5492965855;
    double stall_frac = ztrk_clamp((dt_state->rpm - dcfg.idle)
                                   / fmax(100.0, dcfg.peak - dcfg.idle), 0.0, 1.0);
    double lockup = ztrk_clamp(shaft_rpm / fmax(1.0, dcfg.peak), 0.0, 1.0);
    double engage = (in->gear == 0) ? 0.0
                  : ztrk_clamp(0.12 + 0.65 * stall_frac * stall_frac + 0.23 * lockup,
                               0.12, 1.0);
    if (in->throttle < 0.02) engage = (in->gear == 0) ? 0.0 : 0.15;

    struct zd_input du = {
        .gear = in->gear,
        .dt = ztrk_clamp(dt_s, 1.0e-4, 0.05),
        .throttle = in->throttle,
        .engagement = engage,
        .brake = 0.0,
        .rolling_speed = 0.5 * (avg_left_omega + avg_right_omega),
        .grip_l = fmax(100.0, left_grip_nm),
        .grip_r = fmax(100.0, right_grip_nm),
        .road_l = ztrk_clamp(road_l_nm, -5.0e5, 5.0e5),
        .road_r = ztrk_clamp(road_r_nm, -5.0e5, 5.0e5)
    };
    struct zd_result dr = {0};
    double total_drive_nm = 0.0;
    if (zd_step(&dcfg, &du, dt_state, &dr)) {
        total_drive_nm = dr.drive.left + dr.drive.right;
        diag->engine_rpm = dt_state->rpm;
        diag->engine_torque_nm = dr.engine;
    } else {
        diag->engine_rpm = dt_state->rpm;
        diag->engine_torque_nm = 0.0;
    }
    return total_drive_nm;
}

static double compute_engine_brake_wheel_nm(const struct ztrk_config *cfg,
                                            const struct ztrk_input *in,
                                            double engine_rpm,
                                            struct ztrk_step_diag *diag)
{
    if (in->engine_brake <= 0.0 || in->gear == 0) {
        diag->engine_brake_nm = 0.0;
        return 0.0;
    }
    double ratio = (in->gear < 0)
                 ? fabs(cfg->drivetrain.reverse)
                 : cfg->drivetrain.forward[in->gear - 1];
    double rpm_span = fmax(1.0, cfg->drivetrain.redline - cfg->drivetrain.idle * 0.8);
    double rpm_frac = ztrk_clamp((engine_rpm - cfg->drivetrain.idle * 0.8) / rpm_span,
                                 0.15, 1.0);
    double crank_nm = in->engine_brake * cfg->engine_brake_max_nm * rpm_frac;
    diag->engine_brake_nm = crank_nm;
    return crank_nm * ratio * cfg->drivetrain.efficiency;
}

static void distribute_axle_drive(const struct ztrk_config *cfg,
                                  const struct ztrk_input *in,
                                  double total_drive_nm,
                                  const double grip_nm[ZTRK_MAX_WHEELS],
                                  double out_drive[ZTRK_MAX_WHEELS])
{
    uint32_t rear_driven = 0;
    bool front_driven = axle_is_driven(cfg, in, 0);
    for (uint32_t a = 1; a < cfg->axle_count; ++a)
        if (axle_is_driven(cfg, in, a)) rear_driven++;

    double front_share = (front_driven && rear_driven > 0) ? cfg->front_drive_split
                       : (front_driven ? 1.0 : 0.0);
    double rear_share = rear_driven > 0 ? (1.0 - front_share) / (double)rear_driven : 0.0;

    for (uint32_t a = 0; a < cfg->axle_count; ++a) {
        double share = (a == 0) ? front_share
                     : (axle_is_driven(cfg, in, a) ? rear_share : 0.0);
        if (share <= 0.0) {
            out_drive[a * 2] = 0.0;
            out_drive[a * 2 + 1] = 0.0;
            continue;
        }
        struct zd_split sp = {0};
        double req = total_drive_nm * share;
        if (zd_distribute(in->diff_mode, cfg->drivetrain.bias, req,
                          grip_nm[a * 2], grip_nm[a * 2 + 1], &sp)) {
            out_drive[a * 2] = sp.left;
            out_drive[a * 2 + 1] = sp.right;
        } else {
            out_drive[a * 2] = 0.5 * req;
            out_drive[a * 2 + 1] = 0.5 * req;
        }
    }
}

static void eval_single_wheel(const struct ztrk_config *cfg,
                              const struct ztrk_axle_cfg *ax,
                              const struct ztrk_wheel_surface *surf,
                              double vx_w, double vy_w,
                              double normal_n,
                              double drive_nm,
                              double brake_nm,
                              double dt_s,
                              const struct zsg_grip *grip,
                              struct ztrk_wheel_state *ws)
{
    double r = ax->wheel_radius_m;
    double v_ref = fmax(0.5, fabs(vx_w));
    double kappa = ztrk_clamp((ws->omega_rad_s * r - vx_w) / v_ref, -1.5, 1.5);
    double alpha = atan2(vy_w, fmax(0.75, fabs(vx_w)));
    alpha = ztrk_clamp(alpha, -1.2, 1.2);

    ztire_model tm = cfg->tire_model;
    double dual_scale = ax->dual_tire ? 1.04 : 1.0;
    tm.x.d = ztrk_clamp(grip->mu_long * dual_scale, 0.05, 2.5);
    tm.y.d = ztrk_clamp(grip->mu_lat * dual_scale, 0.05, 2.5);

    ztire_input ti = {
        .kappa = kappa,
        .alpha_rad = -alpha,
        .gamma_rad = 0.0,
        .load_n = normal_n,
        .speed_m_s = fmax(0.6, fabs(vx_w)),
        .dt_s = dt_s,
        .tread_c = ztrk_clamp(ws->tire_temp_c, -40.0, 140.0),
        .pressure_kpa = cfg->tire_pressure_kpa,
        .wet_fraction = ztrk_clamp(surf->weather.wetness, 0.0, 1.0)
    };
    ztire_output to = {0};
    double fx = 0.0;
    double fy = 0.0;
    if (ztire_run(&tm, &ws->tire, &ti, 1, &to, 1)) {
        fx = to.fx;
        fy = to.fy;
    }

    /* Cap tire forces strictly to physical friction circle mu * Fz. */
    double fmax_x = grip->mu_long * normal_n * dual_scale;
    double fmax_y = grip->mu_lat * normal_n * dual_scale;
    fx = ztrk_clamp(fx, -fmax_x, fmax_x);
    fy = ztrk_clamp(fy, -fmax_y, fmax_y);

    /* Rolling resistance opposes wheel motion smoothly near zero speed. */
    double rr_sign = ztrk_clamp(vx_w / 0.25, -1.0, 1.0);
    double fx_net = fx - rr_sign * grip->rolling_drag_n;

    /* Update wheel rotational speed with service + engine braking torque. */
    double brake_sign = 0.0;
    if (fabs(ws->omega_rad_s) > 0.05) {
        brake_sign = (ws->omega_rad_s > 0.0) ? 1.0 : -1.0;
    } else if (fabs(vx_w) > 0.05) {
        brake_sign = (vx_w > 0.0) ? 1.0 : -1.0;
    }
    double net_torque = drive_nm - fx * r - brake_sign * brake_nm;
    double omega_next = ws->omega_rad_s + (net_torque / ax->wheel_inertia) * dt_s;
    if (brake_nm > fabs(drive_nm) + 100.0 && ws->omega_rad_s * omega_next < 0.0)
        omega_next = 0.0;
    ws->omega_rad_s = ztrk_clamp(omega_next, -120.0, 120.0);

    ws->fx_n = fx_net;
    ws->fy_n = fy;
    ws->drive_torque_nm = drive_nm;
    ws->brake_torque_nm = brake_nm;
    ws->slip_ratio = kappa;
    ws->slip_angle_rad = alpha;
    ws->mu_long = grip->mu_long;
    ws->mu_lat = grip->mu_lat;
    ws->rolling_drag_n = grip->rolling_drag_n;
    ws->tire_temp_c = grip->new_tire_temp_c;
}

struct grip_summary {
    struct zsg_grip grips[ZTRK_MAX_WHEELS];
    double grip_nm[ZTRK_MAX_WHEELS];
    double avg_left_omega;
    double avg_right_omega;
    double left_cap;
    double right_cap;
    double road_l_nm;
    double road_r_nm;
    uint32_t driven_wheels;
};

static void collect_wheel_grips(const struct ztrk_config *cfg,
                                const struct ztrk_input *in,
                                const double normal_loads[ZTRK_MAX_WHEELS],
                                const struct ztrk_state *state,
                                struct grip_summary *out)
{
    double l_sum = 0.0, r_sum = 0.0;
    uint32_t driven_axles = 0;
    for (uint32_t a = 0; a < cfg->axle_count; ++a) {
        bool drv = axle_is_driven(cfg, in, a);
        if (drv) driven_axles++;
        for (uint32_t s = 0; s < ZTRK_WHEELS_PER_AXLE; ++s) {
            uint32_t idx = a * 2 + s;
            eval_wheel_grip(cfg, &in->wheels[idx], normal_loads[idx],
                            state->vx_m_s, state->wheels[idx].tire_temp_c, &out->grips[idx]);
            out->grip_nm[idx] = out->grips[idx].mu_long * normal_loads[idx]
                              * cfg->axles[a].wheel_radius_m;
            if (!drv) continue;
            double road_t = -state->wheels[idx].fx_n * cfg->axles[a].wheel_radius_m;
            if (s == 0) {
                l_sum += state->wheels[idx].omega_rad_s;
                out->left_cap += out->grip_nm[idx];
                out->road_l_nm += road_t;
            } else {
                r_sum += state->wheels[idx].omega_rad_s;
                out->right_cap += out->grip_nm[idx];
                out->road_r_nm += road_t;
            }
        }
    }
    out->driven_wheels = driven_axles * 2;
    out->avg_left_omega = driven_axles > 0 ? (l_sum / (double)driven_axles) : 0.0;
    out->avg_right_omega = driven_axles > 0 ? (r_sum / (double)driven_axles) : 0.0;
}

void ztrk_step_wheels(const struct ztrk_config *cfg,
                      const struct ztrk_input *in,
                      double dt_s,
                      const double normal_loads[ZTRK_MAX_WHEELS],
                      double left_steer,
                      double right_steer,
                      struct ztrk_state *state,
                      double *out_fx_body,
                      double *out_fy_body,
                      double *out_mz_body,
                      struct ztrk_step_diag *diag)
{
    struct grip_summary gs = {0};
    collect_wheel_grips(cfg, in, normal_loads, state, &gs);

    double total_drive_nm = step_drivetrain_torque(cfg, in, dt_s, gs.avg_left_omega,
                                                   gs.avg_right_omega, gs.left_cap,
                                                   gs.right_cap, gs.road_l_nm,
                                                   gs.road_r_nm, &state->drivetrain, diag);
    double total_eb_nm = compute_engine_brake_wheel_nm(cfg, in, state->drivetrain.rpm, diag);
    double drive_per_wheel[ZTRK_MAX_WHEELS] = {0};
    distribute_axle_drive(cfg, in, total_drive_nm, gs.grip_nm, drive_per_wheel);

    double sum_fx = 0.0, sum_fy = 0.0, sum_mz = 0.0;
    double sum_drive_n = 0.0, sum_brake_n = 0.0, sum_normal = 0.0;
    double eb_per_driven = gs.driven_wheels > 0
                         ? (total_eb_nm / (double)gs.driven_wheels) : 0.0;

    for (uint32_t a = 0; a < cfg->axle_count; ++a) {
        const struct ztrk_axle_cfg *ax = &cfg->axles[a];
        double rx = ax->x_m - state->inertia.cg_x_m;
        for (uint32_t s = 0; s < ZTRK_WHEELS_PER_AXLE; ++s) {
            uint32_t idx = a * 2 + s;
            double ry = (s == 0 ? 0.5 : -0.5) * ax->track_m;
            double steer = ax->steered ? (s == 0 ? left_steer : right_steer) : 0.0;
            double cs = cos(steer), sn = sin(steer);
            double vbx = state->vx_m_s - state->yaw_rate_rad_s * ry;
            double vby = state->vy_m_s + state->yaw_rate_rad_s * rx;
            double vx_w = vbx * cs + vby * sn;
            double vy_w = -vbx * sn + vby * cs;
            double brk_nm = in->service_brake * ax->brake_max_nm
                          + (axle_is_driven(cfg, in, a) ? eb_per_driven : 0.0);

            state->wheels[idx].steer_rad = steer;
            state->wheels[idx].normal_load_n = normal_loads[idx];
            eval_single_wheel(cfg, ax, &in->wheels[idx], vx_w, vy_w,
                              normal_loads[idx], drive_per_wheel[idx], brk_nm,
                              dt_s, &gs.grips[idx], &state->wheels[idx]);

            double fx_b = state->wheels[idx].fx_n * cs - state->wheels[idx].fy_n * sn;
            double fy_b = state->wheels[idx].fx_n * sn + state->wheels[idx].fy_n * cs;
            sum_fx += fx_b;
            sum_fy += fy_b;
            sum_mz += rx * fy_b - ry * fx_b;
            sum_normal += normal_loads[idx];
            sum_drive_n += drive_per_wheel[idx] / ax->wheel_radius_m;
            sum_brake_n += brk_nm / ax->wheel_radius_m;
        }
    }

    *out_fx_body = sum_fx;
    *out_fy_body = sum_fy;
    *out_mz_body = sum_mz;
    diag->total_normal_n = sum_normal;
    diag->total_drive_n = sum_drive_n;
    diag->total_brake_n = sum_brake_n;
}
