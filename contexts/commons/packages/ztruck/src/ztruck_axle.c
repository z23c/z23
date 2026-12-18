/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "ztruck_internal.h"

#include <math.h>

double ztrk_effective_wheelbase(const struct ztrk_config *cfg)
{
    double front_x = cfg->axles[0].x_m;
    double rear_num = 0.0;
    double rear_den = 0.0;
    for (uint32_t a = 1; a < cfg->axle_count; ++a) {
        rear_num += cfg->axles[a].x_m * cfg->axles[a].load_share;
        rear_den += cfg->axles[a].load_share;
    }
    double rear_x = rear_den > 0.0 ? (rear_num / rear_den) : cfg->axles[1].x_m;
    return fmax(1.0, front_x - rear_x);
}

enum zcontract_err ztrk_ackermann_angles(const struct ztrk_config *cfg,
                                         double steer_cmd,
                                         double *out_left_rad,
                                         double *out_right_rad)
{
    if (!cfg || !out_left_rad || !out_right_rad) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = ztrk_validate_config(cfg);
    if (err != ZCONTRACT_OK) return err;
    if (!ztrk_finite_in(steer_cmd, -1.0, 1.0)) return ZCONTRACT_OUT_OF_RANGE;

    double delta = steer_cmd * cfg->max_steer_rad;
    if (fabs(delta) < 1.0e-7) {
        *out_left_rad = 0.0;
        *out_right_rad = 0.0;
        return ZCONTRACT_OK;
    }

    double wb = ztrk_effective_wheelbase(cfg);
    double tr = cfg->axles[0].track_m;
    double abs_d = fabs(delta);
    double turn_r = wb / tan(abs_d);
    double r_in = fmax(0.55 * tr, turn_r - 0.5 * tr);
    double r_out = turn_r + 0.5 * tr;
    double ack_in = atan(wb / r_in);
    double ack_out = atan(wb / r_out);
    double mix = cfg->ackermann_ratio;
    double inner = abs_d + mix * (ack_in - abs_d);
    double outer = abs_d + mix * (ack_out - abs_d);

    if (delta > 0.0) {
        *out_left_rad = inner;
        *out_right_rad = outer;
    } else {
        *out_left_rad = -outer;
        *out_right_rad = -inner;
    }
    return ZCONTRACT_OK;
}

static void build_susp_car(const struct ztrk_config *cfg,
                           const struct ztrk_state *state,
                           zs_car *out)
{
    *out = cfg->suspension_model;
    double unsprung = out->unsprung;
    double sprung = fmax(1000.0, state->inertia.total_mass_kg - 4.0 * unsprung);
    out->sprung = sprung;
    out->gravity = cfg->gravity_m_s2;
    out->height = state->inertia.cg_z_m;
    out->pitch_inertia = state->inertia.iyy_kg_m2;
    out->roll_inertia = state->inertia.ixx_kg_m2;
    out->yaw_inertia = state->inertia.izz_kg_m2;
    double wb = ztrk_effective_wheelbase(cfg);
    double a_arm = ztrk_clamp(cfg->axles[0].x_m - state->inertia.cg_x_m, 0.4, wb - 0.4);
    out->a = a_arm;
    out->b = fmax(0.4, wb - a_arm);
}

static void solve_static_axle_loads(const struct ztrk_config *cfg,
                                    double cg_x,
                                    double total_normal,
                                    double pitch_moment_nm,
                                    double out_axle_n[ZTRK_MAX_AXLES])
{
    uint32_t n = cfg->axle_count;
    double w_sum = 0.0;
    double x_bar = 0.0;
    for (uint32_t a = 0; a < n; ++a) {
        w_sum += cfg->axles[a].load_share;
        x_bar += cfg->axles[a].load_share * (cfg->axles[a].x_m - cg_x);
    }
    x_bar /= w_sum;

    double inertia_x = 0.0;
    for (uint32_t a = 0; a < n; ++a) {
        double dx = (cfg->axles[a].x_m - cg_x) - x_bar;
        inertia_x += cfg->axles[a].load_share * dx * dx;
    }
    inertia_x = fmax(0.25, inertia_x);

    /* Solve exact vertical force & pitch moment balance across all 2..4 axles. */
    double net_moment = pitch_moment_nm - total_normal * x_bar;
    double positive_sum = 0.0;
    for (uint32_t a = 0; a < n; ++a) {
        double dx = (cfg->axles[a].x_m - cg_x) - x_bar;
        double share = cfg->axles[a].load_share;
        double fz = total_normal * (share / w_sum) + net_moment * (share * dx / inertia_x);
        out_axle_n[a] = fmax(0.0, fz);
        positive_sum += out_axle_n[a];
    }
    if (positive_sum > 1.0e-6) {
        double scale = total_normal / positive_sum;
        for (uint32_t a = 0; a < n; ++a) out_axle_n[a] *= scale;
    }
}

static bool step_suspension(const zs_car *car,
                            const zs_input *su,
                            double dt_s,
                            zs_state *susp)
{
    int nsub = (int)ceil(dt_s / 0.001);
    if (nsub < 1) nsub = 1;
    while (dt_s / (double)nsub > 0.001) nsub++;
    double sub_dt = ztrk_clamp(dt_s / (double)nsub, 1.0e-9, 0.001);
    for (int i = 0; i < nsub; ++i) {
        if (!zs_step(car, susp, su, sub_dt)) return false;
    }
    return true;
}

bool ztrk_compute_axle_loads(const struct ztrk_config *cfg,
                             const struct ztrk_input *in,
                             const struct ztrk_state *state,
                             double dt_s,
                             zs_state *susp_next,
                             double out_loads[ZTRK_MAX_WHEELS],
                             double *out_pitch,
                             double *out_roll,
                             double *out_heave)
{
    zs_car car;
    build_susp_car(cfg, state, &car);
    zs_input su = {
        .ax = ztrk_clamp(state->ax_m_s2, -30.0, 30.0),
        .ay = ztrk_clamp(state->ay_m_s2, -30.0, 30.0),
        .yaw_moment = ztrk_clamp(in->plow.yaw_nm, -1.0e7, 1.0e7),
        .steer = ztrk_clamp(in->steer * cfg->max_steer_rad, -1.5, 1.5),
        .road = {
            ztrk_clamp(in->wheels[0].road_height_m, -100.0, 100.0),
            ztrk_clamp(in->wheels[1].road_height_m, -100.0, 100.0),
            ztrk_clamp(in->wheels[(cfg->axle_count - 1) * 2].road_height_m, -100.0, 100.0),
            ztrk_clamp(in->wheels[(cfg->axle_count - 1) * 2 + 1].road_height_m, -100.0, 100.0)
        }
    };
    *susp_next = state->suspension;
    if (!step_suspension(&car, &su, dt_s, susp_next)) return false;

    double mass = state->inertia.total_mass_kg;
    double g = cfg->gravity_m_s2;
    double cos_slope = cos(in->grade_rad) * cos(in->bank_rad);
    double total_normal = fmax(500.0, mass * g * cos_slope - in->plow.fz_n);

    /* Positive ax transfers load rearward (negative pitch moment about front). */
    double cg_z = state->inertia.cg_z_m;
    double long_transfer = -mass * (state->ax_m_s2 + g * sin(in->grade_rad)) * cg_z;
    double plow_pitch = in->plow.pitch_nm
                      + in->plow.fx_n * (cfg->hitch_z_m - cg_z)
                      - in->plow.fz_n * (cfg->hitch_x_m - state->inertia.cg_x_m);
    double axle_n[ZTRK_MAX_AXLES] = {0};
    solve_static_axle_loads(cfg, state->inertia.cg_x_m, total_normal,
                            long_transfer + plow_pitch, axle_n);

    /* Lateral load transfer from cornering ay, right-down bank, and plow side/roll load. */
    double lat_moment = mass * (state->ay_m_s2 + g * sin(in->bank_rad)) * cg_z
                      + in->plow.roll_nm
                      - in->plow.fy_n * (cfg->hitch_z_m - cg_z);
    double roll_stiff_sum = 0.0;
    for (uint32_t a = 0; a < cfg->axle_count; ++a)
        roll_stiff_sum += cfg->axles[a].spring_n_m * cfg->axles[a].track_m * cfg->axles[a].track_m;

    for (uint32_t a = 0; a < cfg->axle_count; ++a) {
        double k_roll = cfg->axles[a].spring_n_m * cfg->axles[a].track_m * cfg->axles[a].track_m;
        double share = k_roll / fmax(1.0, roll_stiff_sum);
        double dfz = (lat_moment * share) / cfg->axles[a].track_m;
        double half = 0.5 * axle_n[a];
        double fl = ztrk_clamp(half - dfz, 0.05 * axle_n[a], 0.95 * axle_n[a]);
        double fr = axle_n[a] - fl;
        out_loads[a * 2] = fl;
        out_loads[a * 2 + 1] = fr;
    }

    *out_pitch = ztrk_clamp(susp_next->q[ZS_PITCH], -0.25, 0.25);
    *out_roll = ztrk_clamp(susp_next->q[ZS_ROLL], -0.25, 0.25);
    *out_heave = ztrk_clamp(susp_next->q[ZS_HEAVE], -0.35, 0.35);
    return true;
}
