/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "ztruck_internal.h"

#include <math.h>
#include <string.h>

double ztrk_clamp(double v, double lo, double hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

bool ztrk_finite_in(double v, double lo, double hi)
{
    return isfinite(v) && v >= lo && v <= hi;
}

static struct zd_config default_diesel_drivetrain(void)
{
    return (struct zd_config){
        .idle = 700.0,
        .peak = 1350.0,
        .redline = 2400.0,
        .torque = 1650.0,
        .drag = 180.0,
        .capacity = 2600.0,
        .engine_i = 1.8,
        .shaft_i = 1.6,
        .wheel_i = 16.0,
        .efficiency = 0.91,
        .bias = 3.5,
        .optimal_slip = 0.14,
        .reverse = -24.0,
        .forward = { 28.0, 17.5, 11.5, 7.8, 5.4, 3.9 },
        .count = 6,
        .mode = ZD_LSD
    };
}

static ztire_model default_truck_tire(void)
{
    ztire_model m = ztire_default();
    m.x = (ztire_curve){ .b = 9.5, .c = 1.65, .d = 0.92, .e = 0.45 };
    m.y = (ztire_curve){ .b = 8.0, .c = 1.45, .d = 0.88, .e = 0.25 };
    m.reference_n = 30000.0;
    m.sensitivity = 0.08;
    m.sigma_x_m = 0.25;
    m.sigma_y_m = 0.40;
    m.optimum_c = 35.0;
    m.width_c = 55.0;
    m.hydro_coefficient = 1.75;
    return m;
}

static zs_car default_truck_suspension(void)
{
    zs_car c = zs_default();
    c.sprung = 16200.0;
    c.unsprung = 450.0;
    c.gravity = 9.81;
    c.a = 2.65;
    c.b = 2.15;
    c.track = 2.15;
    c.height = 1.28;
    c.pitch_inertia = 78000.0;
    c.roll_inertia = 18500.0;
    c.yaw_inertia = 86000.0;
    c.arb[0] = 65000.0;
    c.arb[1] = 85000.0;
    c.anti_dive = 0.15;
    c.anti_squat = 0.12;
    c.ackermann_percent = 85.0;
    for (int i = 0; i < 4; ++i) {
        double k = (i < 2) ? 260000.0 : 420000.0;
        double b = (i < 2) ? 18000.0 : 28000.0;
        c.corner[i] = (zs_corner){
            .spring = k, .ratio = 1.0, .bump = b, .rebound = b * 1.25,
            .stop_gap = 0.11, .stop_rate = 1.2e7, .droop = 0.16, .tire = 950000.0
        };
    }
    return c;
}

struct ztrk_config ztrk_default_snowplow(void)
{
    struct ztrk_config c = {0};
    c.axle_count = 3;
    /* Axle 0: Steered front axle (Wheel_FL / Wheel_FR) */
    c.axles[0] = (struct ztrk_axle_cfg){
        .x_m = 2.65, .track_m = 2.18, .wheel_radius_m = 0.54,
        .wheel_inertia = 14.0, .brake_max_nm = 11500.0,
        .spring_n_m = 260000.0, .damper_ns_m = 18000.0,
        .load_share = 0.34, .steered = true, .driven = false, .dual_tire = false
    };
    /* Axle 1: Forward tandem drive axle (Wheel_ML / Wheel_MR) */
    c.axles[1] = (struct ztrk_axle_cfg){
        .x_m = -1.45, .track_m = 2.12, .wheel_radius_m = 0.54,
        .wheel_inertia = 22.0, .brake_max_nm = 13500.0,
        .spring_n_m = 380000.0, .damper_ns_m = 24000.0,
        .load_share = 0.33, .steered = false, .driven = true, .dual_tire = true
    };
    /* Axle 2: Rear tandem drive axle (Wheel_RL / Wheel_RR) */
    c.axles[2] = (struct ztrk_axle_cfg){
        .x_m = -2.85, .track_m = 2.12, .wheel_radius_m = 0.54,
        .wheel_inertia = 22.0, .brake_max_nm = 13500.0,
        .spring_n_m = 380000.0, .damper_ns_m = 24000.0,
        .load_share = 0.33, .steered = false, .driven = true, .dual_tire = true
    };
    c.empty_mass_kg = 11200.0;
    c.hopper_capacity_kg = 6800.0;
    c.hopper_x_m = -1.65;
    c.hopper_z_m = 1.65;
    c.empty_cg_x_m = 0.35;
    c.empty_cg_z_m = 1.15;
    c.hitch_x_m = 3.95;
    c.hitch_z_m = 0.62;
    c.length_m = 8.40;
    c.width_m = 2.55;
    c.height_m = 3.15;
    c.max_steer_rad = 0.56;
    c.ackermann_ratio = 0.88;
    c.drag_area_m2 = 5.6;
    c.air_density_kg_m3 = 1.29;
    c.engine_brake_max_nm = 1250.0;
    c.front_drive_split = 0.32;
    c.gravity_m_s2 = 9.81;
    c.tire_compound = ZSG_WINTER_STUDDED;
    c.tread_depth = 0.90;
    c.tire_pressure_kpa = 750.0;
    c.drivetrain = default_diesel_drivetrain();
    c.tire_model = default_truck_tire();
    c.suspension_model = default_truck_suspension();
    return c;
}

enum zcontract_err ztrk_preset_axles(uint32_t axle_count, struct ztrk_config *out)
{
    if (!out) return ZCONTRACT_INVALID_ARG;
    if (axle_count < ZTRK_MIN_AXLES || axle_count > ZTRK_MAX_AXLES)
        return ZCONTRACT_OUT_OF_RANGE;
    struct ztrk_config c = ztrk_default_snowplow();
    c.axle_count = axle_count;
    if (axle_count == 2) {
        c.empty_mass_kg = 8600.0;
        c.hopper_capacity_kg = 4400.0;
        c.axles[0].x_m = 2.20;
        c.axles[0].load_share = 0.42;
        c.axles[1].x_m = -2.10;
        c.axles[1].load_share = 0.58;
        c.axles[2] = (struct ztrk_axle_cfg){0};
    } else if (axle_count == 4) {
        c.empty_mass_kg = 13800.0;
        c.hopper_capacity_kg = 9200.0;
        c.length_m = 9.60;
        c.axles[0].x_m = 3.10;
        c.axles[0].load_share = 0.24;
        c.axles[1].x_m = 0.25;
        c.axles[1].load_share = 0.22;
        c.axles[1].driven = false;
        c.axles[1].dual_tire = false;
        c.axles[2].x_m = -1.75;
        c.axles[2].load_share = 0.27;
        c.axles[3] = c.axles[2];
        c.axles[3].x_m = -3.15;
        c.axles[3].load_share = 0.27;
    }
    *out = c;
    return ZCONTRACT_OK;
}

static bool axle_cfg_valid(const struct ztrk_axle_cfg *a)
{
    if (!ztrk_finite_in(a->x_m, -20.0, 20.0)) return false;
    if (!ztrk_finite_in(a->track_m, 0.5, 5.0)) return false;
    if (!ztrk_finite_in(a->wheel_radius_m, 0.2, 1.5)) return false;
    if (!ztrk_finite_in(a->wheel_inertia, 0.5, 500.0)) return false;
    if (!ztrk_finite_in(a->brake_max_nm, 500.0, 1.0e5)) return false;
    if (!ztrk_finite_in(a->spring_n_m, 1000.0, 5.0e6)) return false;
    if (!ztrk_finite_in(a->damper_ns_m, 100.0, 5.0e5)) return false;
    return ztrk_finite_in(a->load_share, 0.01, 100.0);
}

static bool mass_dims_valid(const struct ztrk_config *cfg)
{
    if (!ztrk_finite_in(cfg->empty_mass_kg, 1000.0, 80000.0)) return false;
    if (!ztrk_finite_in(cfg->hopper_capacity_kg, 0.0, 50000.0)) return false;
    if (!ztrk_finite_in(cfg->length_m, 3.0, 20.0)) return false;
    if (!ztrk_finite_in(cfg->width_m, 1.2, 5.0)) return false;
    if (!ztrk_finite_in(cfg->height_m, 1.2, 6.0)) return false;
    if (!ztrk_finite_in(cfg->max_steer_rad, 0.05, 1.1)) return false;
    if (!ztrk_finite_in(cfg->ackermann_ratio, 0.0, 1.0)) return false;
    if (!ztrk_finite_in(cfg->gravity_m_s2, 1.0, 25.0)) return false;
    return ztrk_finite_in(cfg->front_drive_split, 0.0, 0.5);
}

static bool validate_axles(const struct ztrk_config *cfg)
{
    bool has_steered = false;
    bool has_driven = false;
    for (uint32_t i = 0; i < cfg->axle_count; ++i) {
        if (!axle_cfg_valid(&cfg->axles[i])) return false;
        if (i > 0 && cfg->axles[i].x_m >= cfg->axles[i - 1].x_m) return false;
        has_steered = has_steered || cfg->axles[i].steered;
        has_driven = has_driven || cfg->axles[i].driven;
    }
    return has_steered && has_driven;
}

static bool cg_aero_valid(const struct ztrk_config *cfg)
{
    if (!ztrk_finite_in(cfg->empty_cg_x_m, -20.0, 20.0)) return false;
    if (!ztrk_finite_in(cfg->empty_cg_z_m, 0.05, 10.0)) return false;
    if (!ztrk_finite_in(cfg->hopper_x_m, -20.0, 20.0)) return false;
    if (!ztrk_finite_in(cfg->hopper_z_m, 0.05, 10.0)) return false;
    if (!ztrk_finite_in(cfg->hitch_x_m, 0.0, 20.0)) return false;
    if (!ztrk_finite_in(cfg->hitch_z_m, 0.05, 10.0)) return false;
    if (!ztrk_finite_in(cfg->drag_area_m2, 0.01, 50.0)) return false;
    if (!ztrk_finite_in(cfg->air_density_kg_m3, 0.1, 5.0)) return false;
    return (unsigned)cfg->tire_compound < ZSG_COMPOUND_COUNT;
}

static bool drivetrain_gears_valid(const struct zd_config *d)
{
    if (d->count < 1 || d->count > ZD_GEARS) return false;
    if (!ztrk_finite_in(d->reverse, -1000.0, -0.001)) return false;
    for (size_t i = 0; i < d->count; ++i) {
        if (!ztrk_finite_in(d->forward[i], 0.001, 1000.0)) return false;
    }
    if (!ztrk_finite_in(d->efficiency, 0.001, 1.0) || d->efficiency >= 1.0) return false;
    return (unsigned)d->mode <= ZD_LSD;
}

static bool drivetrain_cfg_valid(const struct zd_config *d)
{
    if (!ztrk_finite_in(d->idle, 1.0, 1.0e6)) return false;
    if (!ztrk_finite_in(d->peak, 1.0, 1.0e6) || !(d->idle < d->peak)) return false;
    if (!ztrk_finite_in(d->redline, 1.0, 1.0e6) || !(d->peak < d->redline)) return false;
    if (!(d->redline > d->idle * 0.8 + 1.0)) return false;
    if (!ztrk_finite_in(d->torque, 0.001, 1.0e8)) return false;
    if (!ztrk_finite_in(d->capacity, 0.001, 1.0e8)) return false;
    if (!ztrk_finite_in(d->bias, 1.0, 1000.0)) return false;
    return drivetrain_gears_valid(d);
}

enum zcontract_err ztrk_validate_config(const struct ztrk_config *cfg)
{
    if (!cfg) return ZCONTRACT_INVALID_ARG;
    if (cfg->axle_count < ZTRK_MIN_AXLES || cfg->axle_count > ZTRK_MAX_AXLES)
        return ZCONTRACT_OUT_OF_RANGE;
    if (!mass_dims_valid(cfg) || !cg_aero_valid(cfg)) return ZCONTRACT_OUT_OF_RANGE;
    if (!drivetrain_cfg_valid(&cfg->drivetrain)) return ZCONTRACT_OUT_OF_RANGE;
    if (!ztrk_finite_in(cfg->tread_depth, 0.0, 1.0)) return ZCONTRACT_OUT_OF_RANGE;
    if (!ztrk_finite_in(cfg->tire_pressure_kpa, 100.0, 1500.0)) return ZCONTRACT_OUT_OF_RANGE;
    if (!ztrk_finite_in(cfg->engine_brake_max_nm, 0.0, 2.0e4)) return ZCONTRACT_OUT_OF_RANGE;
    if (!validate_axles(cfg)) return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

enum zcontract_err ztrk_compute_inertia(const struct ztrk_config *cfg,
                                        double hopper_mass_kg,
                                        struct ztrk_inertia *out)
{
    if (!cfg || !out) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = ztrk_validate_config(cfg);
    if (err != ZCONTRACT_OK) return err;
    if (!ztrk_finite_in(hopper_mass_kg, 0.0, cfg->hopper_capacity_kg))
        return ZCONTRACT_OUT_OF_RANGE;

    double m0 = cfg->empty_mass_kg;
    double mh = hopper_mass_kg;
    double mt = m0 + mh;
    double cg_x = (m0 * cfg->empty_cg_x_m + mh * cfg->hopper_x_m) / mt;
    double cg_z = (m0 * cfg->empty_cg_z_m + mh * cfg->hopper_z_m) / mt;

    /* Base box inertia + parallel axis theorem for hopper payload. */
    double l2 = cfg->length_m * cfg->length_m;
    double w2 = cfg->width_m * cfg->width_m;
    double h2 = cfg->height_m * cfg->height_m;
    double dx0 = cfg->empty_cg_x_m - cg_x;
    double dz0 = cfg->empty_cg_z_m - cg_z;
    double dxh = cfg->hopper_x_m - cg_x;
    double dzh = cfg->hopper_z_m - cg_z;

    struct ztrk_inertia res = {0};
    res.total_mass_kg = mt;
    res.cg_x_m = cg_x;
    res.cg_z_m = cg_z;
    res.ixx_kg_m2 = (m0 / 12.0) * (w2 + h2) + m0 * dz0 * dz0
                  + (mh / 12.0) * (2.2 * 2.2 + 1.2 * 1.2) + mh * dzh * dzh;
    res.iyy_kg_m2 = (m0 / 12.0) * (l2 + h2) + m0 * (dx0 * dx0 + dz0 * dz0)
                  + (mh / 12.0) * (3.6 * 3.6 + 1.2 * 1.2) + mh * (dxh * dxh + dzh * dzh);
    res.izz_kg_m2 = (m0 / 12.0) * (l2 + w2) + m0 * dx0 * dx0
                  + (mh / 12.0) * (3.6 * 3.6 + 2.2 * 2.2) + mh * dxh * dxh;
    *out = res;
    return ZCONTRACT_OK;
}

enum zcontract_err ztrk_init(const struct ztrk_config *cfg,
                             double hopper_mass_kg,
                             struct ztrk_state *state)
{
    if (!cfg || !state) return ZCONTRACT_INVALID_ARG;
    struct ztrk_inertia inert = {0};
    enum zcontract_err err = ztrk_compute_inertia(cfg, hopper_mass_kg, &inert);
    if (err != ZCONTRACT_OK) return err;

    struct ztrk_state next = {0};
    next.hopper_mass_kg = hopper_mass_kg;
    next.inertia = inert;
    next.drivetrain.rpm = cfg->drivetrain.idle;
    double load_sum = 0.0;
    for (uint32_t a = 0; a < cfg->axle_count; ++a) load_sum += cfg->axles[a].load_share;
    double weight = inert.total_mass_kg * cfg->gravity_m_s2;
    for (uint32_t a = 0; a < cfg->axle_count; ++a) {
        double per_wheel = 0.5 * weight * (cfg->axles[a].load_share / load_sum);
        for (uint32_t s = 0; s < ZTRK_WHEELS_PER_AXLE; ++s) {
            uint32_t idx = a * ZTRK_WHEELS_PER_AXLE + s;
            next.wheels[idx].normal_load_n = per_wheel;
            next.wheels[idx].tire_temp_c = 10.0;
            next.wheels[idx].mu_long = 0.85;
            next.wheels[idx].mu_lat = 0.85;
        }
    }
    *state = next;
    return ZCONTRACT_OK;
}

enum zcontract_err ztrk_set_hopper_mass(const struct ztrk_config *cfg,
                                        struct ztrk_state *state,
                                        double hopper_mass_kg)
{
    if (!cfg || !state) return ZCONTRACT_INVALID_ARG;
    struct ztrk_inertia inert = {0};
    enum zcontract_err err = ztrk_compute_inertia(cfg, hopper_mass_kg, &inert);
    if (err != ZCONTRACT_OK) return err;
    state->hopper_mass_kg = hopper_mass_kg;
    state->inertia = inert;
    return ZCONTRACT_OK;
}

const char *ztrk_wheel_name(uint32_t axle_count, uint32_t wheel_index)
{
    static const char *const k2[4] = { "Wheel_FL", "Wheel_FR", "Wheel_RL", "Wheel_RR" };
    static const char *const k3[6] = {
        "Wheel_FL", "Wheel_FR", "Wheel_ML", "Wheel_MR", "Wheel_RL", "Wheel_RR"
    };
    static const char *const k4[8] = {
        "Wheel_FL", "Wheel_FR", "Wheel_M1L", "Wheel_M1R",
        "Wheel_M2L", "Wheel_M2R", "Wheel_RL", "Wheel_RR"
    };
    if (axle_count == 2 && wheel_index < 4) return k2[wheel_index];
    if (axle_count == 3 && wheel_index < 6) return k3[wheel_index];
    if (axle_count == 4 && wheel_index < 8) return k4[wheel_index];
    return "Wheel_UNKNOWN";
}

uint64_t ztrk_digest(const struct ztrk_state *state)
{
    if (!state) return 0;
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    (void)zcontract_digest_update(&d, state, sizeof(*state));
    return zcontract_digest_finish(&d);
}
