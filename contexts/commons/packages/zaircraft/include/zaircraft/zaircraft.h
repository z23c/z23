/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZAIRCRAFT_H
#define ZAIRCRAFT_H

#include <stdint.h>

/* SI units. World and body frames are both right-handed with +Z up.
 * World: +X east, +Y north, +Z up. Body: +X nose, +Y left wing, +Z up.
 * Altitude is pos_m.z. See README.md for signs, trim and limitations. */

struct zair_vec3 {
    double x, y, z;
};

struct zair_quat {
    double w, x, y, z;
};

struct zair_params {
    double dry_mass_kg;
    double ixx_kgm2, iyy_kgm2, izz_kgm2;
    double wing_area_m2;
    double wing_span_m;
    double mean_chord_m;
    double cl0, cl_alpha, cl_max, alpha_stall_rad;
    double cd0, induced_k;
    double cm0, cm_alpha, cm_q, cm_de;
    double cl_da, cl_p, cn_dr, cn_r, cn_beta;
    double max_thrust_n;
    double sfc_kg_per_n_s;
};

struct zair_controls {
    double elevator; /* -1..1, trailing-edge down positive */
    double aileron;  /* -1..1, right-wing-down positive when cl_da > 0 */
    double rudder;   /* -1..1 */
    double throttle; /* 0..1 */
};

struct zair_state {
    struct zair_vec3 pos_m;       /* world, meters; z is altitude */
    struct zair_vec3 vel_mps;     /* world, m/s */
    struct zair_quat ori;         /* body -> world */
    struct zair_vec3 omega_rad_s; /* body rad/s: +p right wing down, +q nose down, +r nose left */
    double fuel_kg;
    double sim_time_s;
};

struct zair_aero_out {
    double density_kgm3;
    double airspeed_mps;
    double alpha_rad;
    double beta_rad;
    double cl;
    double cd;
    double lift_n;
    double drag_n;
    double thrust_n;
    bool stalled;
};

bool zair_isa_density(double altitude_m, double *out_density_kgm3, double *out_temp_k);

bool zair_default_trainer(struct zair_params *out_params);

bool zair_solve_level_trim(const struct zair_params *p, double altitude_m, double fuel_kg,
                           double target_airspeed_mps, double *out_alpha_rad,
                           double *out_elevator, double *out_throttle);

bool zair_eval_aero(const struct zair_params *p, const struct zair_state *st,
                    const struct zair_controls *ctrl, struct zair_vec3 wind_mps,
                    double ground_elev_m, struct zair_aero_out *out_aero);

bool zair_step_rk4(const struct zair_params *p, struct zair_state *st,
                   const struct zair_controls *ctrl, struct zair_vec3 wind_mps,
                   double ground_elev_m, double dt_s);

/* One main disk or two counter-rotating disks. Solidity per disk. */
struct zair_rotor {
    int disks;
    double radius_m, tip_mps, solidity, lift_slope;
};

struct zair_pitch {
    double nacelle_tilt_rad; /* 0 vertical to pi/2 forward */
    double collective_rad;   /* 0..0.8 */
    double roll, pitch, yaw; /* normalized -1..1, positive body moments */
    double tail_trim;        /* 0..1 fraction of single shaft torque cancelled */
};

struct zair_rotor_load {
    struct zair_vec3 force_n, moment_nm;
    double thrust_n, induced_mps, power_w, collective_rad;
};

/* Hub height above surface, air-relative velocity in body axes. */
bool zair_rotor_eval(const struct zair_rotor *r, const struct zair_pitch *c,
                     double rho, double height_m, struct zair_vec3 air_mps,
                     struct zair_rotor_load *out);

struct zair_hold {
    double altitude_m, cruise_mps, nacelle_tilt_rad;
    double roll_rad, pitch_rad; /* bank and nose-up trim offsets */
};

/* External shaft power. Loads sampled at step start. dt in (0,0.05] s. */
bool zair_vtol_step(const struct zair_params *p, const struct zair_rotor *r,
                    struct zair_state *s, const struct zair_hold *target,
                    struct zair_vec3 wind, double ground_m, double dt,
                    struct zair_rotor_load *out);

struct zair_mach {
    double sound_mps, mach, slope_factor, wave_cd;
};

/* Supply the original coefficients on each call. Use the resulting copy
 * with zair_eval_aero or zair_step_rk4 for the current time step. */
bool zair_mach_params(const struct zair_params *base, double altitude_m, double speed_mps,
                      double divergence_mach, struct zair_params *out);

bool zair_mach_eval(double altitude_m, double speed_mps, double divergence_mach,
                    struct zair_mach *out);

struct zair_wind {
    struct zair_vec3 mean_mps, shear_per_s, sigma_mps, length_m;
    double downdraft_mps, center_m, width_m;
};

/* Zero initial filter state, any seed. Axes aligned with world XYZ. */
struct zair_gust {
    uint64_t seed;
    struct zair_vec3 first;
    double lateral, vertical;
};

bool zair_wind_step(const struct zair_wind *w, struct zair_gust *state,
                    double height_m, double advection_mps, double dt,
                    struct zair_vec3 *out);
#endif
