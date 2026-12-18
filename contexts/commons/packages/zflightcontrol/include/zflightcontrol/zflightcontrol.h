/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFLIGHTCONTROL_H
#define ZFLIGHTCONTROL_H

#include "zaircraft/zaircraft.h"
#include "zcontract/zcontract.h"

enum zfc_mode { ZFC_MODE_DIRECT, ZFC_MODE_NORMAL_FBW };
enum zfc_category { ZFC_CIVIL, ZFC_AEROBATIC };
enum zfc_hold {
    ZFC_ALT_HOLD = 1u << 0,
    ZFC_HDG_HOLD = 1u << 1,
    ZFC_SPEED_HOLD = 1u << 2
};

struct zfc_config {
    enum zfc_category category;
    double alpha_max_rad, reference_q_pa;
    double wing_area_m2, span_m, chord_m;
    double roll_coefficient, pitch_coefficient, yaw_coefficient; /* full travel */
};

/* Positive angles and rates are right bank, nose up and nose right.
 * Heading is clockwise from north. Positive sideslip corresponds to
 * rightward air-relative velocity in body axes. */
struct zfc_sample {
    double airspeed_mps, density_kgm3, alpha_rad, beta_rad;
    double bank_rad, pitch_rad, heading_rad;
    double roll_rate_rad_s, pitch_rate_rad_s, yaw_rate_rad_s;
    double altitude_m, vertical_speed_mps, load_g;
};

struct zfc_command {
    enum zfc_mode mode;
    unsigned holds; /* bitwise combination of zfc_hold */
    double roll, pitch, yaw, trim; /* [-1, 1] */
    double flaps, spoilers, throttle; /* [0, 1] */
    double target_altitude_m, target_heading_rad, target_speed_mps;
};

/* Positive elevator and pitch trim command nose-up pitch. The zaircraft
 * elevator convention is trailing-edge-down positive. Use the aerodynamic
 * moments in zfc_output as the canonical control output. */
struct zfc_surfaces {
    double aileron, elevator, rudder, flaps, spoilers, pitch_trim; /* radians */
};

struct zfc_state {
    struct zfc_surfaces surfaces; /* zero-initialize for neutral surfaces */
};

struct zfc_guidance {
    double bank_target_rad, pitch_target_rad, vertical_speed_target_mps;
    double heading_error_rad, throttle;
};

struct zfc_output {
    struct zfc_surfaces surfaces;
    struct zfc_guidance guidance;
    double q_bar_pa, control_gain;
    double roll_nm, pitch_nm, yaw_nm;
    double flap_lift_n, flap_drag_n, spoiler_lift_n, spoiler_drag_n;
    bool alpha_prot_active, bank_prot_active, load_prot_active;
};

enum zcontract_err zfc_config_from_aircraft(const struct zair_params *aircraft,
                                           enum zfc_category category,
                                           struct zfc_config *out);

/* State and output must occupy separate caller-owned objects. Errors leave
 * both byte-for-byte intact. A zero time step leaves actuator positions fixed. */
enum zcontract_err zfc_step(const struct zfc_config *config, struct zfc_state *state,
                            const struct zfc_sample *sample, const struct zfc_command *command,
                            double dt_s, struct zfc_output *out);

#endif
