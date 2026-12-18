/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBOATCONTROL_H
#define ZBOATCONTROL_H

#include "zcontract/zcontract.h"

typedef enum {
    ZBC_SINGLE_SCREW, ZBC_TWIN_SCREW, ZBC_AZIMUTH_POD
} zbc_prop_type;

typedef struct {
    zbc_prop_type prop_type;
    double density, diameter, max_prop_rps;
    double max_rudder_deg, rudder_rate_rad_s;
    double rudder_area, rudder_aft, rudder_depth;
    double prop_aft, prop_depth, prop_half_spacing;
    double bow_max_force, bow_forward, bow_depth;
    double heading_kp, heading_kd, speed_kp, speed_ki;
} zbc_config;

typedef struct {
    /* Positive helm and headings turn to starboard. Positive v_flow is ahead. */
    double dt, v_flow, heading, yaw_rate;
    struct zcontract_quatd body_to_world;
    double helm, throttle, port_throttle, starboard_throttle, bow;
    /* The second immersion applies to the starboard screw in twin mode. */
    double submersion, starboard_submersion;
    bool heading_hold, speed_hold;
    /* Shaft depths in metres below the local water surface, floored at zero.
     * The second depth applies to the starboard screw in twin mode. */
    double shaft_submergence, starboard_shaft_submergence;
    double target_heading, target_speed;
} zbc_input;

/* Initialize to zero. Retain across steps for the same hull. */
typedef struct {
    double rudder_rad, speed_integral;
} zbc_state;

typedef struct {
    struct zcontract_vec3d force, torque;
} zbc_wrench;

typedef struct {
    double advance_ratio, thrust, shaft_torque;
} zbc_prop_result;

typedef struct {
    zbc_wrench body, world;
    zbc_prop_result prop[2];
    double heading_error, v_wash;
} zbc_output;

/* SI except max_rudder_deg. Body +X starboard, +Y up, -Z forward.
 * Wrenches are about the body's centre of mass. Angles and yaw rate use
 * compass sign, so starboard angular acceleration comes from negative Y torque.
 * All arguments must point to distinct objects. Errors preserve state and out. */
enum zcontract_err zbc_step(const zbc_config *config, const zbc_input *input,
                           zbc_state *state, zbc_output *out);

#endif
