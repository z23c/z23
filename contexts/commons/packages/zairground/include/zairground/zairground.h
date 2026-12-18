/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAIRGROUND_H
#define ZAIRGROUND_H

#include "zaircraft/zaircraft.h"
#include "zchassis/zchassis.h"
#include "zpropeller/zpropeller.h"
#include "zrotorcraft/zrotorcraft.h"

#define ZAIRGROUND_STRUTS 3

enum zairground_layout { ZAG_TRICYCLE, ZAG_TAILDRAGGER, ZAG_SKIDS };
enum zairground_phase {
    ZAG_PARKED, ZAG_TAXI, ZAG_TAKEOFF_ROLL, ZAG_ROTATION,
    ZAG_AIRBORNE, ZAG_APPROACH_FLARE, ZAG_TOUCHDOWN, ZAG_ROLLOUT_STOP
};

/* SI units. ENU world, forward/left/up body, scalar-first body-to-world
 * quaternion. Gear points are unloaded contact patches relative to CG,
 * ordered auxiliary (nose or tail), left main, right main. */
struct zairground_strut {
    struct zair_vec3 point_m;
    double spring_n_m, compression_ns_m, rebound_ns_m;
    double travel_m, bump_n_m, radius_m, brake_nm;
};

struct zairground_config {
    enum zairground_layout layout;
    struct zair_params aircraft;
    struct zairground_strut gear[ZAIRGROUND_STRUTS];
    zp_rotor propeller;
    double propeller_rpm, propeller_collective_rad;
    zrot_model rotor;
    double steer_rad, steer_fade_mps, rotation_mps, flare_height_m;
};

struct zairground_controls {
    struct zair_controls flight;
    zrot_control rotor;
    double steer, left_brake, right_brake;
    bool parking_brake, flare;
};

struct zairground_runway {
    double elevation_m;
    enum zchassis_surface surface;
    struct zair_vec3 wind_mps; /* World air mass velocity, including vertical wind. */
};

struct zairground_contact {
    bool wow;
    double compression_m, normal_n, brake_torque_nm;
    double touchdown_sink_mps, peak_normal_n; /* Most recent contact event. */
};

struct zairground_state {
    struct zair_state aircraft;
    enum zairground_phase phase;
    unsigned wow_count;
    struct zairground_contact gear[ZAIRGROUND_STRUTS];
    double airspeed_mps, lift_n, free_air_lift_n, induced_drag_n;
    double thrust_n, shaft_torque_nm, advance_ratio, steer_rad;
    double rotor_ground_factor;
};

/* Game-scale reference configurations. An invalid layout returns zero config. */
struct zairground_config zairground_reference(enum zairground_layout layout);

/* Initialize at a statically loaded runway pose, heading east, fuel zero. */
bool zairground_park(const struct zairground_config *config,
                     const struct zairground_runway *runway, struct zairground_state *state);

/* Caller-owned state and propeller scratch. State can also be seeded in flight
 * with a unit orientation, ZAG_AIRBORNE and zero contact telemetry.
 * Use disjoint arguments. Scratch is optional for skids and may change on
 * failure. The state is transactional. Step duration is in (0, 1/30] s. */
bool zairground_step(const struct zairground_config *config,
                     const struct zairground_controls *controls,
                     const struct zairground_runway *runway, double dt_s,
                     zp_station *scratch, size_t capacity, struct zairground_state *state);

#endif
