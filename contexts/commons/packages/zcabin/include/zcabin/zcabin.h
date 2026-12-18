/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCABIN_H
#define ZCABIN_H

/* Caller-owned municipal snowplow cab interior, instrumentation, seat/camera
 * pose interpolation, and wing mirror camera frusta. Pure ISO C23, zero heap
 * allocation. Coordinates follow zcontract: right-handed, +Y up, -Z forward,
 * metres and radians. Failed calls leave state and outputs unchanged.
 */

#include "zcontract/zcontract.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    ZCAB_MIRROR_COUNT = 2,
    ZCAB_FRUSTUM_PLANES = 6,
    ZCAB_NODE_COUNT = 3
};

typedef enum {
    ZCAB_SW_HEADLIGHTS = 1u << 0,
    ZCAB_SW_HIGH_BEAM = 1u << 1,
    ZCAB_SW_AMBER_BEACON = 1u << 2,
    ZCAB_SW_WIPERS = 1u << 3,
    ZCAB_SW_DEFROST = 1u << 4,
    ZCAB_SW_PLOW_LIGHTS = 1u << 5,
    ZCAB_SW_SPREADER = 1u << 6
} zcab_switch_bit;

typedef enum {
    ZCAB_LAMP_LOW_HYDRAULIC = 1u << 0,
    ZCAB_LAMP_LOW_SALT = 1u << 1,
    ZCAB_LAMP_ENGINE_REDLINE = 1u << 2,
    ZCAB_LAMP_HIGH_BEAM_IND = 1u << 3,
    ZCAB_LAMP_BEACON_FLASH = 1u << 4,
    ZCAB_LAMP_BLADE_FLOAT = 1u << 5,
    ZCAB_LAMP_BLADE_DOWN = 1u << 6
} zcab_lamp_bit;

typedef enum {
    ZCAB_WIPER_OFF = 0,
    ZCAB_WIPER_INTERMITTENT = 1,
    ZCAB_WIPER_LOW = 2,
    ZCAB_WIPER_HIGH = 3
} zcab_wiper_mode;

typedef enum {
    ZCAB_NODE_STEERING_WHEEL = 0,
    ZCAB_NODE_DRIVER_SEAT = 1,
    ZCAB_NODE_CAMERA_CABIN = 2
} zcab_node_id;

typedef enum {
    ZCAB_MIRROR_LEFT = 0,
    ZCAB_MIRROR_RIGHT = 1
} zcab_mirror_id;

typedef struct {
    double a;
    double b;
    double c;
    double d;
} zcab_plane;

typedef struct {
    struct zcontract_vec3d pos;
    struct zcontract_quatd rot;
} zcab_pose;

typedef struct {
    struct zcontract_vec3d mount_pos;
    double base_yaw_rad;
    double base_pitch_rad;
    double adjust_yaw_rad;
    double adjust_pitch_rad;
    double fov_x_rad;
    double fov_y_rad;
    double near_m;
    double far_m;
} zcab_mirror_config;

typedef struct {
    struct zcontract_vec3d origin;
    struct zcontract_vec3d forward;
    struct zcontract_vec3d right;
    struct zcontract_vec3d up;
    zcab_plane planes[ZCAB_FRUSTUM_PLANES];
    double fov_x_rad;
    double fov_y_rad;
    double near_m;
    double far_m;
} zcab_mirror_frustum;

typedef struct {
    double steer_max_wheel_rad;
    double speed_max_mps;
    double tach_max_rpm;
    double tach_redline_rpm;
    double hydraulic_max_psi;
    double hydraulic_low_psi;
    double blade_max_height_m;
    double blade_max_angle_rad;
    double hopper_capacity_kg;
    double cab_heave_hz;
    double cab_heave_zeta;
    double seat_heave_hz;
    double seat_heave_zeta;
    struct zcontract_vec3d seat_base_pos;
    struct zcontract_vec3d eye_offset_from_seat;
    struct zcontract_vec3d wheel_hub_pos;
    double wheel_column_pitch_rad;
    zcab_mirror_config mirrors[ZCAB_MIRROR_COUNT];
} zcab_config;

typedef struct {
    double steer_norm;
    double speed_mps;
    double engine_rpm;
    double hydraulic_demand;
    double blade_height_m;
    double blade_angle_rad;
    int blade_float;
    double salt_kg;
    double road_bump_m;
    double accel_long_mps2;
    double accel_lat_mps2;
    double plow_impact;
    double head_yaw_rad;
    double head_pitch_rad;
} zcab_input;

typedef struct {
    double steering_wheel_rad;
    double speed_mps;
    double speed_mph;
    double speed_needle;
    double tach_rpm;
    double tach_needle;
    double hydraulic_psi;
    double hydraulic_needle;
    double blade_height_m;
    double blade_height_needle;
    double blade_angle_rad;
    double blade_angle_needle;
    double salt_frac;
    double salt_kg;
    double beacon_phase;
    double beacon_intensity;
    uint32_t switches;
    uint32_t lamps;
    zcab_wiper_mode wiper_mode;
    double defrost_level;
} zcab_gauges;

typedef struct {
    double cab_heave_m;
    double cab_heave_vel;
    double cab_pitch_rad;
    double cab_pitch_vel;
    double cab_roll_rad;
    double cab_roll_vel;
    double seat_heave_m;
    double seat_heave_vel;
    double head_yaw_rad;
    double head_pitch_rad;
    double wheel_angle_rad;
} zcab_kinematics;

typedef struct {
    uint32_t magic;
    uint64_t step_count;
    zcab_config cfg;
    zcab_gauges gauges;
    zcab_kinematics prev_kin;
    zcab_kinematics curr_kin;
} zcab_state;

enum zcontract_err zcab_default_config(zcab_config *out);
enum zcontract_err zcab_init(zcab_state *cab, const zcab_config *cfg);
enum zcontract_err zcab_set_switch(zcab_state *cab, uint32_t switch_bit, bool on);
enum zcontract_err zcab_toggle_switch(zcab_state *cab, uint32_t switch_bit);
enum zcontract_err zcab_set_wiper_mode(zcab_state *cab, zcab_wiper_mode mode);
enum zcontract_err zcab_set_defrost_level(zcab_state *cab, double level);
enum zcontract_err zcab_set_mirror_adjust(zcab_state *cab, zcab_mirror_id side,
                                          double yaw_rad, double pitch_rad);
enum zcontract_err zcab_step(zcab_state *cab, const zcab_input *in, double dt_s);
enum zcontract_err zcab_read_gauges(const zcab_state *cab, zcab_gauges *out);
enum zcontract_err zcab_sample_node_pose(const zcab_state *cab, zcab_node_id node,
                                         double alpha, zcab_pose *out);
const char *zcab_node_name(zcab_node_id node);
enum zcontract_err zcab_compute_mirror_frustum(const zcab_state *cab,
                                               zcab_mirror_id side,
                                               double alpha,
                                               zcab_mirror_frustum *out);
bool zcab_frustum_contains_point(const zcab_mirror_frustum *frustum,
                                 struct zcontract_vec3d pt);
enum zcontract_err zcab_digest(const zcab_state *cab, uint64_t *out);

#endif
