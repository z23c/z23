/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWINDSHIELD_H
#define ZWINDSHIELD_H

/* Caller-owned 2D windshield snow, frost, slush, articulated dual wipers
 * (Wiper_L, Wiper_R), bottom-vent defroster heat diffusion, driver visibility
 * scalar [0..1], and RGBA8 GPU shader overlay mask. Pure ISO C23, zero heap
 * allocation. Failed calls leave state and outputs unchanged.
 */

#include "zcontract/zcontract.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    ZWND_WIPER_COUNT = 2,
    ZWND_MIN_DIM = 4,
    ZWND_MAX_DIM = 256
};

typedef enum {
    ZWND_WIPER_L = 0,
    ZWND_WIPER_R = 1
} zwnd_wiper_id;

typedef enum {
    ZWND_WIPER_OFF = 0,
    ZWND_WIPER_INTERMITTENT = 1,
    ZWND_WIPER_LOW = 2,
    ZWND_WIPER_HIGH = 3
} zwnd_wiper_mode;

typedef struct {
    float snow;
    float slush;
    float frost;
    float temp_c;
    float temp_scratch;
} zwnd_cell;

typedef struct {
    double pivot_u;
    double pivot_v;
    double arm_len_m;
    double blade_r0_m;
    double blade_r1_m;
    double park_angle_rad;
    double sweep_min_rad;
    double sweep_max_rad;
} zwnd_wiper_spec;

typedef struct {
    double angle_rad;
    double prev_angle_rad;
    double angular_vel_rps;
    double pivot_u;
    double pivot_v;
    double tip_u;
    double tip_v;
    int direction;
    bool parked;
} zwnd_wiper_pose;

typedef struct {
    double width_m;
    double height_m;
    double driver_u0;
    double driver_u1;
    double driver_v0;
    double driver_v1;
    double defrost_duct_u0;
    double defrost_duct_u1;
    double defrost_max_temp_c;
    double heat_diffusion;
    double heat_updraft;
    zwnd_wiper_spec wipers[ZWND_WIPER_COUNT];
} zwnd_config;

typedef struct {
    double snowfall_rate;
    double ambient_temp_c;
    double humidity;
    double vehicle_speed_mps;
    double crosswind_mps;
    double defrost_level;
    double cabin_temp_c;
    zwnd_wiper_mode wiper_mode;
    bool mist_trigger;
} zwnd_input;

typedef struct {
    double driver_visibility;
    double mean_visibility;
    double mean_snow;
    double mean_frost;
    double mean_slush;
    double mean_temp_c;
} zwnd_metrics;

typedef struct {
    uint32_t magic;
    uint32_t width;
    uint32_t height;
    uint64_t step_count;
    zwnd_cell *cells;
    zwnd_config cfg;
    zwnd_wiper_pose wipers[ZWND_WIPER_COUNT];
    double intermittent_timer_s;
    bool mist_active;
    zwnd_metrics metrics;
} zwnd_state;

enum zcontract_err zwnd_default_config(zwnd_config *out);
enum zcontract_err zwnd_init(zwnd_state *ws, zwnd_cell *cells,
                             uint32_t width, uint32_t height,
                             size_t cell_count, const zwnd_config *cfg);
enum zcontract_err zwnd_reset_glass(zwnd_state *ws, float snow, float frost,
                                    float slush, float temp_c);
enum zcontract_err zwnd_step(zwnd_state *ws, const zwnd_input *in, double dt_s);
enum zcontract_err zwnd_get_metrics(const zwnd_state *ws, zwnd_metrics *out);
enum zcontract_err zwnd_get_wiper_pose(const zwnd_state *ws, zwnd_wiper_id id,
                                       zwnd_wiper_pose *out);
const char *zwnd_wiper_name(zwnd_wiper_id id);
enum zcontract_err zwnd_export_rgba(const zwnd_state *ws, uint8_t *rgba_out,
                                    size_t byte_capacity);
enum zcontract_err zwnd_digest(const zwnd_state *ws, uint64_t *out);

#endif
