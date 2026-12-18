/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zlookat_internal.h"
#include <math.h>

static zlookat_limits limits(double yaw, double down, double up, double speed)
{
    return (zlookat_limits){
        .min = {-yaw * ZLOOKAT_DEG, -down * ZLOOKAT_DEG},
        .max = { yaw * ZLOOKAT_DEG,   up * ZLOOKAT_DEG},
        .speed_rad_s = speed * ZLOOKAT_DEG
    };
}

enum zcontract_err zlookat_defaults(zlookat_config *out)
{
    if (!out) return ZCONTRACT_INVALID_ARG;
    *out = (zlookat_config){
        .limits = {
            [ZLOOKAT_TORSO] = limits(30, 10, 10, 42),
            [ZLOOKAT_NECK] = limits(22.5, 12, 10.5, 68),
            [ZLOOKAT_HEAD] = limits(52.5, 28, 24.5, 150),
            [ZLOOKAT_EYE_LEFT] = limits(35, 25, 20, 400),
            [ZLOOKAT_EYE_RIGHT] = limits(35, 25, 20, 400)
        },
        .ipd_m = 0.064,
        .max_total_yaw = 140 * ZLOOKAT_DEG,
        .max_total_pitch = 65 * ZLOOKAT_DEG,
        .deadband_rad = 0.02 * ZLOOKAT_DEG,
        .hysteresis = 0.05,
        .seed = 1
    };
    return ZCONTRACT_OK;
}

static bool bounded(double v, double min, double max)
{
    return v >= min && v <= max;
}

static bool valid_limits(zlookat_limits l)
{
    const double right_angle = 90 * ZLOOKAT_DEG;
    return bounded(l.min.yaw, -right_angle, 0) && bounded(l.max.yaw, 0, right_angle) &&
           bounded(l.min.pitch, -right_angle, 0) && bounded(l.max.pitch, 0, right_angle) &&
           isfinite(l.speed_rad_s) && l.speed_rad_s > 0;
}

bool zlookat_config_valid(const zlookat_config *c)
{
    if (!zlookat_finite_vec(c->eye_center_m) || !isfinite(c->ipd_m) || c->ipd_m <= 0)
        return false;
    if (!(c->max_total_yaw > 0 && c->max_total_yaw < 180 * ZLOOKAT_DEG) ||
        !(c->max_total_pitch > 0 && c->max_total_pitch <= 90 * ZLOOKAT_DEG))
        return false;
    if (!bounded(c->deadband_rad, 0, 5 * ZLOOKAT_DEG) ||
        !bounded(c->jitter_rad, 0, ZLOOKAT_DEG) || !bounded(c->hysteresis, 0, 1))
        return false;
    for (size_t i = 0; i < ZLOOKAT_JOINT_COUNT; ++i)
        if (!valid_limits(c->limits[i])) return false;
    return true;
}

bool zlookat_state_valid(const zlookat_state *s)
{
    if (s->capacity == 0 || s->capacity > ZLOOKAT_MAX_TARGETS || s->count > s->capacity)
        return false;
    if (!zlookat_config_valid(&s->config)) return false;
    for (size_t i = 0; i < ZLOOKAT_JOINT_COUNT; ++i) {
        zlookat_angles a = s->angles[i];
        zlookat_limits l = s->config.limits[i];
        if (!bounded(a.yaw, l.min.yaw, l.max.yaw) ||
            !bounded(a.pitch, l.min.pitch, l.max.pitch)) return false;
    }
    return true;
}

enum zcontract_err zlookat_init(zlookat_state *s, const zlookat_config *config, size_t capacity)
{
    if (!s || !config) return ZCONTRACT_INVALID_ARG;
    if (capacity == 0 || capacity > ZLOOKAT_MAX_TARGETS) return ZCONTRACT_CAPACITY;
    if (!zlookat_config_valid(config)) return ZCONTRACT_INVALID_ARG;
    *s = (zlookat_state){
        .config = *config, .capacity = capacity,
        .rng = config->seed ? config->seed : UINT32_C(1)
    };
    return ZCONTRACT_OK;
}
