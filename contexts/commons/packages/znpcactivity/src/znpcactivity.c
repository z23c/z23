/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zna_internal.h"

#include <math.h>
#include <string.h>

const char *zna_err_str(enum zna_err error)
{
    static const char *const names[] = {
        "OK", "INVALID_ARG", "OUT_OF_RANGE", "OVERFLOW"
    };
    if (error < ZNA_OK || error > ZNA_OVERFLOW)
        return "UNKNOWN";
    return names[error];
}

const char *zna_activity_name(enum zna_activity_id activity_id)
{
    static const char *const names[ZNA_ACTIVITY_COUNT] = {
        "NONE", "EAT_MEAL", "SLEEP", "WORK", "SOCIALIZE", "SEEK_SHELTER",
        "FLEE", "STROLL", "PLAY", "RELAX", "EXPLORE"
    };
    if (activity_id < ZNA_ACTIVITY_NONE || activity_id >= ZNA_ACTIVITY_COUNT)
        return "INVALID";
    return names[activity_id];
}

bool zna_internal_overlap(const void *a, size_t a_size,
                          const void *b, size_t b_size)
{
    uintptr_t aa;
    uintptr_t bb;
    if (a == NULL || b == NULL || a_size == 0 || b_size == 0)
        return false;
    aa = (uintptr_t)a;
    bb = (uintptr_t)b;
    return aa < bb ? bb - aa < a_size : aa - bb < b_size;
}

double zna_internal_clamp01(double value)
{
    if (value <= 0.0)
        return 0.0;
    if (value >= 1.0)
        return 1.0;
    return value;
}

enum zna_err zna_internal_validate_drives(const struct zna_drives *drives)
{
    if (drives == NULL)
        return ZNA_INVALID_ARG;
    for (size_t i = 0; i < ZNA_DRIVE_COUNT; ++i) {
        double value = drives->values[i];
        double rate = drives->rates[i];
        if (!isfinite(value) || value < 0.0 || value > 1.0)
            return ZNA_OUT_OF_RANGE;
        if (!isfinite(rate) || rate < -1.0 || rate > 1.0)
            return ZNA_OUT_OF_RANGE;
    }
    return ZNA_OK;
}

enum zna_err zna_internal_validate_curve(const struct zna_curve *curve)
{
    if (curve == NULL)
        return ZNA_INVALID_ARG;
    if (curve->kind < ZNA_CURVE_LINEAR || curve->kind > ZNA_CURVE_INVERSE)
        return ZNA_OUT_OF_RANGE;
    if (!isfinite(curve->slope) || curve->slope < 0.0)
        return ZNA_OUT_OF_RANGE;
    if (!isfinite(curve->exponent) || curve->exponent <= 0.0)
        return ZNA_OUT_OF_RANGE;
    if (!isfinite(curve->shift))
        return ZNA_OUT_OF_RANGE;
    return ZNA_OK;
}

static double logistic(double value)
{
    if (value >= 0.0)
        return 1.0 / (1.0 + exp(-value));
    {
        double e = exp(value);
        return e / (1.0 + e);
    }
}

double zna_internal_curve_value(const struct zna_curve *curve, double input)
{
    double t = input - curve->shift;
    double scaled;
    double powered;
    if (curve->kind == ZNA_CURVE_LOGISTIC) {
        if (curve->slope == 0.0)
            return 0.5;
        return logistic(curve->slope * t);
    }
    if (curve->slope == 0.0)
        return 0.0;
    if (curve->kind == ZNA_CURVE_LINEAR)
        return curve->slope * t;
    if (t <= 0.0)
        return 0.0;
    powered = pow(t, curve->exponent);
    scaled = curve->slope * powered;
    if (curve->kind == ZNA_CURVE_QUADRATIC)
        return scaled;
    if (curve->kind == ZNA_CURVE_EXPONENTIAL)
        return expm1(scaled);
    return 1.0 - 1.0 / (1.0 + scaled);
}

enum zna_err zna_curve_evaluate(const struct zna_curve *curve, double input,
                                double *out_value)
{
    enum zna_err error;
    double value;
    if (out_value == NULL)
        return ZNA_INVALID_ARG;
    if (zna_internal_overlap(curve, sizeof(*curve), out_value, sizeof(*out_value)))
        return ZNA_INVALID_ARG;
    error = zna_internal_validate_curve(curve);
    if (error != ZNA_OK)
        return error;
    if (!isfinite(input) || input < 0.0 || input > 1.0)
        return ZNA_OUT_OF_RANGE;
    value = zna_internal_curve_value(curve, input);
    if (isnan(value))
        return ZNA_OUT_OF_RANGE;
    *out_value = zna_internal_clamp01(value);
    return ZNA_OK;
}

enum zna_err zna_step_drives(struct zna_drives *drives,
                             const struct zna_drive_effect *active_effect,
                             double dt)
{
    struct zna_drives next;
    enum zna_err error = zna_internal_validate_drives(drives);
    if (error != ZNA_OK)
        return error;
    if (active_effect == NULL)
        return ZNA_INVALID_ARG;
    if (zna_internal_overlap(drives, sizeof(*drives),
                             active_effect, sizeof(*active_effect)))
        return ZNA_INVALID_ARG;
    if (!isfinite(dt) || dt < 0.0)
        return ZNA_OUT_OF_RANGE;
    for (size_t i = 0; i < ZNA_DRIVE_COUNT; ++i) {
        if (!isfinite(active_effect->rates[i]) ||
            active_effect->rates[i] < -1.0 || active_effect->rates[i] > 1.0)
            return ZNA_OUT_OF_RANGE;
    }
    next = *drives;
    for (size_t i = 0; i < ZNA_DRIVE_COUNT; ++i) {
        double delta = (drives->rates[i] + active_effect->rates[i]) * dt;
        if (!isfinite(delta) || !isfinite(next.values[i] + delta))
            return ZNA_OVERFLOW;
        next.values[i] = zna_internal_clamp01(next.values[i] + delta);
    }
    *drives = next;
    return ZNA_OK;
}
