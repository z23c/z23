/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsg_internal.h"

#include <math.h>
#include <string.h>

zsg_trs zsg_trs_identity(void)
{
    zsg_trs result = {
        .translation = {{0.0, 0.0, 0.0}},
        .rotation = {{0.0, 0.0, 0.0, 1.0}},
        .scale = {{1.0, 1.0, 1.0}}
    };
    return result;
}

zsg_aabb zsg_aabb_empty(void)
{
    zsg_aabb result = {{0.0, 0.0, 0.0}, {0.0, 0.0, 0.0}, false};
    return result;
}

zsg_mat4 zsg__mat_identity(void)
{
    zsg_mat4 result = {{
        1.0, 0.0, 0.0, 0.0,
        0.0, 1.0, 0.0, 0.0,
        0.0, 0.0, 1.0, 0.0,
        0.0, 0.0, 0.0, 1.0
    }};
    return result;
}

static bool zsg__quat_normalize(zsg_quat *rotation)
{
    double largest = 0.0;
    double scaled[4];
    double norm = 0.0;
    for (size_t i = 0; i < 4; i++) {
        if (!isfinite(rotation->v[i])) return false;
        double magnitude = fabs(rotation->v[i]);
        if (magnitude > largest) largest = magnitude;
    }
    if (!(largest > 0.0)) return false;
    for (size_t i = 0; i < 4; i++) {
        scaled[i] = rotation->v[i] / largest;
        norm += scaled[i] * scaled[i];
    }
    double inverse = 1.0 / sqrt(norm);
    for (size_t i = 0; i < 4; i++) {
        rotation->v[i] = scaled[i] * inverse;
        if (!isfinite(rotation->v[i])) return false;
    }
    return true;
}

bool zsg__trs_normalize(zsg_trs *trs)
{
    for (size_t i = 0; i < 3; i++) {
        if (!isfinite(trs->translation.v[i])) return false;
        if (!isfinite(trs->scale.v[i]) || trs->scale.v[i] <= 0.0) return false;
    }
    return zsg__quat_normalize(&trs->rotation);
}

bool zsg__trs_equal(const zsg_trs *a, const zsg_trs *b)
{
    for (size_t i = 0; i < 3; i++) {
        if (a->translation.v[i] != b->translation.v[i]) return false;
        if (a->scale.v[i] != b->scale.v[i]) return false;
    }
    for (size_t i = 0; i < 4; i++) {
        if (a->rotation.v[i] != b->rotation.v[i]) return false;
    }
    return true;
}

bool zsg__mat_finite(const zsg_mat4 *matrix)
{
    for (size_t i = 0; i < 16; i++) {
        if (!isfinite(matrix->m[i])) return false;
    }
    return true;
}

bool zsg__mat_from_trs(const zsg_trs *trs, zsg_mat4 *out)
{
    const double *q = trs->rotation.v;
    double x = q[0], y = q[1], z = q[2], w = q[3];
    zsg_mat4 result = {{
        1.0 - 2.0 * (y * y + z * z), 2.0 * (x * y - z * w),
        2.0 * (x * z + y * w), trs->translation.v[0],
        2.0 * (x * y + z * w), 1.0 - 2.0 * (x * x + z * z),
        2.0 * (y * z - x * w), trs->translation.v[1],
        2.0 * (x * z - y * w), 2.0 * (y * z + x * w),
        1.0 - 2.0 * (x * x + y * y), trs->translation.v[2],
        0.0, 0.0, 0.0, 1.0
    }};
    for (size_t column = 0; column < 3; column++) {
        for (size_t row = 0; row < 3; row++) {
            result.m[row * 4 + column] *= trs->scale.v[column];
        }
    }
    if (!zsg__mat_finite(&result)) return false;
    *out = result;
    return true;
}

bool zsg__mat_multiply(const zsg_mat4 *a, const zsg_mat4 *b, zsg_mat4 *out)
{
    zsg_mat4 result;
    for (size_t row = 0; row < 4; row++) {
        for (size_t column = 0; column < 4; column++) {
            double value = 0.0;
            for (size_t k = 0; k < 4; k++) {
                value += a->m[row * 4 + k] * b->m[k * 4 + column];
            }
            result.m[row * 4 + column] = value;
        }
    }
    if (!zsg__mat_finite(&result)) return false;
    *out = result;
    return true;
}

bool zsg__aabb_transform(const zsg_aabb *bounds, const zsg_mat4 *matrix,
                         zsg_aabb *out)
{
    zsg_aabb result = zsg_aabb_empty();
    if (!bounds->valid) {
        *out = result;
        return true;
    }
    for (size_t row = 0; row < 3; row++) {
        double low = INFINITY;
        double high = -INFINITY;
        for (unsigned corner = 0; corner < 8; corner++) {
            double point[3];
            for (size_t axis = 0; axis < 3; axis++) {
                point[axis] = (corner & (1u << axis)) ? bounds->max[axis]
                                                      : bounds->min[axis];
            }
            double value = matrix->m[row * 4 + 3];
            for (size_t axis = 0; axis < 3; axis++) {
                value += matrix->m[row * 4 + axis] * point[axis];
            }
            if (!isfinite(value)) return false;
            if (value < low) low = value;
            if (value > high) high = value;
        }
        result.min[row] = low;
        result.max[row] = high;
    }
    result.valid = true;
    *out = result;
    return true;
}

void zsg__aabb_union(zsg_aabb *target, const zsg_aabb *other)
{
    if (!other->valid) return;
    if (!target->valid) {
        *target = *other;
        return;
    }
    for (size_t axis = 0; axis < 3; axis++) {
        if (other->min[axis] < target->min[axis]) {
            target->min[axis] = other->min[axis];
        }
        if (other->max[axis] > target->max[axis]) {
            target->max[axis] = other->max[axis];
        }
    }
}
