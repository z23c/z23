/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

double zg_length(zgizmo_vec3 v)
{
    return hypot(hypot(v.x, v.y), v.z);
}

bool zg_unit(zgizmo_vec3 v, zgizmo_vec3 *out)
{
    double length = zg_length(v);
    if (!(length > 0) || !isfinite(length))
        return false;
    *out = (zgizmo_vec3){v.x / length, v.y / length, v.z / length};
    return true;
}

zgizmo_vec3 zg_qrotate(const double q[4], zgizmo_vec3 v)
{
    zgizmo_vec3 axis = zg_vec(q);
    zgizmo_vec3 t = zg_mul(zg_cross(axis, v), 2);
    return zg_add(v, zg_add(zg_mul(t, q[3]), zg_cross(axis, t)));
}

void zg_qproduct(const double a[4], const double b[4], double out[4])
{
    zgizmo_vec3 av = zg_vec(a), bv = zg_vec(b);
    zgizmo_vec3 xyz = zg_add(zg_cross(av, bv),
                           zg_add(zg_mul(av, b[3]), zg_mul(bv, a[3])));
    double w = a[3] * b[3] - zg_dot(av, bv);
    double norm = hypot(zg_length(xyz), w);
    zg_store(out, zg_mul(xyz, 1 / norm));
    out[3] = w / norm;
}

static bool matrix_rows(const double m[16], double a[4][8], double weights[4])
{
    for (unsigned i = 0; i < 4; ++i) {
        weights[i] = 0;
        for (unsigned j = 0; j < 4; ++j) {
            double value = m[4 * i + j];
            if (!isfinite(value))
                return false;
            a[i][j] = value;
            a[i][4 + j] = i == j;
            weights[i] = fmax(weights[i], fabs(value));
        }
        if (weights[i] == 0)
            return false;
    }
    return true;
}

static bool reduce_column(double a[4][8], double weights[4], unsigned i)
{
    unsigned pivot = i;
    for (unsigned j = i + 1; j < 4; ++j) {
        if (fabs(a[j][i]) / weights[j] > fabs(a[pivot][i]) / weights[pivot])
            pivot = j;
    }
    double divisor = a[pivot][i];
    if (!isfinite(divisor) || fabs(divisor) / weights[pivot] <= 1e-14)
        return false;
    weights[pivot] = weights[i];
    for (unsigned j = 0; j < 8; ++j) {
        double value = a[pivot][j];
        a[pivot][j] = a[i][j];
        a[i][j] = value / divisor;
    }
    for (unsigned j = 0; j < 4; ++j) {
        if (j == i)
            continue;
        double factor = a[j][i];
        for (unsigned k = 0; k < 8; ++k)
            a[j][k] -= factor * a[i][k];
    }
    return true;
}

static zgizmo_vec3 projection_eye(const double inv[16])
{
    return (zgizmo_vec3){inv[2] / inv[14], inv[6] / inv[14], inv[10] / inv[14]};
}

static bool perspective_valid(const zgizmo_camera *camera, const double inv[16])
{
    /* The clip cube must remain entirely on one side of homogeneous w = 0. */
    double extent = fabs(inv[12]) + fabs(inv[13]) + fabs(inv[14]);
    if (inv[14] == 0 || fabs(inv[15]) <= extent)
        return false;
    zgizmo_vec3 eye = projection_eye(inv);
    double tolerance = 1e-6 * fmax(1, zg_length(camera->eye));
    zgizmo_ray center;
    return zg_finite(eye) && zg_length(zg_sub(eye, camera->eye)) <= tolerance &&
           zg_ray(inv, (zgizmo_cursor){0}, &center);
}

bool zg_inverse(const zgizmo_camera *camera, double inv[16])
{
    if (!camera || !zg_finite(camera->eye) ||
        !(camera->vertical_fov > 0 && camera->vertical_fov < ZG_PI))
        return false;
    double a[4][8], weights[4];
    if (!matrix_rows(camera->view_projection, a, weights))
        return false;
    for (unsigned i = 0; i < 4; ++i) {
        if (!reduce_column(a, weights, i))
            return false;
    }
    for (unsigned i = 0; i < 16; ++i) {
        inv[i] = a[i / 4][4 + i % 4];
        if (!isfinite(inv[i]))
            return false;
    }
    return perspective_valid(camera, inv);
}

bool zg_unproject(const double inv[16], zgizmo_cursor c, double z, zgizmo_vec3 *out)
{
    double p[4];
    for (unsigned i = 0; i < 4; ++i)
        p[i] = inv[4 * i] * c.x + inv[4 * i + 1] * c.y + inv[4 * i + 2] * z + inv[4 * i + 3];
    if (!isfinite(p[3]) || p[3] == 0 || (p[3] < 0) != (inv[15] < 0))
        return false;
    *out = (zgizmo_vec3){p[0] / p[3], p[1] / p[3], p[2] / p[3]};
    return zg_finite(*out);
}

bool zg_ray(const double inv[16], zgizmo_cursor c, zgizmo_ray *out)
{
    zgizmo_ray ray;
    zgizmo_vec3 far;
    if (!isfinite(c.x) || !isfinite(c.y) ||
        !zg_unproject(inv, c, -1, &ray.origin) || !zg_unproject(inv, c, 1, &far))
        return false;
    zgizmo_vec3 direction = zg_sub(far, ray.origin);
    ray.length = zg_length(direction);
    if (!zg_unit(direction, &ray.direction) ||
        !(zg_dot(ray.direction, zg_sub(ray.origin, projection_eye(inv))) > 0))
        return false;
    *out = ray;
    return true;
}

enum zcontract_err zgizmo_ray_from_cursor(const zgizmo_camera *camera, zgizmo_cursor c,
                                          zgizmo_ray *out)
{
    double inv[16];
    return out && zg_inverse(camera, inv) && zg_ray(inv, c, out)
           ? ZCONTRACT_OK : ZCONTRACT_INVALID_ARG;
}

bool zg_plane(zgizmo_ray ray, zgizmo_vec3 center, zgizmo_vec3 normal, double *depth)
{
    double denom = zg_dot(ray.direction, normal);
    if (fabs(denom) < 1e-10)
        return false;
    *depth = zg_dot(zg_sub(center, ray.origin), normal) / denom;
    return isfinite(*depth) && *depth >= 0;
}

bool zg_line(zgizmo_ray ray, zgizmo_vec3 center, zgizmo_vec3 axis,
             double *position, double *depth)
{
    double b = zg_dot(axis, ray.direction);
    double denom = 1 - b * b;
    if (denom < 1e-10)
        return false;
    zgizmo_vec3 offset = zg_sub(ray.origin, center);
    double ray_offset = zg_dot(ray.direction, offset);
    *position = (zg_dot(axis, offset) - b * ray_offset) / denom;
    *depth = b * *position - ray_offset;
    return isfinite(*position) && isfinite(*depth);
}

static bool clip_slab(double origin, double direction, double half, double range[2])
{
    if (fabs(direction) < 1e-15)
        return fabs(origin) <= half;
    double a = (-half - origin) / direction;
    double b = (half - origin) / direction;
    range[0] = fmax(range[0], fmin(a, b));
    range[1] = fmin(range[1], fmax(a, b));
    return range[0] <= range[1];
}

bool zg_ray_box(zgizmo_ray ray, const zg_box *box, double *depth)
{
    zgizmo_vec3 offset = zg_sub(ray.origin, box->origin);
    double half[] = {box->half.x, box->half.y, box->half.z};
    double range[] = {0, ray.length};
    for (unsigned i = 0; i < 3; ++i) {
        if (!clip_slab(zg_dot(offset, box->axis[i]),
                       zg_dot(ray.direction, box->axis[i]), half[i], range))
            return false;
    }
    *depth = range[0];
    return true;
}
