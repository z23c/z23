/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGIZMO_INTERNAL_H
#define ZGIZMO_INTERNAL_H

#include "zgizmo/zgizmo.h"
#include <math.h>

#define ZG_PI 3.14159265358979323846

typedef struct {
    zgizmo_vec3 pivot, axis[3], facing, uniform_axis, eye;
    double size;
} zg_frame;

typedef struct { zgizmo_vec3 origin, axis[3], half; } zg_box;

static inline zgizmo_vec3 zg_add(zgizmo_vec3 a, zgizmo_vec3 b)
{
    return (zgizmo_vec3){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline zgizmo_vec3 zg_sub(zgizmo_vec3 a, zgizmo_vec3 b)
{
    return (zgizmo_vec3){a.x - b.x, a.y - b.y, a.z - b.z};
}

static inline zgizmo_vec3 zg_mul(zgizmo_vec3 a, double s)
{
    return (zgizmo_vec3){a.x * s, a.y * s, a.z * s};
}

static inline double zg_dot(zgizmo_vec3 a, zgizmo_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static inline zgizmo_vec3 zg_cross(zgizmo_vec3 a, zgizmo_vec3 b)
{
    return (zgizmo_vec3){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                         a.x * b.y - a.y * b.x};
}

static inline bool zg_finite(zgizmo_vec3 a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}

static inline zgizmo_vec3 zg_vec(const double a[3])
{
    return (zgizmo_vec3){a[0], a[1], a[2]};
}

static inline void zg_store(double a[3], zgizmo_vec3 v)
{
    a[0] = v.x;
    a[1] = v.y;
    a[2] = v.z;
}

double zg_length(zgizmo_vec3 v);
bool zg_unit(zgizmo_vec3 v, zgizmo_vec3 *out);
zgizmo_vec3 zg_qrotate(const double q[4], zgizmo_vec3 v);
void zg_qproduct(const double a[4], const double b[4], double out[4]);
bool zg_inverse(const zgizmo_camera *, double inv[16]);
bool zg_unproject(const double inv[16], zgizmo_cursor, double z, zgizmo_vec3 *);
bool zg_ray(const double inv[16], zgizmo_cursor, zgizmo_ray *);
bool zg_plane(zgizmo_ray, zgizmo_vec3 center, zgizmo_vec3 normal, double *);
bool zg_line(zgizmo_ray, zgizmo_vec3 center, zgizmo_vec3 direction, double *, double *);
bool zg_ray_box(zgizmo_ray, const zg_box *, double *);
bool zg_settings_ok(const zgizmo_settings *);
bool zg_ready(const zgizmo *);
enum zcontract_err zg_world(const zwe_world *, zwe_handle, const zgizmo *,
                             zwe_transform *);
enum zcontract_err zg_make_frame(const zgizmo *, const zgizmo_settings *,
                                 const zgizmo_camera *, const double inv[16], zg_frame *);
size_t zg_geometry(const zg_frame *, zgizmo_tool, zgizmo_primitive *);
zgizmo_handle zg_hit(const zg_frame *, zgizmo_tool, zgizmo_ray);
void zg_plane_axes(const zgizmo_vec3 axis[3], zgizmo_handle, zgizmo_vec3 out[3]);
zg_frame zg_drag_frame(const zgizmo *);
bool zg_drag_sample(const zg_frame *, zgizmo_tool, zgizmo_handle, zgizmo_ray, zgizmo_vec3 *);

#endif
