/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPT_INTERNAL_H
#define ZPT_INTERNAL_H
#include "zpathtrace/zpathtrace.h"
#include <math.h>
typedef struct { double x, y, z; } vec;
struct view { vec origin, forward, right, up; };

static inline vec widen(struct zpt_vec3 v)
{
    return (vec){v.x, v.y, v.z};
}

static inline vec add(vec a, vec b)
{
    return (vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline vec scale(vec a, double k)
{
    return (vec){a.x * k, a.y * k, a.z * k};
}

static inline vec sub(vec a, vec b)
{
    return add(a, scale(b, -1));
}

static inline double dot(vec a, vec b)
{
    return fma(a.x, b.x, fma(a.y, b.y, a.z * b.z));
}

static inline vec cross(vec a, vec b)
{
    return (vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                 a.x * b.y - a.y * b.x};
}

static inline vec unit(vec a)
{
    double len = sqrt(dot(a, a));
    return len > 0 ? scale(a, 1 / len) : (vec){0};
}

static inline bool finite_point(struct zpt_vec3 v)
{
    /* Squared finite float coordinates fit in double. */
    vec p = widen(v);
    return isfinite(dot(p, p));
}

static inline bool color_ok(const float rgb[3])
{
    for (int c = 0; c < 3; ++c)
        if (!isfinite(rgb[c]) || rgb[c] < 0)
            return false;
    return true;
}

static inline bool camera_view(const struct zpt_camera *c, double aspect, struct view *v)
{
    if (!c || !finite_point(c->origin) || !finite_point(c->look_at) ||
        !finite_point(c->up) || !(c->fov_y_deg > 0 && c->fov_y_deg < 180))
        return false;
    v->origin = widen(c->origin);
    vec axis = sub(widen(c->look_at), v->origin);
    vec right = unit(cross(axis, widen(c->up)));
    if (dot(right, right) == 0)
        return false;
    double extent = tan(c->fov_y_deg * (acos(-1.0) / 360));
    v->forward = unit(axis);
    v->right = scale(right, extent * aspect);
    v->up = scale(cross(right, v->forward), extent);
    return true;
}

static inline uint64_t mix(uint64_t x)
{
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static inline double uniform(uint64_t *state)
{
    *state += UINT64_C(0x9e3779b97f4a7c15);
    return (mix(*state) >> 11) * 0x1p-53;
}

static inline double luminance(const float *rgb)
{
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
}
#endif
