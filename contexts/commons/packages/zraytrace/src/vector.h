/* SPDX-License-Identifier: Apache-2.0 */
#include "zraytrace/zraytrace.h"

#include <math.h>
#include <string.h>

static const double eps = 1e-6;
static const double far_m = 1e12;
static const double pi = 3.14159265358979323846;

static inline double dot(const zrt_vec a, const zrt_vec b)
{
    return a[0]*b[0] + a[1]*b[1] + a[2]*b[2];
}

static inline void cross(zrt_vec out, const zrt_vec a, const zrt_vec b)
{
    out[0] = a[1]*b[2] - a[2]*b[1];
    out[1] = a[2]*b[0] - a[0]*b[2];
    out[2] = a[0]*b[1] - a[1]*b[0];
}

static inline void add_scaled(zrt_vec out, const zrt_vec a, const zrt_vec b, double s)
{
    for (int i = 0; i < 3; ++i) out[i] = a[i] + s*b[i];
}

static inline bool bounded(const zrt_vec a)
{
    if (!a) return false;
    for (int i = 0; i < 3; ++i)
        if (!(fabs(a[i]) <= far_m)) return false;
    return true;
}

static inline bool unit(zrt_vec out, const zrt_vec a)
{
    double len = sqrt(dot(a, a));
    if (!(len >= 1e-15)) return false;
    for (int i = 0; i < 3; ++i) out[i] = a[i]/len;
    return true;
}

static inline bool color(const zrt_vec a)
{
    return bounded(a) && a[0] >= 0 && a[1] >= 0 && a[2] >= 0;
}

static inline bool valid_ray(const zrt_ray *r)
{
    return r && bounded(r->origin) && bounded(r->dir) && dot(r->dir, r->dir) >= 1e-30
        && r->t_min >= 0 && r->t_min < r->t_max && r->t_max <= far_m;
}

static inline bool ready(const zrt_bvh *b)
{
    return b && b->backend == ZRT_BACKEND_CPU_REF && b->triangles
        && b->count && b->count <= ZRT_MAX_TRIANGLES && b->used && b->used < 2*b->count;
}
