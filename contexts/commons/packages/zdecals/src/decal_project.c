/* SPDX-License-Identifier: Apache-2.0 */
#include "zdec_internal.h"

static bool rotation_valid(zdec_quat q)
{
    if (!zd_finite((zdec_vec){q.x, q.y, q.z}) || !isfinite(q.w)) return false;
    double x = q.x, y = q.y, z = q.z, w = q.w;
    return fabs(x*x + y*y + z*z + w*w - 1) <= 1e-5;
}

bool zdec_valid(const zdec_decal *d)
{
    if (!d || !zd_finite(d->center) || !zd_finite(d->half)) return false;
    if (!(d->half.x > 0 && d->half.y > 0 && d->half.z > 0)) return false;
    return rotation_valid(d->rot) && d->cos_max_angle >= 0 && d->cos_max_angle < 1
        && d->depth_fade >= 0 && d->depth_fade <= 1 && d->fade_out <= d->lifetime;
}

zd_box zd_basis(const zdec_decal *d)
{
    double x = d->rot.x, y = d->rot.y, z = d->rot.z, w = d->rot.w;
    double s = 2 / (x*x + y*y + z*z + w*w);
    return (zd_box){
        .axis = {
            {{1-s*(y*y+z*z), s*(x*y+w*z), s*(x*z-w*y)}},
            {{s*(x*y-w*z), 1-s*(x*x+z*z), s*(y*z+w*x)}},
            {{s*(x*z+w*y), s*(y*z-w*x), 1-s*(x*x+y*y)}}
        },
        .h = {d->half.x, d->half.y, d->half.z}
    };
}

zd_vec zd_local(const zdec_decal *d, const zd_box *b, zdec_vec point)
{
    zd_vec delta = zd_sub(zd_from(point), zd_from(d->center));
    zd_vec local;
    for (int i = 0; i < 3; ++i) local.c[i] = zd_dot(delta, b->axis[i]);
    return local;
}

static double smooth(double t)
{
    if (t <= 0) return 0;
    if (t >= 1) return 1;
    return t*t*(3 - 2*t);
}

zdec_hit zd_sample(const zdec_decal *d, const zd_box *b, zd_vec local,
                   zd_vec normal, uint64_t age)
{
    double cutoff = d->cos_max_angle;
    double facing = zd_dot(normal, b->axis[2]);
    double weight = smooth((facing - cutoff) / (1 - cutoff));
    if (d->depth_fade > 0)
        weight *= smooth((1 - fabs(local.c[2]) / b->h[2]) / d->depth_fade);
    if (d->lifetime && age >= d->lifetime) weight = 0;
    else if (d->fade_out)
        weight *= smooth((double)(d->lifetime - age) / d->fade_out);
    return (zdec_hit){0.5 + 0.5*local.c[0]/b->h[0],
                      0.5 + 0.5*local.c[1]/b->h[1], weight};
}

bool zdec_project(const zdec_decal *d, zdec_vec point, zdec_vec normal,
                  uint64_t age, zdec_hit *hit)
{
    if (!hit) return false;
    *hit = (zdec_hit){0};
    if (!zdec_valid(d) || !zd_finite(point) || !zd_finite(normal)) return false;
    zd_vec n = zd_from(normal);
    if (!zd_unit(&n)) return false;
    zd_box box = zd_basis(d);
    zd_vec local = zd_local(d, &box, point);
    for (int i = 0; i < 3; ++i)
        if (fabs(local.c[i]) > box.h[i]) return false;
    *hit = zd_sample(d, &box, local, n, age);
    return true;
}
