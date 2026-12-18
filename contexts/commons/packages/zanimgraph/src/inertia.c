/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>

static zp_quat product(zp_quat a, zp_quat b)
{
    return (zp_quat){
        a.w*b.x + a.x*b.w + a.y*b.z - a.z*b.y,
        a.w*b.y - a.x*b.z + a.y*b.w + a.z*b.x,
        a.w*b.z + a.x*b.y - a.y*b.x + a.z*b.w,
        a.w*b.w - a.x*b.x - a.y*b.y - a.z*b.z
    };
}

static void difference(zp_joint base, zp_joint target, const double *near,
                       double out[6])
{
    zp_quat q = target.rotation;
    q = product((zp_quat){-q.x, -q.y, -q.z, q.w}, base.rotation);
    double s = hypot(hypot(q.x, q.y), q.z);
    double angle = 2*atan2(s, q.w);
    double turn = 2*acos(-1.0);
    if (angle > turn/2) angle -= turn;
    if (near && s > 0) {
        double projection = (near[3]*q.x + near[4]*q.y + near[5]*q.z)/s;
        angle += turn*round((projection-angle)/turn);
    }
    double scale = s > 0 ? angle/s : 0;
    out[0] = base.x-target.x;
    out[1] = base.y-target.y;
    out[2] = base.z-target.z;
    out[3] = q.x*scale;
    out[4] = q.y*scale;
    out[5] = q.z*scale;
}

void zag_inertia_start(zp_motion start[6], zp_joint old, zp_joint next_old,
                       zp_joint target, zp_joint next_target, double interval)
{
    double offset[6], next[6];
    difference(old, target, nullptr, offset);
    difference(next_old, next_target, offset, next);
    for (size_t i = 0; i < 6; ++i)
        start[i] = (zp_motion){offset[i], (next[i]-offset[i])/interval, 0};
}

bool zag_inertia_apply(const zp_motion start[6], double duration, double time,
                       zp_joint *p)
{
    zp_motion m[6];
    for (size_t i = 0; i < 6; ++i)
        if (!zp_quintic(start[i], duration, time, &m[i])) return false;
    p->x += m[0].x;
    p->y += m[1].x;
    p->z += m[2].x;
    double angle = hypot(hypot(m[3].x, m[4].x), m[5].x);
    if (!isfinite(angle)) return false;
    double scale = angle > 0 ? sin(angle/2)/angle : 0.5;
    zp_quat delta = {m[3].x*scale, m[4].x*scale, m[5].x*scale, cos(angle/2)};
    p->rotation = product(p->rotation, delta);
    return isfinite(p->x) && isfinite(p->y) && isfinite(p->z);
}
