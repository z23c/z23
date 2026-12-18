/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "math3.h"

static V logarithm(Q q)
{
    V v = xyz(q);
    return mul(unit(v, (V){0}), atan2(len(v), q.w));
}
static Q control(Q a, Q b, Q c)
{
    V v = add(logarithm(product(inv(b), a)), logarithm(product(inv(b), c)));
    return product(b, turn(unit(v, (V){1, 0, 0}), -0.5 * len(v)));
}
static Q slerp(Q a, Q b, double t)
{
    if (inner(a, b) < 0)
        b = scale(b, -1);
    V v = logarithm(product(inv(a), b));
    return product(a, turn(unit(v, (V){1, 0, 0}), 2 * t * len(v)));
}

bool zp_warp(zp_pose *out, const zp_pose keys[4], double t)
{
    if (!out || !keys || !(t >= 0 && t <= 1))
        return false;
    if (overlap(out, sizeof *out, keys, 4 * sizeof *keys))
        return false;
    Q q[4];
    for (int i = 0; i < 4; i++) {
        if (!valid(keys[i].position) || !rotation(keys[i].rotation))
            return false;
        q[i] = norm(keys[i].rotation);
        if (i && inner(q[i - 1], q[i]) < 0)
            q[i] = scale(q[i], -1);
    }
    Q a = control(q[0], q[1], q[2]), b = control(q[1], q[2], q[3]);
    Q rot = slerp(slerp(q[1], q[2], t), slerp(a, b, t), 2 * t * (1 - t));
    V p = keys[1].position, u = keys[2].position;
    V m = mul(sub(u, keys[0].position), 0.5);
    V n = mul(sub(keys[3].position, p), 0.5);
    V v = add(p, mul(sub(u, p), t * t * (3 - 2 * t)));
    v = add(v, add(mul(m, t * (1 - t) * (1 - t)), mul(n, t * t * (t - 1))));
    *out = (zp_pose){v, rot};
    return true;
}

bool zp_foot(zp_pose *out, V anchor, double heel, double toe, double half_length, double roll)
{
    if (!out || !valid(anchor) || !scalar(heel) || !scalar(toe))
        return false;
    if (!(half_length > 1e-9 && half_length <= 1e12 && fabs(roll) <= PI / 2))
        return false;
    double slope = asin(fmin(1, fmax(-1, (toe - heel) / (2 * half_length))));
    double angle = slope + roll;
    if (fabs(angle) > PI / 2 || fabs(toe - heel) > 2 * half_length)
        return false;
    double pivot = roll >= 0 ? -half_length : half_length;
    anchor.x += pivot * (cos(slope) - cos(angle));
    anchor.y = (roll >= 0 ? heel : toe) - pivot * sin(angle);
    *out = (zp_pose){anchor, turn((V){0, 0, 1}, angle)};
    return true;
}
