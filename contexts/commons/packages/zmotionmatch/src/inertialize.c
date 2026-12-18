/* SPDX-License-Identifier: Apache-2.0 */
#include "zmotionmatch/zmotionmatch.h"
#include <math.h>

static zmm_vector combine(zmm_vector a, double x, zmm_vector b, double y)
{
    return (zmm_vector){a.x*x+b.x*y, a.y*x+b.y*y, a.z*x+b.z*y};
}

static zmm_vector cross(zmm_vector a, zmm_vector b)
{
    return (zmm_vector){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

/* For old = exp(r) next, subtract the transported incoming angular
   velocity, then invert the left Jacobian to get the rotation-vector rate. */
static zmm_vector angular_rate(zmm_quat offset, zmm_vector r,
    zmm_vector old, zmm_vector next)
{
    zmm_quat w = {next.x, next.y, next.z, 0};
    w = zmm_quat_mul(zmm_quat_mul(offset, w), zmm_quat_conj(offset));
    zmm_vector delta = {old.x-w.x, old.y-w.y, old.z-w.z};
    zmm_vector c = cross(r, delta);
    double a = hypot(hypot(r.x, r.y), r.z);
    double k = a < 1e-4 ? 1.0/12 : (1 - (a/2)/tan(a/2))/(a*a);
    return combine(combine(delta, 1, c, -0.5), 1, cross(r, c), k);
}

zmm_transition zmm_inertialize_begin(zmm_pose old, zmm_velocity outgoing,
    zmm_pose next, zmm_velocity incoming, double duration)
{
    zmm_quat offset = zmm_quat_normalize(zmm_quat_mul(old.rotation,
        zmm_quat_conj(next.rotation)));
    zmm_vector r = zmm_quat_log(offset);
    return (zmm_transition){
        .duration = duration,
        .displacement = combine(old.position, 1, next.position, -1),
        .rotation = r,
        .rate.linear = combine(outgoing.linear, 1, incoming.linear, -1),
        .rate.angular = angular_rate(offset, r, outgoing.angular, incoming.angular)};
}

zmm_pose zmm_inertialize_eval(zmm_transition cut, zmm_pose current, double elapsed)
{
    if (!isfinite(cut.duration) || !(cut.duration > 0) || elapsed >= cut.duration)
        return current;
    double u = fmax(0, elapsed)/cut.duration;
    double v = 1-u;
    /* Quintic basis with zero end value, speed and acceleration. */
    double p = v*v*v*(1 + 3*u + 6*u*u);
    double d = cut.duration*u*v*v*v*(1 + 3*u);
    zmm_vector r = combine(cut.rotation, p, cut.rate.angular, d);
    zmm_vector x = combine(cut.displacement, p, cut.rate.linear, d);
    current.position = combine(current.position, 1, x, 1);
    current.rotation = zmm_quat_normalize(zmm_quat_mul(zmm_quat_exp(r), current.rotation));
    return current;
}
