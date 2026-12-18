/* SPDX-License-Identifier: Apache-2.0 */
#include "zmotionmatch/zmotionmatch.h"
#include <math.h>

static double dot(zmm_quat a, zmm_quat b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z + a.w*b.w;
}

static zmm_quat scale(zmm_quat q, double k)
{
    return (zmm_quat){k*q.x, k*q.y, k*q.z, k*q.w};
}

zmm_quat zmm_quat_normalize(zmm_quat q)
{
    double m = fmax(fmax(fabs(q.x), fabs(q.y)), fmax(fabs(q.z), fabs(q.w)));
    if (!(m > 0) || !isfinite(m)) return (zmm_quat){.w = 1};
    q = (zmm_quat){q.x/m, q.y/m, q.z/m, q.w/m};
    double n = sqrt(dot(q, q));
    return isfinite(n) ? scale(q, 1/n) : (zmm_quat){.w = 1};
}

zmm_quat zmm_quat_mul(zmm_quat a, zmm_quat b)
{
    return (zmm_quat){
        a.w*b.x + a.x*b.w + a.y*b.z - a.z*b.y,
        a.w*b.y - a.x*b.z + a.y*b.w + a.z*b.x,
        a.w*b.z + a.x*b.y - a.y*b.x + a.z*b.w,
        a.w*b.w - a.x*b.x - a.y*b.y - a.z*b.z};
}

zmm_quat zmm_quat_conj(zmm_quat q)
{
    return (zmm_quat){-q.x, -q.y, -q.z, q.w};
}

zmm_vector zmm_quat_log(zmm_quat q)
{
    q = zmm_quat_normalize(q);
    if (q.w < 0) q = scale(q, -1);
    double s = hypot(hypot(q.x, q.y), q.z);
    double k = s > 0 ? 2*atan2(s, q.w)/s : 2;
    return (zmm_vector){k*q.x, k*q.y, k*q.z};
}

zmm_quat zmm_quat_exp(zmm_vector v)
{
    double angle = hypot(hypot(v.x, v.y), v.z);
    double k = angle > 1e-12 ? sin(angle/2)/angle : 0.5;
    return (zmm_quat){k*v.x, k*v.y, k*v.z, cos(angle/2)};
}

/* Interpolate on the chosen lift. Re-selecting the shortest arc inside
   SQUAD can flip the control curve midway through a sharp reversal. */
static zmm_quat arc(zmm_quat a, zmm_quat b, double u)
{
    double d = dot(a, b);
    zmm_quat v = {b.x-d*a.x, b.y-d*a.y, b.z-d*a.z, b.w-d*a.w};
    double s = sqrt(dot(v, v));
    if (s < 1e-15 && d >= 0) return a;
    if (s < 1e-15) {
        v = (zmm_quat){-a.y, a.x, -a.w, a.z};
        s = 0;
    }
    double angle = u*atan2(s, d);
    a = scale(a, cos(angle));
    v = scale(v, sin(angle)/(s > 0 ? s : 1));
    return zmm_quat_normalize((zmm_quat){a.x+v.x, a.y+v.y, a.z+v.z, a.w+v.w});
}

zmm_quat zmm_slerp(zmm_quat a, zmm_quat b, double u)
{
    a = zmm_quat_normalize(a);
    b = zmm_quat_normalize(b);
    return arc(a, dot(a, b) < 0 ? scale(b, -1) : b, u);
}

zmm_quat zmm_squad_tangent(zmm_quat prev, zmm_quat key, zmm_quat next)
{
    key = zmm_quat_normalize(key);
    zmm_quat inv = zmm_quat_conj(key);
    zmm_vector p = zmm_quat_log(zmm_quat_mul(inv, zmm_quat_normalize(prev)));
    zmm_vector n = zmm_quat_log(zmm_quat_mul(inv, zmm_quat_normalize(next)));
    zmm_vector v = {-(p.x+n.x)/4, -(p.y+n.y)/4, -(p.z+n.z)/4};
    return zmm_quat_normalize(zmm_quat_mul(key, zmm_quat_exp(v)));
}

zmm_quat zmm_squad_eval(zmm_quat a, zmm_quat b, zmm_quat ta, zmm_quat tb, double u)
{
    a = zmm_quat_normalize(a);
    b = zmm_quat_normalize(b);
    if (dot(a, b) < 0) b = scale(b, -1);
    ta = zmm_quat_normalize(ta);
    tb = zmm_quat_normalize(tb);
    if (dot(a, ta) < 0) ta = scale(ta, -1);
    if (dot(b, tb) < 0) tb = scale(tb, -1);
    return arc(arc(a, b, u), arc(ta, tb, u), 2*u*(1-u));
}
