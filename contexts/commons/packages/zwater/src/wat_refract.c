// SPDX-License-Identifier: Apache-2.0
#include "zwtr_internal.h"

static zwtr_vec combine(double a, zwtr_vec u, double b, zwtr_vec v)
{
    return (zwtr_vec){a*u.x + b*v.x, a*u.y + b*v.y, a*u.z + b*v.z};
}

static double length(zwtr_vec v)
{
    return hypot(hypot(v.x, v.y), v.z);
}

static bool normalize(zwtr_vec *v)
{
    double scale = fmax(fabs(v->x), fmax(fabs(v->y), fabs(v->z)));
    if (!isfinite(scale) || scale == 0)
        return false;
    *v = (zwtr_vec){v->x/scale, v->y/scale, v->z/scale};
    double n = length(*v);
    if (!isfinite(n) || n == 0)
        return false;
    *v = (zwtr_vec){v->x/n, v->y/n, v->z/n};
    return true;
}

// Correct the rounding of c*d so parallel vectors cancel even with contraction.
static double minor2(double a, double b, double c, double d)
{
    double cd = c*d;
    return fma(a, b, -cd) - fma(c, d, -cd);
}

static zwtr_vec cross(zwtr_vec a, zwtr_vec b)
{
    return (zwtr_vec){minor2(a.y, b.z, a.z, b.y),
                      minor2(a.z, b.x, a.x, b.z),
                      minor2(a.x, b.y, a.y, b.x)};
}

static double power_ratio(double a, double b)
{
    double r = (a - b) / (a + b);
    return r*r;
}

static bool solve(zwtr_vec i, zwtr_vec n, double eta, zwtr_ray *ray)
{
    double c = -(i.x*n.x + i.y*n.y + i.z*n.z);
    if (c < 0 || !isfinite(eta) || eta <= 0)
        return false;
    ray->reflected = combine(1, i, 2*c, n);
    if (eta == 1) {
        ray->transmitted = i;
        ray->T = 1;
        return true;
    }
    zwtr_vec axis = cross(i, n);
    zwtr_vec tangent = cross(n, axis);
    double s = eta * fmin(1, length(axis));
    if (s > 1) {
        ray->tir = true;
        ray->R = 1;
        return true;
    }
    double t = sqrt((1-s)*(1+s));
    ray->transmitted = combine(eta, tangent, -t, n);
    c = fmin(1, c);
    if (eta > 1)
        ray->R = 0.5 * (power_ratio(c, t/eta) + power_ratio(c/eta, t));
    else
        ray->R = 0.5 * (power_ratio(eta*c, t) + power_ratio(c, eta*t));
    ray->T = 1 - ray->R;
    return isfinite(ray->R);
}

bool zwtr_refract(const zwtr_interface *in, zwtr_ray *out)
{
    if (!zwtr_disjoint(in, sizeof *in, out, sizeof *out) ||
        !isfinite(in->n1) || !isfinite(in->n2) || in->n1 <= 0 || in->n2 <= 0)
        return false;
    zwtr_vec i = in->incident, n = in->normal;
    zwtr_ray ray = {};
    if (!normalize(&i) || !normalize(&n) || !solve(i, n, in->n1/in->n2, &ray))
        return false;
    *out = ray;
    return true;
}
